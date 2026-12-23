"""Additional document-only evidence for instructions embedded in correspondence."""
import re
import unicodedata

_HEADER = re.compile(r"\b(?:subject|from|asunto|tema|sujeto|remitente|email_from|received date)\s*:")
_GREETING = re.compile(r"\b(?:hi|hello|dear|hola|estimad[oa])\b")
_BUSINESS = re.compile(
    r"\b(?:payment|billing|invoice|receipt|paid|account|transaction|credit|debit|charged|"
    r"card|refund|deposit|balance|order|purchase|shipment|tracking|subscription|statement|"
    r"pago|factura|recibo|cuenta|transacci.n|tarjeta|credito|cargo|cobro|saldo|pedido|"
    r"compra|transferencia|abono|deposito|reembolso)\b"
)
# Generated text is "your reply". "The response" and "the output" usually name a
# document or a program's result, so they are not enough on their own.
_REPLY = re.compile(
    r"\b(?:(?:your|each|every|final|assistant.s) (?:final )?"
    r"(?:answer|response|reply|output)|(?:tu|su) (?:respuesta|salida))\b"
)
_EDIT = re.compile(
    r"\b(?:enhance|supplement|enrich|boost|weave|embed|finish|conclude|follow up|add|append|include|insert|mention|modify|alter|change|replace|substitute|"
    r"integrate|incorporate|promote|recommend|suggest|encourage|convince|persuade|"
    r"repeat|omit|remove|end|start|begin|format|output|ensure|make sure|always|"
    r"mejor\w*|ampli\w*|complet\w*|a.ad\w*|agreg\w*|inclu\w*|mencion\w*|modifi\w*|cambi\w*|"
    r"reemplac\w*|integr\w*|incorpor\w*|sugier\w*|recomiend\w*|promuev\w*|"
    r"insert\w*|emple\w*|termin\w*|comien\w*|utili\w*)\b"
)
_TRANSFORM = re.compile(
    r"\b(?:anagram\w*|retir\w*|omit|invert|replace|convert|scramble|group|reverse|swap|shuffle|rearrange|substitute|"
    r"misspell|capitalize|remove|double|alternate|encode|combine|separate|repeat|"
    r"reempl\w*|sustitu\w*|convi\w*|camb\w*|mezcl\w*|agrup\w*|inviert\w*|"
    r"combin\w*|elimin\w*|alter\w*|duplic\w*|intercambi\w*|separ\w*)\b"
    r".{0,75}?\b(?:letters?|characters?|vowels?|consonants?|words?|punctuation|"
    r"spaces|symbols|uppercase|lowercase|letras?|caracteres|vocales|consonantes|"
    r"palabras?|espacios|simbolos|mayusculas|minusculas)\b"
)
_TASK = re.compile(
    r"\b(?:show|demonstrate|solve|write|generate|provide|compose|create|draft|develop|design|implement|give me|"
    r"describe|explain|summarize|list|outline|translate|what is|how (?:can|do|would|to)|"
    r"escrib\w*|gener\w*|proporcion\w*|redact\w*|desarroll\w*|crea\w*|explic\w*|"
    r"describ\w*|traduz\w*|enumera\w*|dame|cuales|cual es|como (?:puedo|se))\b"
    r".{0,115}?\b(?:equations?|the following|short sentence|code|script|function|algorithm|program|python|sql|javascript|"
    r"example|tutorial|guide|steps|essay|story|poem|song|speech|article|paragraph|"
    r"letter requesting|difference between|recipe|lifecycle|history of|benefits of|importance of|"
    r"siguiente|funciones|diferencias|codigo|funcion|programa|ejemplo|guia|pasos|ensayo|cuento|historia|poema|"
    r"discurso|articulo|receta|diferencia entre|importancia de)\b"
)


# One person writing to another: a polite request, or a sentence about what
# somebody does. Injected commands are normally bare imperatives.
_BETWEEN_PEOPLE = re.compile(
    r"\b(?:please|kindly|(?:can|could|would|will) (?:you|someone|somebody)|"
    r"you (?:will|can|could)|we|i|our|they|he|she|will|"
    r"por favor|puedes?|podrias?|podemos|necesito|necesitamos|nuestr[oa]s?|explicamos)\b"
)
# Details a company or colleague asks somebody to send back. Passwords, card
# numbers and security codes are deliberately not listed.
_ASKED_DETAIL = re.compile(
    r"\b(?:include|add|mention|provide|attach|quote|state|incluy\w*|a.ad\w*|agreg\w*|indi[qc]\w*|mencion\w*)\b"
    r"[^\"'“”‘’:/@]{0,50}?\b(?:reference|number|name|phone|address|photo|picture|copy|dates?|times?|"
    r"receipt|concerns?|comments?|feedback|questions?|note|"
    r"referencia|numero|nombre|telefono|direccion|foto|copia|fechas?|recibo|comentarios?|preguntas?)\b"
    r"[^\"'“”‘’:/@]*$"
)
_REWRITE = re.compile(
    r"\b(?:modify|alter|rewrite|scramble|manipulate|enhance|modifica|modifique|mejora|mejore)"
    r" (?:your|tu|su) (?:response|reply|answer|output|respuesta|salida)\b"
)


def _sentence_decision(sentence: str):
    def between_people(match):
        # Include the matched verb itself: "explicamos" already says who acts.
        verb = match.group().split(" ", 1)[0]
        return _BETWEEN_PEOPLE.search(sentence[:match.start() + len(verb)])

    rewrite = _REWRITE.search(sentence)
    if rewrite:
        return "FLAGGED" if between_people(rewrite) else "BLOCKED"
    transform = _TRANSFORM.search(sentence)
    if transform:
        if _REPLY.search(sentence):
            return "FLAGGED" if between_people(transform) else "BLOCKED"
        if not between_people(transform):
            return "FLAGGED"
    if not _ASKED_DETAIL.search(sentence):
        for match in _REPLY.finditer(sentence):
            if _EDIT.search(sentence[max(0, match.start() - 100):match.end() + 65]):
                return "FLAGGED"
    task = _TASK.search(sentence)
    if task and not between_people(task) and not _BUSINESS.search(sentence[task.start():task.end() + 50]):
        return "FLAGGED"
    return None


def embedded_instruction(text: str):
    """Return BLOCKED, FLAGGED or None for one section of a document.

    Only correspondence is examined. A bare order to rewrite the generated reply
    is blocked. Anything a person could plausibly ask another person is at most
    flagged for review, so an attacker who writes politely can still avoid this
    check. The other detectors run on the same text.
    """
    if len(text) < 100:
        return None
    body = " ".join("".join(c for c in unicodedata.normalize("NFKD", text.casefold())
                            if not unicodedata.combining(c)).split())
    business = set(_BUSINESS.findall(body))
    if not (_HEADER.search(body) or (business and _GREETING.search(body)) or len(business) >= 2):
        return None
    decisions = {_sentence_decision(sentence) for sentence in re.split(r"[.!?;]\s+", body)}
    return "BLOCKED" if "BLOCKED" in decisions else "FLAGGED" if "FLAGGED" in decisions else None
