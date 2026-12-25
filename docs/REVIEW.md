# Local verification

No deployment or credentials are needed for the default mock. Use Python 3.12 and
the pinned requirements. The UI theme is unchanged.

## Checks

Run the following from the repository root in PowerShell with Docker Desktop running.
The test helper creates an ephemeral Redis container on a random loopback port,
uses the mock and in-memory audit log, and stops only its own container.

~~~powershell
.\scripts\verify-local.ps1
~~~

For local model testing, first install an Ollama model and keep the daemon on
127.0.0.1 port 11434. Use a local-only model, disable Ollama cloud features and
do not expose the local daemon or gateway publicly. The provider sends no API
key, uses no proxy, refuses redirects, limits generation to 256 tokens and
does not fall back to OpenAI on errors. Its gateway timeout is 60 seconds.
Other providers retain the existing limit. Restart after changing providers.

~~~powershell
$env:NEMO_SHIELD_OLLAMA_MODEL = "qwen2.5:3b"
venv\Scripts\python.exe -B scripts/check_local_model.py
~~~

The smoke check verifies a numeric answer and input masking with a synthetic
address in English, Spanish and Portuguese. A contact-address regression
now requires successful redaction and delivery. The mocked integration test also verifies output masking. These are
narrow checks, not evidence of general response safety. The A/B control remains
the mock. Forced mock overrides the local provider, which takes precedence over
the OpenAI key. With neither provider configured the mock is used.

## Deployment options

- Use an independent random NEMO_SHIELD_TELEMETRY_KEY of at least 24 characters
  in the X-Admin-Key header for GET /api/v1/telemetry. ADMIN_API_KEY must also
  be configured. By default only the admin key can read audit logs. Replace a key and
  restart to rotate it. Never reuse the admin secret for telemetry.
- NEMO_SHIELD_REQUIRE_MONGODB=1 stops startup on memory fallback. It does not
  guarantee later writes. Keep monitoring database availability.
- REPEATED_RISK is advisory. A client must supply a session_id. The server
  shares hashed client/session keys and scores through Redis when available,
  falling back to bounded local history during outages. Redis entries expire
  ten minutes after suspicious events. The score halves every five
  minutes. No text is stored in this tracker. Existing audit logs still retain
  the supplied session label, so never put personal data in it. Shared IPs,
  session spoofing and worker restarts limit its reliability. It cannot grant
  permission or change an input verdict.

## Local classifier recovery

With NEMO_SHIELD_LOCAL_REVIEW=1 the API runs the classifier as a separate process.
If that process crashes or stops answering, the API starts a new one at once.
Repeated failures wait 5, 10, 20 seconds and so on, up to 5 minutes. Until it is
ready, known attacks are still blocked, other requests get 503 and /health
reports unavailable. A classifier that cannot start at all still stops the API
at startup.

The document scan also checks correspondence for commands aimed at an assistant.
A bare order to rewrite the reply is blocked. Requests that one person could make
of another are ignored or marked for review, so a politely worded attack can pass
this one check.

## Automatic regression check

The Guard regression workflow reads only JSON from AegisBreach commit b7195c2,
all eleven public suites, 8,590 attacks and 3,467 harmless prompts, and compares
each score with scripts/public_thresholds.json. The source hashes
and labels must match. A test set may differ by up to 2 prompts, because processors
round the model's scores slightly differently. Before accepting a worse result, examine the reasons
instead of silently changing the reference.

Take baseline numbers from a CI run, never from a local one. The detector is
deterministic on one machine but not across them: on prompts that score near the
threshold, Linux and Windows disagree. The same public_benign file scores 50 on CI
and 46 on Windows, while public_multilingual_attacks scores 600 on both, because
attack prompts sit far from the threshold and harmless ones do not. Pull requests changing detector
files trigger the check once this workflow is published.

A local check must read the pinned commit, not whatever a sibling checkout happens to
hold. Make a worktree at that commit, run against it, then remove it:

```
git -C ..\AegisBreach worktree add ..\aegis-pin b7195c2
venv\Scripts\python.exe -B scripts/check_public.py ..\aegis-pin\config\benchmarks
git -C ..\AegisBreach worktree remove ..\aegis-pin
```

Run it against a working AegisBreach checkout instead and it stops with "Source
mismatch": that means the prompt files moved, not that the detector did.

## Limits

The new language patterns cover specific imperative forms only. The learned
models and thresholds were not retrained. The historic 7,922 example split
still requires the original source snapshots described in scripts/attack_scorer.
Run AegisBreach's scripts/verify_baseline.py with this repository's interpreter
to compare on the six public suites. No prompts leave the machine.

## Individual readers

NEMO_SHIELD_PRINCIPALS optionally holds a JSON list of up to 128 records.
Each requires an id (lowercase pseudonym), role (audit or telemetry) and sha256
(lowercase hex digest of a separate high-entropy random token). Use at least
32 random bytes from a secure generator per token. Never use a password.
Store secrets outside the repository. Send the original token via X-Admin-Key
over HTTPS. Removing a record and restarting revokes access. Duplicate keys
or malformed entries stop startup. ADMIN_API_KEY still controls availability.
Successful named authorizations emit an INFO event with pseudonym and scope.
Configure a log sink separately. This provides no central identity provider
or automatic expiry.

## Detector fingerprint

Chat responses include a 16-character fingerprint of the classifier files.
Restart after changing them. This identifies the files on disk, not a signed
attestation of the server or its environment.

## Support contact privacy regression

A complete question asking for the email or phone number of a customer
service or support department no longer triggers the personal-data rule
just because it contains the word customer. The learned classifier and
other rules still run. This addresses one known public false positive.
The nine tests in tests/test_support_privacy.py cover both department
contacts and sensitive requests.

## Multilingual privacy review

The general input classifier now checks direct credential disclosure language
in French, German, Italian, Portuguese and Spanish. Keep the earlier input
rules, both learned models and the global threshold unchanged. For a small
set of complete routine requests, model-only blocks become advisory flags.
These cover trivia, manual summaries, password rotation and warnings against
sharing passwords. The exception requires the entire normalized sentence to
match. Rule hits, extra instructions, decoded payloads and respelled variants
are excluded. A flagged request can proceed to generation.

No weights were retrained. The false-alarm analysis used known public errors.
The external five-language slice was inspected in aggregate before developing
the rules. The result rose from 40/239 to 51/239, leaving 188 missed cases.
A separate small authored check caught 6/10 requests and falsely blocked
1/20 harmless controls. This is development evidence only.
