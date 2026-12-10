/**
 * View title block shared by all four views. The kicker names the API route the
 * view reads, and the title reveals word by word on each visit (the view is
 * remounted per tab, so the reveal replays). `children` sits on the right.
 */
export default function ViewHeader({ kicker, title, description, children }) {
  const words = title.split(' ')
  return (
    <div className="flex flex-wrap items-end gap-x-6 gap-y-4">
      <div className="mr-auto max-w-2xl">
        {kicker && <p className="kicker animate-rise-in">{kicker}</p>}
        <h1 className="mt-3 font-display text-3xl leading-[1.02] text-fg sm:text-[2.6rem]" aria-label={title}>
          {words.map((word, i) => (
            <span
              key={i}
              aria-hidden
              className="inline-block animate-word-in"
              style={{ animationDelay: `${80 + i * 70}ms` }}
            >
              {word}
              {i < words.length - 1 && ' '}
            </span>
          ))}
        </h1>
        {description && (
          <div className="mt-3 animate-rise-in text-[15px] leading-relaxed text-fg-muted [animation-delay:260ms]">
            {description}
          </div>
        )}
      </div>
      {children && <div className="flex animate-rise-in flex-wrap items-center gap-3 [animation-delay:320ms]">{children}</div>}
    </div>
  )
}
