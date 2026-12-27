/** The strip of tabs at the top of a page. */
export function Tabs<T extends string>({
  label,
  tabs,
  value,
  onChange,
  className = 'mb-6',
}: {
  label: string
  tabs: ReadonlyArray<readonly [id: T, label: string]>
  value: T
  onChange: (id: T) => void
  className?: string
}) {
  return (
    <div role="tablist" aria-label={label} className={`tab-strip flex gap-x-6 overflow-x-auto text-sm ${className}`}>
      {tabs.map(([id, text]) => (
        <button
          key={id}
          type="button"
          role="tab"
          aria-selected={value === id}
          onClick={() => onChange(id)}
          className={`shrink-0 whitespace-nowrap border-b-2 px-0.5 py-2.5 font-medium focus-visible:-outline-offset-2 ${
            value === id ? 'border-accent text-accent' : 'border-transparent text-ink-2 hover:border-rule-field hover:text-ink'
          }`}
        >
          {text}
        </button>
      ))}
    </div>
  )
}
