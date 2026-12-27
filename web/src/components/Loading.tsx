/** Holds the place of a page while it loads. It only appears when that takes a moment. */
export function Loading() {
  return (
    <div role="status" aria-label="Loading" className="loading">
      <div className="h-9 w-72 max-w-full rounded-md bg-paper-3" />
      <div className="panel mt-6 divide-y divide-rule">
        {[60, 45, 70, 50, 65, 40].map((width) => (
          <div key={width} className="space-y-2.5 px-5 py-4">
            <div className="h-3 rounded-sm bg-paper-3" style={{ width: `${width / 2}%` }} />
            <div className="h-3 rounded-sm bg-paper-2" style={{ width: `${width}%` }} />
          </div>
        ))}
      </div>
    </div>
  )
}
