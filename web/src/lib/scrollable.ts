/**
 * Lets people scroll an area with the keyboard. Only an area that really scrolls, with nothing in it to move to, gets a stop of
 * its own, because every stop is one more key press for everybody else. Use it as a ref: <pre ref={scrollable('Script')}>.
 */
export const scrollable = (label: string) => (el: HTMLElement | null) => {
  if (!el) return
  const update = () => {
    const scrolls = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1
    if (scrolls && !el.querySelector('a[href], button:not(:disabled), input, select, textarea, summary')) {
      el.tabIndex = 0
      el.setAttribute('role', 'region')
      el.setAttribute('aria-label', label)
    } else {
      for (const name of ['tabindex', 'role', 'aria-label']) el.removeAttribute(name)
    }
  }
  update()
  const watch = new ResizeObserver(update)
  watch.observe(el)
  return () => watch.disconnect()
}
