/** Opens the print window for a page that is not on the screen. Every system can save to PDF from there. */
export function printPage(html: string) {
  const frame = document.createElement('iframe')
  // Nothing in the page can run. It only needs to be on this site for the console to print it.
  frame.setAttribute('sandbox', 'allow-same-origin allow-modals')
  frame.title = 'Report to print'
  frame.className = 'fixed bottom-0 right-0 h-0 w-0 border-0'
  frame.srcdoc = html
  frame.onload = () => {
    frame.contentWindow?.addEventListener('afterprint', () => frame.remove())
    frame.contentWindow?.print()
  }
  document.body.append(frame)
}
