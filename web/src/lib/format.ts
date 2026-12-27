const HOUR = 60 * 60 * 1000
const number = new Intl.NumberFormat('en-AU')

export const formatNumber = (n: number) => number.format(n)

/** Such as 3 Nov 2026. */
export const formatDate = (iso: string) => new Date(iso).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' })

export const plural = (n: number, one: string, many = `${one}s`) => `${number.format(n)} ${n === 1 ? one : many}`

/** Writes a date such as 2025-10-14 the way people say it. */
export const dayText = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-AU', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' })

/** Says when a fix is due, such as "Due in 3 days" or "Overdue by 5 hours". */
export function dueText(at: string, overdue = false): string {
  const hours = (Date.parse(at) - Date.now()) / HOUR
  if (Number.isNaN(hours)) return 'No deadline'
  const size = Math.abs(hours) < 48 ? plural(Math.max(1, Math.round(Math.abs(hours))), 'hour') : plural(Math.round(Math.abs(hours) / 24), 'day')
  return overdue || hours < 0 ? `Overdue by ${size}` : `Due in ${size}`
}

/** Says how long ago something was, such as "4 minutes ago". */
export function ago(at: string): string {
  const minutes = Math.round((Date.now() - Date.parse(at)) / 60_000)
  if (Number.isNaN(minutes)) return 'Never'
  if (minutes < 1) return 'Just now'
  if (minutes < 90) return `${plural(minutes, 'minute')} ago`
  if (minutes < 48 * 60) return `${plural(Math.round(minutes / 60), 'hour')} ago`
  return `${plural(Math.round(minutes / 1440), 'day')} ago`
}

/** Some systems put their version in their name already. */
export const systemName = (d: { os_name: string; os_version: string }) => (d.os_name.includes(d.os_version) ? d.os_name : `${d.os_name} ${d.os_version}`)
