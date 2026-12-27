/** The look of everything people press or type in. See design.md. */
const press =
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border font-medium disabled:cursor-not-allowed disabled:opacity-50'
const quiet = 'border-rule-strong bg-surface text-ink shadow-panel hover:border-rule-field hover:bg-paper active:bg-paper-2'
const filled = 'border-accent bg-accent text-on-accent shadow-panel hover:border-accent-strong hover:bg-accent-strong active:bg-navy'

export const button = `${press} ${quiet} px-3 py-1.5 text-sm`
export const smallButton = `${press} ${quiet} px-2.5 py-1 text-xs`
export const primary = `${press} ${filled} px-3 py-1.5 text-sm`
/** Takes something away. */
export const dangerButton = `${press} border-critical-rule bg-surface px-3 py-1.5 text-sm text-critical shadow-panel hover:border-critical hover:bg-critical-tint`
export const link = 'font-medium text-accent underline-offset-2 hover:text-accent-strong hover:underline disabled:opacity-50'

export const inputStyle =
  'rounded-md border border-rule-field bg-surface px-3 py-1.5 text-sm font-normal text-ink placeholder:text-muted hover:border-ink-2 disabled:bg-paper-2 disabled:text-muted'
export const field = `mt-1 w-full ${inputStyle}`
export const label = 'block text-sm font-medium text-ink-2'
