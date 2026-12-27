let demo = false

/** Called once at sign-in. Only the sample estate signs people in with the local demo provider. */
export function setDemoMode(on: boolean) {
  demo = on
}

/** Pre-fills a form with sample data while evaluating, and leaves it empty on a real estate. */
export function demoValue(value: string): string {
  return demo ? value : ''
}
