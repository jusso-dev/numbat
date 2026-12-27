import { render } from '@testing-library/react'
import { expect, test } from 'vitest'
import { scrollable } from './scrollable'

/** jsdom does not lay anything out, so the sizes are made up. */
const sized = (width: number) => (el: HTMLElement | null) => {
  if (el) Object.defineProperties(el, { clientWidth: { value: 100 }, scrollWidth: { value: width } })
  return scrollable('Script')(el)
}

test('only gives an area a stop for the keyboard when it scrolls and has nothing else to stop at', () => {
  const area = (width: number, inside = <code>text</code>) => render(<pre ref={sized(width)}>{inside}</pre>).container.firstElementChild!
  const scrolls = area(300)
  expect(scrolls).toHaveAttribute('tabindex', '0')
  expect(scrolls).toHaveAttribute('role', 'region')
  expect(scrolls).toHaveAccessibleName('Script')
  expect(area(100)).not.toHaveAttribute('tabindex')
  expect(area(300, <button type="button">Copy</button>)).not.toHaveAttribute('tabindex')
})
