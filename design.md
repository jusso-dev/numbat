# Design

How the Numbat console looks, and why. Read this before changing a screen. If a page needs something that is not here, add it here first.

- **Genre:** modern-minimal
- **Structure:** Workbench. A navy bar across the top, a light menu on the left, one page of work.
- **Theme:** custom. Cool near-white page, navy ink, one deep blue.

## Tokens

`web/src/tokens.css` is the source of truth. Tailwind's own palette is switched off, so `bg-blue-500` does nothing. Every text colour has a contrast of at least 5.9 to 1 on the surfaces it is used on.

| Token | Use it for |
| --- | --- |
| `paper`, `paper-2`, `paper-3` | The page, a quiet area, the empty part of a bar |
| `surface` | Panels, tables, fields |
| `ink`, `ink-2`, `muted` | Headings and names, text, secondary text |
| `rule`, `rule-strong`, `rule-field` | Lines between rows, the edge of a button, the edge of a field |
| `accent`, `accent-strong`, `accent-tint` | Anything you can act on, and what is chosen. Nothing else is blue |
| `navy`, `on-navy`, `on-navy-2` | The top bar, the sign-in panel, code samples |
| `critical`, `warning`, `good` | How serious something is, or how it went. The `-mark` versions are for the square beside the word |
| `ochre`, `cream` | The logo only |

## Type

IBM Plex Sans for everything. IBM Plex Mono only for what a machine reads: commands, hashes, IDs. Both are bundled, because Numbat has to work with no internet access.

Page name 24px, section heading 16px, text 14px, secondary text 12px. Nothing smaller. Weights are 400, 500 and 600. No italics and no all caps.

## Parts

Reuse these instead of writing the classes again.

| Part | Where |
| --- | --- |
| Buttons, fields, links | `web/src/components/styles.ts` |
| Titled panel, severity | `SectionCard` and `StatusBadge` in `web/src/components/ui.tsx` |
| Panel, list of rows, table | The `panel`, `panel-list` and `data-table` classes in `web/src/index.css` |
| Tabs, page buttons, loading | `Tabs.tsx`, `PageActions.tsx` and `Loading.tsx` in `web/src/components` |
| The arrow on a row that opens | `OpenButton.tsx`. A plain `summary` gets the same arrow on its own |
| Downloads in more than one format | `DownloadMenu.tsx` |
| Long lists | `useCapped` in `web/src/components/capped.tsx` |
| Page, tab, filters, open item | `web/src/lib/address.ts` |

## Rules

**Words**

- Leave out what nobody needs in order to act. No page descriptions, and no second label under a field.
- Say each fact once on a page.
- A button names what it does. Plain sentences, Australian English.
- Never join words with a dot, a dash or a bar.
- One name for each thing: used in attacks, group (canary, pilot, everyone else), critical, high, medium, low.

**Screens**

- The most serious thing comes first.
- One filled button in a view. The rest are outlined.
- A severity is a square and a word. No pills, and no badge for something that is normal.
- One border around a group. Never a bordered box inside another.
- Text uses the width there is. Short forms can be narrower.
- A row that opens can be clicked anywhere, and shows that it can before anyone hovers.
- Lists start with ten and tables with 25, and both offer the rest.
- Below 1024 pixels a table row becomes a block. Give a cell a `data-label` when its value means little without its heading.
- Anything that deletes, removes or revokes uses `dangerButton`.
- Tabs, filters and open items go in the address.

**Never**

- Gradients, glows, blur, coloured stripes on one edge, or an icon that only decorates.
- Fonts, images or scripts from another server.
- A layout that moves when something is chosen or loads.

## Movement

Only the arrow beside a row that opens moves. Nothing slides or fades in. The browser setting for reduced motion switches off what is left.

## Logo

A numbat's head, face on, with its ears up and the dark stripes through its eyes. Files are in `docs/images`: the mark, and the mark with the name for light and dark backgrounds. The console draws it in `web/src/components/Logo.tsx`, and downloaded reports use `internal/brand`. Keep a quarter of its height clear around it, and do not recolour it.

## Check a change

Look at it at 320, 375, 768 and 1440 pixels wide. Nothing may scroll sideways except the inside of a table or the row of tabs.
