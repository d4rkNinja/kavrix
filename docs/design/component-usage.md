# Component usage

One UI library: shadcn/ui (base-nova) generated into `src/components/ui/`.
No second component library, no parallel wrapper around a primitive that
already exists, no local reimplementation of a library component.

## Canonical component per job

| Job | Canonical | Do not use |
| --- | --- | --- |
| Primary/secondary action | `Button` (+ `button-group` for segmentation) | styled divs, links as buttons |
| Text entry | `Input`, `Textarea`, `InputGroup` | raw input with ad-hoc classes |
| Selection from short list | `Select` / `Combobox` (searchable) | custom dropdown |
| Multi-option filter | `ToggleGroup`, `Tabs` | badge rows |
| Boolean setting | `Switch`, `Checkbox` | two buttons |
| Confirmation | `AlertDialog` | Dialog with red text |
| Focused form / short decision | `Dialog` | inline expanding panel |
| Entity details | `Sheet` / `Drawer` | full-page navigation for one row |
| Row actions | `ContextMenu` + `DropdownMenu` | hidden hover-only icons |
| Data table | `Table` + `Pagination` | grid of cards |
| Long list / log | `ScrollArea` + `Item` | nested scroll divs |
| Metadata pairs | `Field` / label-value rows | definition lists styled as cards |
| Status | `Badge` (text + variant), `Alert` | color-only dots |
| Empty | `Empty` | blank space |
| Loading | `Spinner`, `Skeleton` (list placeholders only) | fake rows |
| Progress | `Progress` for real bounded work | indeterminate animation for known totals |
| Feedback | `toast` for transient, `Alert` for persistent | alert()/confirm() |
| Help | `Tooltip` (icon buttons), `HoverCard` (rich) | title attributes only |
| Command access | `Command` palette | duplicated menus |

## Composition rules

- Prefer composition over new variants: `Button` + icon + tooltip instead of
  `IconButton`; `Field` + `Input` instead of `LabeledInput`.
- A feature component must express product behavior, not restyle a primitive.
- Do not fork a `components/ui` file for one screen; extend via props/classes.
- Do not install a component until a screen needs it; unused library files
  remain library code and are not imported speculatively.
- Shared patterns used by 3+ features move to `features/<area>/components`
  or a shared component, never copy-pasted.

## TUI equivalents

Ratatui has no component library; the equivalent is the centralized
`presentation/tui` vocabulary: `Theme`, `Block`/`Paragraph` layout helpers,
status/hint lines, and dialog shells. Screens must reuse those helpers rather
than constructing styles inline.
