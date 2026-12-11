import { IconColorPicker } from "./IconColorPicker"

/**
 * Compatibility wrapper for the original picker name. New feature code uses
 * `IconColorPicker` directly; this keeps existing callers on the same single
 * implementation instead of preserving a second appearance editor.
 */
export function EntityAppearanceEditor(props: Parameters<typeof IconColorPicker>[0]) {
  return <IconColorPicker {...props} />
}
