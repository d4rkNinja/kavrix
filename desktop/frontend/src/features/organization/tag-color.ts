/**
 * Tag badge foreground contrast, delegating to the shared system helper so
 * every full-surface color chip picks readable text the same way.
 * Non-hex legacy values fall back to white there instead of NaN-poisoning
 * the luminance math here.
 */
export { badgeForeground as tagBadgeForeground } from "@/components/pickers"
