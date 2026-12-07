import { cn } from "@/lib/utils"
import styles from "./kavrix-mark.module.css"

/**
 * The Kavrix shield-vault mark.
 *
 * The supplied artwork is a single-color PNG with transparency, so it is
 * painted as a mask over `currentColor` instead of being embedded as an image:
 * the mark follows the theme foreground (near-black on light, near-white on
 * dark) and any accent context, without a second asset per theme.
 */
export function KavrixMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-block shrink-0 bg-current", styles.mark, className)}
    />
  )
}
