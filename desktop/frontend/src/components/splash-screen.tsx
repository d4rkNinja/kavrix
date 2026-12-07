import { KavrixMark } from "@/components/kavrix-mark"
import { cn } from "@/lib/utils"
import styles from "./splash-screen.module.css"

/**
 * Startup splash. The mark, wordmark, and an indeterminate sweep animate in
 * once; `exiting` fades the whole surface out. Every animation is disabled
 * under prefers-reduced-motion, which leaves the static identity and caption.
 */
export function SplashScreen({ exiting = false }: { exiting?: boolean }) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label="Kavrix is starting"
      data-exiting={exiting ? "true" : "false"}
      className={cn(
        "flex min-h-full flex-col items-center justify-center gap-6 bg-background px-6 text-center",
        styles.root,
        exiting && styles.exiting,
      )}
    >
      <div className="flex flex-col items-center gap-3">
        <KavrixMark className={cn("size-12 text-foreground", styles.mark)} />
        <p className={cn("font-display text-2xl font-medium tracking-widest uppercase", styles.wordmark)}>Kavrix</p>
        <p className={cn("text-sm text-muted-foreground", styles.caption)}>
          Preparing your secure vault
        </p>
      </div>
      <div
        aria-hidden="true"
        className={cn("h-0.5 w-40 overflow-hidden rounded-full bg-border", styles.track)}
      >
        <span className={cn("block h-full w-1/3 rounded-full bg-primary", styles.sweep)} />
      </div>
    </div>
  )
}
