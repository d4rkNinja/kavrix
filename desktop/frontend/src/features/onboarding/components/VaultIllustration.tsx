import { cn } from "@/lib/utils"
import styles from "./vault-illustration.module.css"

/**
 * Restrained monochrome vault geometry for the welcome step.
 *
 * Pure inline SVG with `currentColor` so it follows the theme, plus one slow
 * scan line. The scan is decorative only and stops entirely under reduced
 * motion; it never implies that a security check is running.
 */
export function VaultIllustration({ className }: { className?: string }) {
  return (
    <div
      aria-hidden="true"
      className={cn("relative text-foreground", className)}
    >
      <svg
        viewBox="0 0 240 240"
        className="size-full"
        fill="none"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <rect
          x="20"
          y="20"
          width="200"
          height="200"
          rx="48"
          strokeOpacity="0.1"
        />
        <rect
          x="40"
          y="40"
          width="160"
          height="160"
          rx="36"
          strokeOpacity="0.16"
          strokeDasharray="2 7"
        />
        <path
          d="M120 62 170 82v40c0 30-21 48-50 60-29-12-50-30-50-60V82Z"
          strokeOpacity="0.6"
          strokeWidth="1.5"
        />
        <path
          d="M120 80 154 94v28c0 21-15 34-34 44-19-10-34-23-34-44V94Z"
          strokeOpacity="0.28"
        />
        <circle cx="120" cy="116" r="8" strokeOpacity="0.75" />
        <path d="M120 124v18" strokeOpacity="0.75" />
        <path d="M20 120h12M208 120h12M120 20v12M120 208v12" strokeOpacity="0.25" />
        <g clipPath="url(#vault-clip)">
          <g className={styles.scan}>
            <rect x="20" y="0" width="200" height="1" fill="currentColor" opacity="0.35" />
          </g>
        </g>
        <defs>
          <clipPath id="vault-clip">
            <rect x="20" y="20" width="200" height="200" rx="48" />
          </clipPath>
        </defs>
      </svg>
    </div>
  )
}
