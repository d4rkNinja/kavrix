import { useId } from "react"

/**
 * Lightweight dot-matrix atmosphere used only during a workspace switch.
 *
 * This component intentionally uses static SVG geometry plus one short CSS
 * scanline instead of WebGL, canvas, or an animation loop. It is mounted only
 * for the bounded transition, contains no data, and disappears immediately
 * when the view is hidden. The historical file name is retained so the lazy
 * transition import stays stable; the implementation is deliberately not a
 * gradient or ASCII renderer anymore.
 */
export default function GradientASCII({
  colors,
  cellSize = 16,
  density = 0.62,
  lightMode = false,
  className,
}: {
  colors: string[]
  cellSize?: number
  density?: number
  lightMode?: boolean
  className?: string
}) {
  const id = useId().replaceAll(":", "")
  const [background = "var(--background)", border = "var(--border)", muted = "var(--muted-foreground)", foreground = "var(--foreground)"] = colors
  const spacing = Math.max(10, cellSize)
  const dotRadius = Math.max(1, Math.min(2, spacing / 8))
  const opacity = Math.max(0.25, Math.min(0.8, density))

  return (
    <div className={`gradient-ascii-container${className ? ` ${className}` : ""}`}>
      <svg className="gradient-ascii-canvas" aria-hidden="true" focusable="false">
        <defs>
          <pattern
            id={`${id}-dots`}
            width={spacing}
            height={spacing}
            patternUnits="userSpaceOnUse"
          >
            <circle cx={dotRadius} cy={dotRadius} r={dotRadius} fill={border} opacity={opacity} />
          </pattern>
          <pattern
            id={`${id}-steps`}
            width={spacing * 6}
            height={spacing * 4}
            patternUnits="userSpaceOnUse"
          >
            <rect x={spacing} y={spacing} width={dotRadius * 2} height={dotRadius * 2} fill={muted} opacity={lightMode ? 0.45 : 0.6} />
            <rect x={spacing * 4} y={spacing * 2.5} width={dotRadius * 2} height={dotRadius * 2} fill={foreground} opacity={lightMode ? 0.18 : 0.28} />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill={background} opacity="0.82" />
        <rect width="100%" height="100%" fill={`url(#${id}-dots)`} />
        <rect width="100%" height="100%" fill={`url(#${id}-steps)`} />
      </svg>
      <span className="matrix-atmosphere-scan" />
    </div>
  )
}
