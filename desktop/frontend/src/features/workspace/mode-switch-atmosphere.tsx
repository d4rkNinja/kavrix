import { lazy, Suspense, useEffect, useMemo, useState } from "react"

import { shouldAnimate, useAppearance } from "@/features/appearance/context"

const GradientASCII = lazy(() => import("@/components/gradient-ascii/GradientASCII"))

/**
 * Full-window dot-matrix atmosphere for a Credentials/Projects switch.
 *
 * Mounted only while a switch runs (plus a short linger), so the SVG surface
 * never burns idle frames. It covers the sidebar and title bar by design, is
 * pointer-transparent, and is skipped entirely under reduced motion or when
 * the motion preference is reduced/off. Colors come from the live theme tokens.
 */
function readToken(name: string): string {
  if (typeof window === "undefined") return ""
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

export function ModeSwitchAtmosphere({ active }: { active: boolean }) {
  const { config, resolvedTheme, osReducedMotion } = useAppearance()
  const animate = shouldAnimate(config.motion, osReducedMotion)
  const [lingering, setLingering] = useState(false)

  useEffect(() => {
    if (active) {
      setLingering(true)
      return
    }
    // Let the light finish after the workspace commit instead of cutting it.
    const timer = window.setTimeout(() => setLingering(false), 120)
    return () => window.clearTimeout(timer)
  }, [active])

  const visible = animate && (active || lingering)

  const colors = useMemo(() => {
    if (!visible) return []
    // Strictly monochrome: the atmosphere never borrows the accent color.
    const palette = ["--background", "--border", "--muted-foreground", "--foreground"]
      .map(readToken)
      .filter(Boolean)
    return palette.length >= 2
      ? palette
      : ["#090909", "#292929", "#A3A3A3", "#F0F0F0"]
  }, [visible, resolvedTheme])

  if (!visible || colors.length < 2) return null

  return (
    <div
      className="pointer-events-none fixed inset-0 z-(--layer-modal) overflow-hidden"
      aria-hidden="true"
      data-testid="mode-switch-atmosphere"
    >
      <Suspense fallback={null}>
        <GradientASCII
          colors={colors}
          cellSize={16}
          density={0.62}
          lightMode={resolvedTheme === "light"}
        />
      </Suspense>
    </div>
  )
}
