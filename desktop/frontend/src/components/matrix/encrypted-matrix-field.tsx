import { useEffect, useRef } from "react"

import { shouldAnimate, useAppearance } from "@/features/appearance/context"

import { cn } from "@/lib/utils"

/**
 * Encrypted matrix field: the unlock screen's ambient background.
 *
 * A low-opacity dot grid with slow waves, faint illuminating groups, a
 * radial lift centered on the lock mark, and occasional scan pulses —
 * always in motion (no `full`/`reduced` distinction beyond the shared
 * kill switch). Not falling code: dots only swell and brighten; no
 * characters, no rain.
 *
 * Rendering is Canvas 2D at capped device-pixel ratio on a throttled
 * ~30fps loop, fully paused while the window is hidden and torn down on
 * unmount. Colors come from the live `--foreground`/`--border` tokens,
 * re-resolved on theme/accent change. Pointer proximity lifts nearby dots
 * and ripples them on press. Every secret-adjacent input stays out: the
 * canvas reads only pointer coordinates.
 *
 * Reduced/off motion (in-app setting or the OS preference) renders one
 * static frame with the base grid and none of the ambient layers.
 */

const SPACING = 26
/** Cap redraws at ~30fps: the waves are slow; 60fps would only burn battery. */
const FRAME_MS = 34
const MAX_DPR = 1.75
/** Fraction of dots carrying the perpetual faint-group shimmer. */
const GROUP_FRACTION = 0.08
/** How close the pointer must be (px) for dots to lift. */
const POINTER_RADIUS = 130
/** Ripple expansion speed (px/s) and visible band width (px). */
const RIPPLE_SPEED = 420
const RIPPLE_WIDTH = 90

type Ripple = { x: number; y: number; born: number }

type FieldModel = {
  width: number
  height: number
  cols: number
  rows: number
  base: Float32Array
  phase: Float32Array
  group: Uint8Array
  ripple: Ripple | null
  pointer: { x: number; y: number } | null
  centerX: number
  centerY: number
}

function buildModel(width: number, height: number): FieldModel {
  const cols = Math.ceil(width / SPACING) + 1
  const rows = Math.ceil(height / SPACING) + 1
  const count = cols * rows
  const base = new Float32Array(count)
  const phase = new Float32Array(count)
  const group = new Uint8Array(count)
  for (let i = 0; i < count; i += 1) {
    const x = i % cols
    const y = Math.floor(i / cols)
    // Two crossing waves plus a slow diagonal drift; each dot keeps its
    // own phase so the field reads as weather, not a marching pattern.
    base[i] =
      0.5 +
      0.28 * Math.sin(x * 0.32 + y * 0.11) +
      0.22 * Math.sin(y * 0.27 - x * 0.07)
    phase[i] = (x * 31 + y * 57) % 628 / 100
    group[i] = Math.random() < GROUP_FRACTION ? 1 : 0
  }
  return {
    width,
    height,
    cols,
    rows,
    base,
    phase,
    group,
    ripple: null,
    pointer: null,
    centerX: width / 2,
    centerY: height / 2,
  }
}

function resolveToken(name: string): string {
  if (typeof window === "undefined") return "#888888"
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  return value || "#888888"
}

type Palette = { foreground: string; border: string }

function paintField(
  ctx: CanvasRenderingContext2D,
  model: FieldModel,
  palette: Palette,
  now: number,
  animated: boolean,
): void {
  const { cols, base, phase, group, width, height } = model
  ctx.clearRect(0, 0, width, height)

  const t = now / 1000
  const scanX = animated ? ((t * 46) % (width + 320)) - 160 : -1000
  const focusRadius = Math.max(width, height) * 0.62

  for (let index = 0; index < base.length; index += 1) {
    const gx = index % cols
    const gy = Math.floor(index / cols)
    const x = gx * SPACING
    const y = gy * SPACING

    let intensity = base[index]
    if (animated) {
      intensity += 0.14 * Math.sin(t * 0.9 + phase[index])
      if (group[index] === 1) {
        // Faint group illumination: a slow breathing lift on sparse cells.
        intensity += 0.12 * (0.5 + 0.5 * Math.sin(t * 0.45 + phase[index] * 2.7))
      }
      // Radial lift around the lock mark: dots inside the focus radius
      // brighten toward the center, like light held behind keyholes.
      const dx = x - model.centerX
      const dy = y - model.centerY
      const dist = Math.sqrt(dx * dx + dy * dy)
      if (dist < focusRadius) {
        intensity += 0.08 * (1 - dist / focusRadius)
      }
      // Scan pulse: a soft band sweeping left to right, once every ~16s at
      // 46px/s across a wide window. It is a pulse, not a streak.
      const scanDist = Math.abs(x - scanX)
      if (scanDist < 110) {
        intensity += 0.1 * (1 - scanDist / 110)
      }
      if (model.pointer) {
        const pdx = x - model.pointer.x
        const pdy = y - model.pointer.y
        const pdist = Math.sqrt(pdx * pdx + pdy * pdy)
        if (pdist < POINTER_RADIUS) {
          intensity += 0.25 * (1 - pdist / POINTER_RADIUS)
        }
      }
      if (model.ripple) {
        const rdx = x - model.ripple.x
        const rdy = y - model.ripple.y
        const rdist = Math.sqrt(rdx * rdx + rdy * rdy)
        const radius = ((now - model.ripple.born) / 1000) * RIPPLE_SPEED
        const band = Math.abs(rdist - radius)
        if (band < RIPPLE_WIDTH) {
          const fade = Math.max(0, 1 - radius / (Math.max(width, height) * 0.9))
          intensity += 0.3 * (1 - band / RIPPLE_WIDTH) * fade
        }
      }
    }

    const clamped = Math.min(1, Math.max(0, intensity))
    // Base grid stays near-invisible (border color, ~7%); the wave/group/
    // pointer lifts blend toward foreground, peaking well under half
    // opacity so dots never fight the text or controls above them.
    const alpha = 0.07 + clamped * 0.3
    const radius = 0.9 + clamped * 1.1
    ctx.globalAlpha = alpha
    ctx.fillStyle = clamped > 0.55 ? palette.foreground : palette.border
    ctx.beginPath()
    ctx.arc(x, y, radius, 0, Math.PI * 2)
    ctx.fill()
  }
  ctx.globalAlpha = 1
}

export function EncryptedMatrixField({ className }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const { config, resolvedTheme, osReducedMotion } = useAppearance()
  const animated = shouldAnimate(config.motion, osReducedMotion)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext("2d", { alpha: true })
    if (!ctx) return

    let model: FieldModel | null = null
    let palette: Palette = {
      foreground: resolveToken("--foreground"),
      border: resolveToken("--border"),
    }
    let raf = 0
    let lastFrame = 0
    let disposed = false

    const resize = () => {
      const parent = canvas.parentElement
      if (!parent) return
      const rect = parent.getBoundingClientRect()
      const dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR)
      canvas.width = Math.max(1, Math.round(rect.width * dpr))
      canvas.height = Math.max(1, Math.round(rect.height * dpr))
      canvas.style.width = `${rect.width}px`
      canvas.style.height = `${rect.height}px`
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const next = buildModel(rect.width, rect.height)
      next.centerX = model?.centerX ?? rect.width / 2
      next.centerY = model?.centerY ?? rect.height / 2
      next.pointer = model?.pointer ?? null
      next.ripple = model?.ripple ?? null
      model = next
      if (!animated) {
        paintField(ctx, model, palette, performance.now(), false)
      }
    }

    const loop = (now: number) => {
      if (disposed) return
      raf = window.requestAnimationFrame(loop)
      if (now - lastFrame < FRAME_MS || document.hidden || !model) return
      lastFrame = now
      paintField(ctx, model, palette, now, true)
      if (
        model.ripple &&
        now - model.ripple.born > (Math.max(model.width, model.height) * 0.9) / RIPPLE_SPEED * 1000 + 200
      ) {
        model.ripple = null
      }
    }

    const onPointerMove = (event: PointerEvent) => {
      if (!model || !animated) return
      const rect = canvas.getBoundingClientRect()
      model.pointer = { x: event.clientX - rect.left, y: event.clientY - rect.top }
    }
    const onPointerDown = (event: PointerEvent) => {
      if (!model || !animated) return
      const rect = canvas.getBoundingClientRect()
      model.ripple = {
        x: event.clientX - rect.left,
        y: event.clientY - rect.top,
        born: performance.now(),
      }
    }
    const onPointerLeave = () => {
      if (model) model.pointer = null
    }

    resize()
    const resizeObserver = new ResizeObserver(resize)
    const parent = canvas.parentElement
    if (parent) resizeObserver.observe(parent)

    // Re-resolve tokens when theme/accent/preset change so the field follows
    // the appearance settings exactly like every other surface.
    const onThemeChange = () => {
      palette = {
        foreground: resolveToken("--foreground"),
        border: resolveToken("--border"),
      }
      if (!animated && model) {
        paintField(ctx, model, palette, performance.now(), false)
      }
    }
    const observer = new MutationObserver(onThemeChange)
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-theme", "data-accent", "data-preset"],
    })

    if (animated) {
      raf = window.requestAnimationFrame(loop)
      window.addEventListener("pointermove", onPointerMove, { passive: true })
      window.addEventListener("pointerdown", onPointerDown, { passive: true })
      document.documentElement.addEventListener("pointerleave", onPointerLeave)
    }

    return () => {
      disposed = true
      window.cancelAnimationFrame(raf)
      resizeObserver.disconnect()
      observer.disconnect()
      window.removeEventListener("pointermove", onPointerMove)
      window.removeEventListener("pointerdown", onPointerDown)
      document.documentElement.removeEventListener("pointerleave", onPointerLeave)
    }
  }, [animated, resolvedTheme, config.accent, config.preset])

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      data-testid="encrypted-matrix-field"
      className={cn("pointer-events-none absolute inset-0", className)}
    />
  )
}
