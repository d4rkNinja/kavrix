function channel(value: number): number {
  const normalized = value / 255
  return normalized <= 0.03928 ? normalized / 12.92 : ((normalized + 0.055) / 1.055) ** 2.4
}

function luminance(hex: string): number {
  const value = hex.replace("#", "")
  const red = channel(parseInt(value.slice(0, 2), 16))
  const green = channel(parseInt(value.slice(2, 4), 16))
  const blue = channel(parseInt(value.slice(4, 6), 16))
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue
}

function contrast(first: string, second: string): number {
  const one = luminance(first)
  const two = luminance(second)
  return (Math.max(one, two) + 0.05) / (Math.min(one, two) + 0.05)
}

/** Higher-contrast foreground for one of the approved tag palette colors. */
export function tagBadgeForeground(color: string): string {
  const dark = "#171717"
  const light = "#ffffff"
  return contrast(color, dark) >= contrast(color, light) ? dark : light
}
