import { Check } from "lucide-react"
import { Section } from "@/components/layout/section"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { MatrixNumber, OutcomeStrip, SegmentedProgress } from "@/components/matrix/matrix"
import { SecurityStatus, type SecurityStatusKind } from "@/components/security-status"
import { cn } from "@/lib/utils"
import {
  DEFAULT_APPEARANCE,
  type AppearanceAccent,
  type AppearanceConfig,
  type AppearancePreset,
  type AppearanceTheme,
  type DisplayFont,
  type FontSize,
  type InterfaceDensity,
  type InterfaceFont,
  type MotionPreference,
  type TechnicalFont,
} from "../config"
import { useAppearance } from "../context"

const THEME_OPTIONS: { value: AppearanceTheme; title: string; hint: string }[] = [
  { value: "light", title: "Light", hint: "Paper" },
  { value: "dark", title: "Dark", hint: "Carbon" },
  { value: "system", title: "System", hint: "Follows OS" },
]

const PRESET_OPTIONS: { value: AppearancePreset; title: string; hint: string }[] = [
  { value: "dot-matrix", title: "Dot Matrix", hint: "Signature Kavrix experience" },
  { value: "minimal", title: "Minimal", hint: "Quieter type, plain segments" },
  { value: "terminal", title: "Terminal", hint: "Monospace emphasis, square edges" },
]

const ACCENT_OPTIONS: { value: AppearanceAccent; title: string; swatch: string }[] = [
  { value: "mono", title: "Monochrome", swatch: "bg-foreground" },
  { value: "signal-red", title: "Signal Red", swatch: "bg-swatch-red" },
  { value: "phosphor-green", title: "Phosphor Green", swatch: "bg-swatch-green" },
  { value: "amber", title: "Amber", swatch: "bg-swatch-amber" },
  { value: "electric-blue", title: "Electric Blue", swatch: "bg-swatch-blue" },
]

const INTERFACE_FONTS: { value: InterfaceFont; title: string }[] = [
  { value: "geist-sans", title: "Geist Sans" },
  { value: "inter", title: "Inter" },
  { value: "ibm-plex-sans", title: "IBM Plex Sans" },
]

const DISPLAY_FONTS: { value: DisplayFont; title: string; hint: string }[] = [
  { value: "doto", title: "Doto", hint: "Signature dot-matrix" },
  { value: "pixelify-sans", title: "Pixelify Sans", hint: "Pixel-inspired" },
  { value: "standard", title: "Standard", hint: "Uses interface font" },
]

const TECHNICAL_FONTS: { value: TechnicalFont; title: string }[] = [
  { value: "jetbrains-mono", title: "JetBrains Mono" },
  { value: "geist-mono", title: "Geist Mono" },
  { value: "ibm-plex-mono", title: "IBM Plex Mono" },
]

const FONT_SIZES: { value: FontSize; title: string }[] = [
  { value: "small", title: "Small" },
  { value: "default", title: "Default" },
  { value: "large", title: "Large" },
]

const DENSITIES: { value: InterfaceDensity; title: string }[] = [
  { value: "compact", title: "Compact" },
  { value: "comfortable", title: "Comfortable" },
  { value: "spacious", title: "Spacious" },
]

const MOTIONS: { value: MotionPreference; title: string; hint: string }[] = [
  { value: "full", title: "Full", hint: "Feedback animation" },
  { value: "reduced", title: "Reduced", hint: "Minimal motion" },
  { value: "off", title: "Off", hint: "No animation" },
]

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="grid min-w-0 gap-2">
      <Label className="text-sm font-medium">{label}</Label>
      {children}
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  )
}

/**
 * Compact live preview using clearly labeled demonstration data.
 * Every value here is a static demo constant — never engine data — and the
 * panel is explicitly marked as a preview so it cannot be mistaken for
 * real vault state.
 */
const PREVIEW_ROWS: {
  name: string
  status: SecurityStatusKind
  uses: string
}[] = [
  { name: "Router admin", status: "active", uses: "12" },
  { name: "Deploy key", status: "locked", uses: "4" },
  { name: "Legacy token", status: "expired", uses: "0" },
  { name: "Denied probe", status: "denied", uses: "2" },
]

function AppearancePreview() {
  const { config } = useAppearance()
  return (
    <div
      role="region"
      className="border border-border bg-card"
      aria-label="Appearance preview (demonstration data)"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
        <span className="text-xs font-medium text-muted-foreground">
          Preview · Demo data
        </span>
        <span className="font-technical text-micro text-muted-foreground">
          {config.preset} / {config.density}
        </span>
      </div>
      <div className="grid gap-3 p-3">
        <div className="flex flex-wrap items-end gap-3">
          <span className="font-display text-2xl leading-none font-medium">Kavrix 042</span>
          <span className="text-sm">Credential detail</span>
          <span className="font-technical text-xs text-muted-foreground">KXR-DEMO-0042 · 12:00 UTC</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm">Inject reference</Button>
          <Button size="sm" variant="secondary">
            Copy value
          </Button>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <MatrixNumber value="042" label="Demo items" />
          <div className="border border-border px-3 py-2">
            <div className="text-micro font-medium text-muted-foreground">
              Demo progress
            </div>
            <SegmentedProgress filled={7} total={12} />
          </div>
        </div>
        <OutcomeStrip
          segments={[
            { kind: "allowed", value: 9, label: "Allowed" },
            { kind: "denied", value: 2, label: "Denied" },
            { kind: "warning", value: 1, label: "Warning" },
          ]}
        />
        <table className="w-full border-collapse text-left text-xs">
          <caption className="sr-only">
            Appearance preview table with demonstration data
          </caption>
          <thead>
            <tr className="border-b text-muted-foreground">
              <th scope="col" className="py-1 pr-2 font-medium">Demo credential</th>
              <th scope="col" className="py-1 pr-2 font-medium">Status</th>
              <th scope="col" className="py-1 text-right font-medium">Uses</th>
            </tr>
          </thead>
          <tbody>
            {PREVIEW_ROWS.map((row) => (
              <tr key={row.name} className="border-b last:border-0">
                <td className="py-1 pr-2">{row.name}</td>
                <td className="py-1 pr-2">
                  <SecurityStatus status={row.status} />
                </td>
                <td className="py-1 text-right font-technical tabular-nums">{row.uses}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <nav className="grid gap-0.5 border border-border text-sm" aria-label="Preview navigation">
          <span
            aria-current="page"
            className={cn(
              "flex min-h-density-row items-center gap-2 px-2 font-medium",
              config.accent === "mono" ? "bg-muted" : "bg-primary/10",
            )}
          >
            <span
              className={cn(
                "h-2 w-2",
                config.accent === "mono" ? "bg-foreground" : "bg-primary",
              )}
              aria-hidden="true"
            />
            Credentials
            <span className="font-technical ml-auto text-xs text-muted-foreground">
              density: {config.density}
            </span>
          </span>
          <span className="flex min-h-density-row items-center gap-2 px-2 text-muted-foreground">
            <span className="h-2 w-2 border border-border" aria-hidden="true" />
            Projects
          </span>
        </nav>
      </div>
    </div>
  )
}

export function AppearanceScreen() {
  const { config, resolvedTheme, osReducedMotion, update, reset } = useAppearance()
  const isDefault = JSON.stringify({ ...config, version: 0 }) ===
    JSON.stringify({ ...DEFAULT_APPEARANCE, version: 0 })

  function set<K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) {
    update({ [key]: value } as Partial<AppearanceConfig>)
  }

  // Settings-only tab panel: the shell owns <Page>/<PageBody> padding, so this
  // renders a plain stacked panel (see SettingsScreen) and never nests a Page.
  return (
    <div className="grid gap-4">
      <p className="text-sm text-muted-foreground">
        Theme, type, density, and motion. Stored locally; never touches vault data.
      </p>
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="grid min-w-0 gap-4">
          <Section title="Theme">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3" role="group" aria-label="Color theme">
              {THEME_OPTIONS.map((option) => {
                const selected = config.theme === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => set("theme", option.value)}
                    className={cn(
                      "cursor-pointer border p-2 text-left transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none motion-reduce:transition-none",
                      selected ? "border-primary" : "border-border hover:border-muted-foreground",
                    )}
                  >
                    <span
                      className={cn(
                        "mb-2 flex h-12 items-center justify-center overflow-hidden border",
                        option.value === "light" && "border-paper-border bg-paper-bg text-paper-fg",
                        option.value === "dark" && "border-carbon-border bg-carbon-bg text-carbon-fg",
                        option.value === "system" && "border-border",
                      )}
                      aria-hidden="true"
                    >
                      {option.value === "system" ? (
                        <span className="flex h-full w-full">
                          <span className="flex w-1/2 items-center justify-center bg-paper-bg text-paper-fg">
                            <span className="font-display text-lg leading-none">Aa</span>
                          </span>
                          <span className="flex w-1/2 items-center justify-center bg-carbon-bg text-carbon-fg">
                            <span className="font-display text-lg leading-none">Aa</span>
                          </span>
                        </span>
                      ) : (
                        <span className="font-display text-lg leading-none">Aa</span>
                      )}
                    </span>
                    <span className="block text-sm font-medium">{option.title}</span>
                    <span className="block text-xs text-muted-foreground">{option.hint}</span>
                    {selected ? (
                      <span className="mt-1 inline-flex items-center gap-1 text-xs text-primary">
                        <Check className="h-3 w-3" aria-hidden="true" /> Selected
                      </span>
                    ) : null}
                  </button>
                )
              })}
            </div>
            <p className="text-xs text-muted-foreground">
              Currently rendering: {resolvedTheme === "dark" ? "Carbon (dark)" : "Paper (light)"}. Applies
              immediately, no restart.
            </p>
          </Section>

          <Section title="Visual style">
            <RadioGroup
              value={config.preset}
              onValueChange={(value) => set("preset", value as AppearancePreset)}
              aria-label="Visual style preset"
            >
              {PRESET_OPTIONS.map((option) => (
                <div
                  key={option.value}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 border p-3 transition-colors hover:bg-hover has-[:focus-visible]:border-ring has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/50 motion-reduce:transition-none",
                    config.preset === option.value ? "border-primary" : "border-border",
                  )}
                >
                  <RadioGroupItem value={option.value} id={`preset-${option.value}`} className="mt-0.5" />
                  <Label htmlFor={`preset-${option.value}`} className="cursor-pointer">
                    <span className="block text-sm font-medium">{option.title}</span>
                    <span className="block text-xs text-muted-foreground">{option.hint}</span>
                  </Label>
                </div>
              ))}
            </RadioGroup>
            <p className="text-xs text-muted-foreground">
              Presets share one layout and one set of tokens; only decorative geometry and type emphasis change.
            </p>
          </Section>

          <Section title="Accent color">
            <div className="flex flex-wrap gap-2" role="group" aria-label="Accent color">
              {ACCENT_OPTIONS.map((option) => {
                const selected = config.accent === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    title={option.title}
                    aria-label={`${option.title} accent`}
                    aria-pressed={selected}
                    onClick={() => set("accent", option.value)}
                    className={cn(
                      "relative flex h-10 w-10 cursor-pointer items-center justify-center border transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none motion-reduce:transition-none",
                      selected ? "border-primary" : "border-border hover:border-muted-foreground",
                    )}
                  >
                    <span className={cn("h-5 w-5", option.swatch)} aria-hidden="true" />
                    {selected ? (
                      <Check className="absolute size-3.5 text-primary" aria-hidden="true" />
                    ) : null}
                  </button>
                )
              })}
            </div>
            <p className="text-xs text-muted-foreground">
              Accent affects selection, focus, and primary actions. Security statuses keep their own colors.
            </p>
          </Section>

          <Section title="Typography">
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              <Field label="Interface font" hint="Navigation, forms, tables.">
                <Select value={config.interfaceFont} onValueChange={(value) => set("interfaceFont", value as InterfaceFont)}>
                  <SelectTrigger aria-label="Interface font" className="w-full">
                    <SelectValue>{INTERFACE_FONTS.find((font) => font.value === config.interfaceFont)?.title}</SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {INTERFACE_FONTS.map((font) => (
                      <SelectItem key={font.value} value={font.value}>
                        {font.title}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field label="Display font" hint="Brand, metrics, lock screen.">
                <Select value={config.displayFont} onValueChange={(value) => set("displayFont", value as DisplayFont)}>
                  <SelectTrigger aria-label="Display font" className="w-full">
                    <SelectValue>{DISPLAY_FONTS.find((font) => font.value === config.displayFont)?.title}</SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {DISPLAY_FONTS.map((font) => (
                      <SelectItem key={font.value} value={font.value}>
                        {font.title} — {font.hint}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field label="Technical font" hint="Ids, paths, logs, output.">
                <Select value={config.technicalFont} onValueChange={(value) => set("technicalFont", value as TechnicalFont)}>
                  <SelectTrigger aria-label="Technical font" className="w-full">
                    <SelectValue>{TECHNICAL_FONTS.find((font) => font.value === config.technicalFont)?.title}</SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {TECHNICAL_FONTS.map((font) => (
                      <SelectItem key={font.value} value={font.value}>
                        {font.title}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            </div>
            <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border border-border bg-muted/40 p-2">
              <span className="font-display text-lg leading-normal">Kavrix display</span>
              <span className="text-sm leading-normal">Interface body text</span>
              <span className="font-technical text-xs leading-normal text-muted-foreground">
                KXR-TECH-0192
              </span>
            </p>
          </Section>

          <Section title="Size and density">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Font size">
                <ToggleGroup
                  value={[config.fontSize]}
                  onValueChange={(value) => {
                    const next = value[0]
                    if (next === "small" || next === "default" || next === "large") {
                      set("fontSize", next)
                    }
                  }}
                  variant="outline"
                  size="sm"
                  aria-label="Font size"
                  className="flex flex-wrap"
                >
                  {FONT_SIZES.map((size) => (
                    <ToggleGroupItem key={size.value} value={size.value}>
                      {size.title}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              </Field>
              <Field label="Interface density" hint="Row heights, nav items, form spacing.">
                <ToggleGroup
                  value={[config.density]}
                  onValueChange={(value) => {
                    const next = value[0]
                    if (next === "compact" || next === "comfortable" || next === "spacious") {
                      set("density", next)
                    }
                  }}
                  variant="outline"
                  size="sm"
                  aria-label="Interface density"
                  className="flex flex-wrap"
                >
                  {DENSITIES.map((density) => (
                    <ToggleGroupItem key={density.value} value={density.value}>
                      {density.title}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              </Field>
            </div>
          </Section>

          <Section title="Motion">
            <ToggleGroup
              value={[config.motion]}
              onValueChange={(value) => {
                const next = value[0]
                if (next === "full" || next === "reduced" || next === "off") {
                  set("motion", next)
                }
              }}
              variant="outline"
              size="sm"
              aria-label="Motion"
              className="flex flex-wrap"
            >
              {MOTIONS.map((motion) => (
                <ToggleGroupItem key={motion.value} value={motion.value}>
                  {motion.title}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            <p className="text-xs text-muted-foreground">
              {osReducedMotion
                ? "Your OS requests reduced motion, which takes precedence over this setting."
                : "Motion is feedback only; security operations never wait on animation."}
            </p>
          </Section>

          <Section title="Reset">
            <div className="flex items-center gap-3">
              <Button variant="secondary" onClick={reset} disabled={isDefault}>
                Reset appearance
              </Button>
              <p className="text-xs text-muted-foreground">
                Restores defaults. Credentials, vaults, and policies are untouched.
              </p>
            </div>
          </Section>
        </div>
        <div className="lg:sticky lg:top-4 lg:self-start">
          <AppearancePreview />
        </div>
      </div>
    </div>
  )
}
