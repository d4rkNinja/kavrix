import { Check } from "lucide-react"

import { Section } from "@/components/layout/section"
import { SegmentedProgress } from "@/components/matrix/matrix"
import { SecurityStatus, type SecurityStatusKind } from "@/components/security-status"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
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

const THEME_OPTIONS: Array<{
  value: AppearanceTheme
  title: string
  hint: string
  frameClass: string
  surfaceClass: string
  barClass: string
  activeClass: string
}> = [
  {
    value: "light",
    title: "Light",
    hint: "Paper",
    frameClass: "border-paper-border bg-paper-bg text-paper-fg",
    surfaceClass: "bg-paper-bg",
    barClass: "border-paper-border bg-paper-bg",
    activeClass: "bg-paper-fg",
  },
  {
    value: "dark",
    title: "Dark",
    hint: "Carbon",
    frameClass: "border-carbon-border bg-carbon-bg text-carbon-fg",
    surfaceClass: "bg-carbon-bg",
    barClass: "border-carbon-border bg-carbon-bg",
    activeClass: "bg-carbon-fg",
  },
  {
    value: "system",
    title: "System",
    hint: "Follows OS",
    frameClass: "border-border bg-background text-foreground",
    surfaceClass: "bg-background",
    barClass: "border-border bg-background",
    activeClass: "bg-foreground",
  },
]

const PRESET_OPTIONS: Array<{
  value: AppearancePreset
  title: string
  hint: string
  radiusClass: string
  displayClass: string
}> = [
  {
    value: "dot-matrix",
    title: "Dot Matrix",
    hint: "Signature Kavrix segments and display type",
    radiusClass: "rounded-lg",
    displayClass: "font-display",
  },
  {
    value: "minimal",
    title: "Minimal",
    hint: "Quieter type, plain segments",
    radiusClass: "rounded-md",
    displayClass: "font-sans font-medium",
  },
  {
    value: "terminal",
    title: "Terminal",
    hint: "Monospace emphasis, square edges",
    radiusClass: "rounded-none",
    displayClass: "font-technical",
  },
]

const ACCENT_OPTIONS: Array<{
  value: AppearanceAccent
  title: string
  swatch: string
  ring: string
}> = [
  { value: "mono", title: "Monochrome", swatch: "bg-foreground", ring: "ring-foreground" },
  { value: "signal-red", title: "Signal Red", swatch: "bg-swatch-red", ring: "ring-swatch-red" },
  { value: "phosphor-green", title: "Phosphor Green", swatch: "bg-swatch-green", ring: "ring-swatch-green" },
  { value: "amber", title: "Amber", swatch: "bg-swatch-amber", ring: "ring-swatch-amber" },
  { value: "electric-blue", title: "Electric Blue", swatch: "bg-swatch-blue", ring: "ring-swatch-blue" },
]

const INTERFACE_FONTS: Array<{ value: InterfaceFont; title: string; sample: string }> = [
  { value: "geist-sans", title: "Geist Sans", sample: "Forms, navigation, and tables" },
  { value: "inter", title: "Inter", sample: "Forms, navigation, and tables" },
  { value: "ibm-plex-sans", title: "IBM Plex Sans", sample: "Forms, navigation, and tables" },
]

const DISPLAY_FONTS: Array<{ value: DisplayFont; title: string; hint: string; sample: string }> = [
  { value: "doto", title: "Doto", hint: "Signature dot-matrix", sample: "Kavrix 042" },
  { value: "pixelify-sans", title: "Pixelify Sans", hint: "Pixel-inspired", sample: "Kavrix 042" },
  { value: "standard", title: "Standard", hint: "Uses the interface font", sample: "Kavrix 042" },
]

const TECHNICAL_FONTS: Array<{ value: TechnicalFont; title: string; sample: string }> = [
  { value: "jetbrains-mono", title: "JetBrains Mono", sample: "KXR-TECH-0192 · rev 42" },
  { value: "geist-mono", title: "Geist Mono", sample: "KXR-TECH-0192 · rev 42" },
  { value: "ibm-plex-mono", title: "IBM Plex Mono", sample: "KXR-TECH-0192 · rev 42" },
]

const FONT_SIZES: Array<{ value: FontSize; title: string }> = [
  { value: "small", title: "Small" },
  { value: "default", title: "Default" },
  { value: "large", title: "Large" },
]

const DENSITIES: Array<{ value: InterfaceDensity; title: string; hint: string }> = [
  { value: "compact", title: "Compact", hint: "Row heights, navigation, form spacing" },
  { value: "comfortable", title: "Comfortable", hint: "Balanced spacing" },
  { value: "spacious", title: "Spacious", hint: "Roomier rows and controls" },
]

const MOTIONS: Array<{ value: MotionPreference; title: string; hint: string }> = [
  { value: "full", title: "Full", hint: "Feedback animation" },
  { value: "reduced", title: "Reduced", hint: "Minimal motion" },
  { value: "off", title: "Off", hint: "No animation" },
]

function SelectedMark({ selected }: { selected: boolean }) {
  if (!selected) return null
  return (
    <span className="absolute top-2 right-2 inline-flex size-4 items-center justify-center rounded-full bg-primary text-primary-foreground">
      <Check className="size-3" aria-hidden="true" />
      <span className="sr-only">Selected</span>
    </span>
  )
}

function ChoiceCard({
  selected,
  onSelect,
  ariaLabel,
  children,
  className,
}: {
  selected: boolean
  onSelect: () => void
  ariaLabel: string
  children: React.ReactNode
  className?: string
}) {
  return (
    <button
      type="button"
      aria-label={ariaLabel}
      aria-pressed={selected}
      onClick={onSelect}
      className={cn(
        "relative grid min-w-0 gap-2 rounded-surface border p-3 text-left transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:outline-none",
        selected ? "border-primary bg-primary/5" : "border-border bg-card",
        className,
      )}
    >
      {children}
      <SelectedMark selected={selected} />
    </button>
  )
}

function ThemeMiniPreview({
  value,
}: {
  value: AppearanceTheme
}) {
  const option = THEME_OPTIONS.find((entry) => entry.value === value)
  if (!option) return null
  if (value === "system") {
    return (
      <div className={cn("grid overflow-hidden rounded-md border", option.frameClass)} aria-hidden="true">
        <div className="grid grid-cols-2">
          <div className="grid gap-1 border-r border-paper-border bg-paper-bg p-2 text-paper-fg">
            <span className="h-1.5 w-8 rounded-xs bg-paper-fg" />
            <span className="h-1.5 w-10 rounded-xs bg-paper-border" />
            <span className="h-1.5 w-6 rounded-xs bg-paper-border" />
          </div>
          <div className="grid gap-1 bg-carbon-bg p-2 text-carbon-fg">
            <span className="h-1.5 w-8 rounded-xs bg-carbon-fg" />
            <span className="h-1.5 w-10 rounded-xs bg-carbon-border" />
            <span className="h-1.5 w-6 rounded-xs bg-carbon-border" />
          </div>
        </div>
        <div className={cn("flex items-center gap-1.5 border-t px-2 py-1.5", option.barClass)}>
          <span className={cn("h-2 w-2 rounded-xs", option.activeClass)} />
          <span className="h-1.5 w-12 rounded-xs bg-current opacity-30" />
          <span className="ml-auto h-3 w-8 rounded-xs bg-current opacity-20" />
        </div>
      </div>
    )
  }
  return (
    <div className={cn("grid gap-1.5 overflow-hidden rounded-md border p-2", option.frameClass)} aria-hidden="true">
      <div className="flex items-center gap-1.5">
        <span className={cn("h-2 w-2 rounded-xs", option.activeClass)} />
        <span className="h-1.5 w-10 rounded-xs bg-current opacity-40" />
        <span className="ml-auto h-3 w-8 rounded-xs bg-current opacity-25" />
      </div>
      <div className="grid gap-1">
        <span className="h-1.5 w-16 rounded-xs bg-current opacity-25" />
        <span className="h-1.5 w-12 rounded-xs bg-current opacity-15" />
      </div>
      <div className={cn("flex gap-1 border-t pt-1.5", option.barClass)}>
        <span className={cn("h-2.5 w-8 rounded-xs", option.activeClass)} />
        <span className="h-2.5 w-8 rounded-xs bg-current opacity-20" />
      </div>
    </div>
  )
}

function PresetMiniPreview({ value }: { value: AppearancePreset }) {
  const option = PRESET_OPTIONS.find((entry) => entry.value === value)
  if (!option) return null
  return (
    <div className={cn("grid gap-1.5 border border-border bg-background p-2", option.radiusClass)} aria-hidden="true">
      <div className="flex items-baseline gap-2">
        <span className={cn("text-base leading-none", option.displayClass)}>Kavrix</span>
        <span className="h-1.5 w-10 rounded-xs bg-muted" />
      </div>
      <div className="flex gap-1">
        <span className={cn("h-3 w-8 bg-primary", option.radiusClass)} />
        <span className={cn("h-3 w-8 border border-border bg-card", option.radiusClass)} />
      </div>
    </div>
  )
}

function SegmentedRow<T extends string>({
  label,
  value,
  options,
  onChange,
  renderOption,
}: {
  label: string
  value: T
  options: Array<{ value: T; title: string }>
  onChange: (value: T) => void
  renderOption?: (option: { value: T; title: string }) => React.ReactNode
}) {
  return (
    <div className="grid gap-1.5">
      <span id={`${label.replace(/\s+/g, "-").toLowerCase()}-label`} className="text-xs text-muted-foreground">
        {label}
      </span>
      <ToggleGroup
        aria-labelledby={`${label.replace(/\s+/g, "-").toLowerCase()}-label`}
        value={[value]}
        onValueChange={(next) => {
          const chosen = next[0]
          if (chosen) onChange(chosen as T)
        }}
        variant="outline"
        size="sm"
        spacing={0}
        className="w-full max-w-full @sm:w-fit"
      >
        {options.map((option) => (
          <ToggleGroupItem
            key={option.value}
            value={option.value}
            aria-label={option.title}
            className="min-w-0 flex-1 px-3 whitespace-nowrap @sm:flex-none"
          >
            {renderOption ? renderOption(option) : option.title}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
    </div>
  )
}

/**
 * Compact live preview using clearly labeled demonstration data.
 * Every value here is a static demo constant — never engine data — and the
 * controls shown are inert: they never read or change vault data. The whole
 * item inherits the currently applied appearance tokens, so changing any
 * preference restyles this preview (and the rest of the app) immediately.
 */
/**
 * Intentionally designed miniature of the real application shell: an
 * integrated sidebar (no panel, no edge) beside the single floating
 * workspace. Built from real components at miniature sizes -- never a
 * scaled clone -- so nothing overlaps or clips at any container width.
 * Every value is a static demo constant; the controls are inert and the
 * body is aria-hidden. Tokens (theme, accent, preset, density, fonts)
 * come from the live document attributes, so every appearance setting is
 * reflected accurately.
 */
const PREVIEW_ROWS: Array<{
  name: string
  status: SecurityStatusKind
  uses: string
}> = [
  { name: "Router admin", status: "active", uses: "12" },
  { name: "Deploy key", status: "locked", uses: "4" },
  { name: "Legacy token", status: "expired", uses: "0" },
  { name: "Denied probe", status: "denied", uses: "2" },
]

const PREVIEW_NAV = [
  { label: "Credentials", active: true },
  { label: "Projects", active: false },
  { label: "Usage", active: false },
]

function AppearancePreview() {
  const { config } = useAppearance()
  return (
    <div
      role="region"
      className="overflow-hidden rounded-surface border bg-card"
      aria-label="Appearance preview (demonstration data)"
    >
      <div className="flex flex-wrap items-center gap-x-2 border-b px-3 py-2">
        <span className="text-xs font-medium text-muted-foreground">
          Preview · Demo data
        </span>
        <span className="ms-auto font-technical text-micro whitespace-nowrap text-muted-foreground">
          {config.preset} / {config.density}
        </span>
      </div>
      <div className="grid gap-3 p-3" aria-hidden="true">
        {/* Miniature shell: integrated sidebar on the outer field + the one
            floating workspace. The sidebar column claims a fixed small
            share; every label truncates inside its own cell. */}
        <div className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-2.5 @min-[22rem]:grid-cols-[6.5rem_minmax(0,1fr)]">
          <div className="grid min-w-0 content-start gap-0.5">
            <span className="flex items-center gap-1.5 px-1 pb-1 text-micro font-medium tracking-widest text-foreground">
              <span className="grid size-2 shrink-0 grid-cols-2 gap-px" aria-hidden="true">
                <span className="size-0.5 bg-primary" />
                <span className="size-0.5 bg-primary" />
                <span className="size-0.5 bg-primary" />
                <span className="size-0.5 bg-primary" />
              </span>
              <span className="truncate">Kavrix</span>
            </span>
            {PREVIEW_NAV.map((item) => (
              <span
                key={item.label}
                className={cn(
                  "flex min-w-0 items-center gap-1.5 rounded-control px-1.5 py-1 text-micro font-medium",
                  item.active
                    ? "bg-sidebar-accent text-sidebar-accent-foreground"
                    : "text-muted-foreground hover:bg-hover",
                )}
              >
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-xs",
                    item.active ? "bg-primary" : "border border-border bg-transparent",
                  )}
                />
                <span className="truncate">{item.label}</span>
              </span>
            ))}
            <span className="mt-1 flex min-w-0 items-center gap-1.5 rounded-control px-1.5 py-1 text-micro text-muted-foreground">
              <span className="size-1.5 shrink-0 border border-border bg-transparent" />
              <span className="truncate">Settings</span>
            </span>
          </div>
          <div className="grid min-w-0 content-start gap-1.5 rounded-control bg-background p-2.5 ring-1 ring-border">
            <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
              <span className="font-display text-base leading-none font-medium">
                Kavrix 042
              </span>
              <span className="min-w-0 truncate text-xs text-foreground">Credential detail</span>
            </div>
            <span className="truncate font-technical text-micro text-muted-foreground">
              KXR-DEMO-0042
            </span>
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              <span className="inline-flex h-(--density-control) items-center rounded-control bg-primary px-2.5 text-xs font-medium whitespace-nowrap text-primary-foreground">
                Inject reference
              </span>
              <span className="inline-flex h-(--density-control) items-center rounded-control border border-border px-2.5 text-xs font-medium whitespace-nowrap">
                Copy value
              </span>
            </div>
          </div>
        </div>
        {/* Credential rows: the name truncates; status and count never do. */}
        <div className="grid">
          {PREVIEW_ROWS.map((row) => (
            <div
              key={row.name}
              className="flex min-w-0 items-center gap-2 border-b py-1 text-xs last:border-0"
            >
              <span className="min-w-0 flex-1 truncate">{row.name}</span>
              <SecurityStatus status={row.status} className="shrink-0" />
              <span className="w-6 shrink-0 text-right tabular-nums text-muted-foreground">
                {row.uses}
              </span>
            </div>
          ))}
        </div>
        <div className="grid gap-1.5 border-t pt-2">
          <div className="flex h-(--density-control) min-w-0 items-center rounded-control border border-input px-2.5 text-xs text-muted-foreground dark:bg-input/30">
            <span className="truncate">Search or filter demo credentials…</span>
          </div>
          <div className="flex min-w-0 items-center gap-2 text-xs">
            <Checkbox checked readOnly tabIndex={-1} className="pointer-events-none" />
            <span className="min-w-0 flex-1 truncate">Remember this demo credential</span>
            <Switch checked readOnly tabIndex={-1} className="pointer-events-none" />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-x-4 border-t pt-2">
          <div className="grid content-start gap-0.5">
            <div className="truncate text-micro font-medium text-muted-foreground">Demo items</div>
            <div className="truncate font-display text-lg leading-none font-medium">042</div>
          </div>
          <div className="grid min-w-0 content-start gap-1">
            <div className="truncate text-micro font-medium text-muted-foreground">
              Demo progress
            </div>
            <SegmentedProgress filled={7} total={12} />
          </div>
        </div>
      </div>
      <p className="border-t px-3 py-2 text-xs text-muted-foreground">
        Demonstration only — controls here do nothing and show no vault data.
      </p>
    </div>
  )
}

export function AppearanceScreen() {
  const { config, resolvedTheme, osReducedMotion, update, reset } = useAppearance()
  const isDefault =
    JSON.stringify({ ...config, version: 0 }) ===
    JSON.stringify({ ...DEFAULT_APPEARANCE, version: 0 })

  function set<K extends keyof AppearanceConfig>(key: K, value: AppearanceConfig[K]) {
    update({ [key]: value } as Partial<AppearanceConfig>)
  }

  // Settings-only tab panel: the shell owns <Page>/<PageBody> padding, so this
  // renders a plain stacked panel (see SettingsScreen) and never nests a Page.
  return (
    <div className="grid gap-4">
      <p className="text-sm text-muted-foreground">
        Theme, type, density, and motion apply immediately and are stored locally. They never touch
        vault data.
      </p>
      {/* Side-by-side only when the workspace container (not the window)
          leaves room for a settings column AND a bounded preview column;
          below that the preview stacks full-width below the settings
          instead of squeezing both until they overlap. */}
      <div className="grid items-start gap-4 @min-[62rem]:grid-cols-[minmax(0,1fr)_21rem]">
        <div className="grid min-w-0 gap-4">
          <Section
            title="Theme"
            id="appearance-theme-section"
            description={`Currently rendering: ${resolvedTheme === "dark" ? "Carbon (dark)" : "Paper (light)"}.`}
          >
            <div className="grid gap-2 @sm:grid-cols-3" role="group" aria-label="Color theme">
              {THEME_OPTIONS.map((option) => (
                <ChoiceCard
                  key={option.value}
                  selected={config.theme === option.value}
                  onSelect={() => set("theme", option.value)}
                  ariaLabel={`${option.title} theme (${option.hint})`}
                >
                  <ThemeMiniPreview value={option.value} />
                  <span>
                    <span className="block text-sm font-medium">{option.title}</span>
                    <span className="block text-xs text-muted-foreground">{option.hint}</span>
                  </span>
                </ChoiceCard>
              ))}
            </div>
          </Section>

          <Section
            title="Visual style"
            id="appearance-preset-section"
            description="Presets share one layout and one set of tokens; only decorative geometry and type emphasis change."
          >
            <div className="grid gap-2 @sm:grid-cols-3" role="group" aria-label="Visual style">
              {PRESET_OPTIONS.map((option) => (
                <ChoiceCard
                  key={option.value}
                  selected={config.preset === option.value}
                  onSelect={() => set("preset", option.value)}
                  ariaLabel={`${option.title} visual style`}
                >
                  <PresetMiniPreview value={option.value} />
                  <span>
                    <span className="block text-sm font-medium">{option.title}</span>
                    <span className="block text-xs text-muted-foreground">{option.hint}</span>
                  </span>
                </ChoiceCard>
              ))}
            </div>
          </Section>

          <Section
            title="Accent color"
            id="appearance-accent-section"
            description="Accent affects selection, focus, and primary actions. Security statuses keep their own colors."
          >
            <div className="flex flex-wrap gap-2" role="group" aria-label="Accent color">
              {ACCENT_OPTIONS.map((option) => {
                const selected = config.accent === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    aria-label={`${option.title} accent`}
                    aria-pressed={selected}
                    onClick={() => set("accent", option.value)}
                    className="group grid justify-items-center gap-1.5 rounded-control px-1 py-1 focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:outline-none"
                  >
                    <span
                      className={cn(
                        "size-7 rounded-full transition-shadow group-hover:ring-2 group-hover:ring-ring/40 group-focus-visible:ring-2 group-focus-visible:ring-ring/60",
                        option.swatch,
                        selected && cn("ring-2 ring-offset-2 ring-offset-background", option.ring),
                      )}
                      aria-hidden="true"
                    />
                    <span className={cn("text-xs", selected ? "font-medium" : "text-muted-foreground")}>
                      {option.title}
                    </span>
                  </button>
                )
              })}
            </div>
          </Section>

          <Section
            title="Typography"
            id="appearance-typography-section"
            description="Interface type carries forms, navigation, and tables. Display type is reserved for branding and metrics; technical type is for identifiers and values."
          >
            <div className="grid gap-3">
              <SegmentedRow
                label="Interface font"
                value={config.interfaceFont}
                options={INTERFACE_FONTS.map((font) => ({ value: font.value, title: font.title }))}
                onChange={(value) => set("interfaceFont", value)}
                renderOption={(option) => (
                  <span className="truncate">
                    {INTERFACE_FONTS.find((font) => font.value === option.value)?.title}
                  </span>
                )}
              />
              <p className="truncate text-sm" aria-hidden="true">
                {INTERFACE_FONTS.find((font) => font.value === config.interfaceFont)?.sample}
              </p>
              <SegmentedRow
                label="Display font"
                value={config.displayFont}
                options={DISPLAY_FONTS.map((font) => ({ value: font.value, title: font.title }))}
                onChange={(value) => set("displayFont", value)}
              />
              <p className="truncate" aria-hidden="true">
                <span className="font-display text-lg leading-normal">
                  {DISPLAY_FONTS.find((font) => font.value === config.displayFont)?.sample}
                </span>{" "}
                <span className="text-xs text-muted-foreground">
                  {DISPLAY_FONTS.find((font) => font.value === config.displayFont)?.hint}
                </span>
              </p>
              <SegmentedRow
                label="Technical font"
                value={config.technicalFont}
                options={TECHNICAL_FONTS.map((font) => ({ value: font.value, title: font.title }))}
                onChange={(value) => set("technicalFont", value)}
              />
              <p className="truncate" aria-hidden="true">
                <span className="font-technical text-xs">
                  {TECHNICAL_FONTS.find((font) => font.value === config.technicalFont)?.sample}
                </span>
              </p>
            </div>
          </Section>

          <Section
            title="Size and density"
            id="appearance-size-section"
            description="Type size scales the whole interface; density changes row heights and spacing through shared tokens."
          >
            <div className="grid gap-3 @sm:grid-cols-2">
              <SegmentedRow
                label="Font size"
                value={config.fontSize}
                options={FONT_SIZES}
                onChange={(value) => set("fontSize", value)}
                renderOption={(option) => (
                  <span
                    className={cn(
                      option.value === "small" && "text-xs",
                      option.value === "large" && "text-base",
                    )}
                  >
                    {option.title}
                  </span>
                )}
              />
              <SegmentedRow
                label="Interface density"
                value={config.density}
                options={DENSITIES.map((density) => ({ value: density.value, title: density.title }))}
                onChange={(value) => set("density", value)}
              />
              <p className="text-xs text-muted-foreground @sm:col-span-2">
                {DENSITIES.find((density) => density.value === config.density)?.hint}
              </p>
            </div>
          </Section>

          <Section
            title="Motion"
            id="appearance-motion-section"
            description={
              osReducedMotion
                ? "Your OS requests reduced motion, which takes precedence over this setting."
                : "Motion is feedback only; security operations never wait on animation."
            }
          >
            <SegmentedRow
              label="Motion"
              value={config.motion}
              options={MOTIONS.map((motion) => ({ value: motion.value, title: motion.title }))}
              onChange={(value) => set("motion", value)}
            />
            <p className="mt-2 text-xs text-muted-foreground">
              {MOTIONS.find((motion) => motion.value === config.motion)?.hint}
            </p>
          </Section>

          <Section
            title="Reset"
            id="appearance-reset-section"
            description="Restores the default appearance. Credentials, vaults, and policies are untouched."
            actions={
              <Button type="button" variant="secondary" size="sm" onClick={reset} disabled={isDefault}>
                Reset appearance
              </Button>
            }
          >
            <p className="text-sm text-muted-foreground">
              {isDefault ? "Appearance is already at its defaults." : "Custom appearance is active."}
            </p>
          </Section>
        </div>
        <div className="min-w-0 @min-[62rem]:sticky @min-[62rem]:top-4">
          <AppearancePreview />
        </div>
      </div>
    </div>
  )
}
