import type { LucideIcon } from "lucide-react"
import {
  AppWindow,
  Archive,
  Bell,
  Blocks,
  Bookmark,
  Bot,
  Box,
  Boxes,
  Braces,
  BrainCircuit,
  Bug,
  Building,
  Cable,
  Calendar,
  Clock,
  Cloud,
  CloudCog,
  CloudDownload,
  CloudUpload,
  Code,
  CodeXml,
  Compass,
  Component,
  Container,
  Cpu,
  Cylinder,
  Database,
  DatabaseZap,
  Earth,
  Eye,
  File,
  FileCode,
  FileText,
  FlaskConical,
  Folder,
  FolderCode,
  FolderGit2,
  FolderLock,
  FolderOpen,
  GitBranch,
  GitPullRequest,
  Globe,
  GlobeLock,
  Hammer,
  HardDrive,
  Heart,
  House,
  KeyRound,
  Laptop,
  Layers,
  LayoutGrid,
  Leaf,
  Lock,
  Mail,
  MapPin,
  MessageSquare,
  MessagesSquare,
  Monitor,
  Network,
  Package,
  Puzzle,
  Radio,
  RadioTower,
  Rocket,
  Router,
  Satellite,
  ScanFace,
  Server,
  ServerCog,
  Settings,
  Settings2,
  Shapes,
  Shield,
  ShieldCheck,
  Sparkles,
  SquareTerminal,
  Star,
  Table,
  Tag,
  Terminal,
  TestTube,
  TreePine,
  User,
  Users,
  Warehouse,
  Webhook,
  Workflow,
  Wrench,
  Zap,
} from "lucide-react"

/**
 * Curated Lucide icon catalog for entity identity (projects, folders).
 *
 * The engine stores `icon` as an opaque optional string of at most 64 bytes
 * with no format validation, so the stored identifier is the lowercase
 * Lucide icon name (`server`, `folder-code`, …). This catalog is the single
 * place that maps those stable identifiers to glyph components: render
 * sites resolve through `resolveEntityIcon` and fall back to a safe default
 * glyph for any legacy free-text value instead of rendering the raw string
 * or crashing. Users never type identifiers; the picker only ever emits
 * catalog ids or the empty-string "no icon" sentinel.
 *
 * The catalog is deliberately curated (~80 icons across the product
 * categories) and imported by name, so unused Lucide icons never enter the
 * bundle. Every component below was verified against the installed
 * lucide-react 1.84.0 type declarations.
 */

/** Picker categories in display order. */
export const ICON_CATEGORIES = [
  "Development",
  "Infrastructure",
  "Security",
  "Database",
  "Cloud",
  "Files",
  "Communication",
  "General",
] as const

export type IconCategory = (typeof ICON_CATEGORIES)[number]

export interface IconCatalogEntry {
  /** Stable stored identifier: lowercase Lucide name, e.g. `folder-code`. */
  id: string
  /** Human-readable name shown in tooltips and accessible labels. */
  label: string
  /** Search keywords beyond the label (aliases users might type). */
  keywords: string[]
  category: IconCategory
  component: LucideIcon
}

/** Default glyph id for entities with no icon or an unrecognized legacy value. */
export const DEFAULT_ENTITY_ICON_ID = "folder-git-2"

function entry(
  id: string,
  label: string,
  category: IconCategory,
  component: LucideIcon,
  keywords: string[] = [],
): IconCatalogEntry {
  return { id, label, category, component, keywords }
}

/** The full curated catalog, grouped by category for the picker grid. */
export const ICON_CATALOG: IconCatalogEntry[] = [
  // Development
  entry("terminal", "Terminal", "Development", Terminal, ["cli", "console", "shell"]),
  entry("square-terminal", "Terminal window", "Development", SquareTerminal, ["console", "cli"]),
  entry("code", "Code", "Development", Code, ["programming", "source"]),
  entry("code-xml", "Code brackets", "Development", CodeXml, ["markup", "html", "xml"]),
  entry("braces", "Braces", "Development", Braces, ["json", "object", "syntax"]),
  entry("git-branch", "Git branch", "Development", GitBranch, ["version control", "repo"]),
  entry("git-pull-request", "Git pull request", "Development", GitPullRequest, ["merge", "review"]),
  entry("bug", "Bug", "Development", Bug, ["debug", "issue", "defect"]),
  entry("flask-conical", "Flask", "Development", FlaskConical, ["test", "experiment"]),
  entry("test-tube", "Test tube", "Development", TestTube, ["testing", "lab"]),
  entry("hammer", "Hammer", "Development", Hammer, ["build", "compile"]),
  entry("wrench", "Wrench", "Development", Wrench, ["tools", "settings", "repair"]),
  entry("workflow", "Workflow", "Development", Workflow, ["pipeline", "automation", "ci"]),
  entry("bot", "Bot", "Development", Bot, ["agent", "ai", "automation"]),
  entry("brain-circuit", "AI circuit", "Development", BrainCircuit, ["ai", "machine learning", "neural"]),
  entry("blocks", "Blocks", "Development", Blocks, ["plugins", "extensions", "modules"]),
  entry("component", "Component", "Development", Component, ["ui", "widget"]),
  entry("app-window", "App window", "Development", AppWindow, ["application", "desktop"]),
  entry("file-code", "Code file", "Development", FileCode, ["source file"]),
  entry("sparkles", "Sparkles", "Development", Sparkles, ["ai", "new", "feature"]),

  // Infrastructure
  entry("server", "Server", "Infrastructure", Server, ["backend", "host", "machine"]),
  entry("server-cog", "Server settings", "Infrastructure", ServerCog, ["admin", "configuration"]),
  entry("network", "Network", "Infrastructure", Network, ["topology", "nodes", "lan"]),
  entry("globe", "Globe", "Infrastructure", Globe, ["internet", "web", "world"]),
  entry("earth", "Earth", "Infrastructure", Earth, ["world", "region", "global"]),
  entry("router", "Router", "Infrastructure", Router, ["gateway", "routing"]),
  entry("cable", "Cable", "Infrastructure", Cable, ["connection", "link"]),
  entry("cpu", "CPU", "Infrastructure", Cpu, ["processor", "compute"]),
  entry("hard-drive", "Hard drive", "Infrastructure", HardDrive, ["disk", "storage", "volume"]),
  entry("layers", "Layers", "Infrastructure", Layers, ["stack", "tiers"]),
  entry("box", "Box", "Infrastructure", Box, ["package", "unit"]),
  entry("boxes", "Boxes", "Infrastructure", Boxes, ["packages", "inventory"]),
  entry("container", "Container", "Infrastructure", Container, ["docker", "runtime"]),
  entry("warehouse", "Warehouse", "Infrastructure", Warehouse, ["storage", "depot"]),
  entry("satellite", "Satellite", "Infrastructure", Satellite, ["uplink", "remote"]),
  entry("radio-tower", "Radio tower", "Infrastructure", RadioTower, ["broadcast", "signal", "antenna"]),
  entry("laptop", "Laptop", "Infrastructure", Laptop, ["machine", "workstation"]),
  entry("monitor", "Monitor", "Infrastructure", Monitor, ["display", "screen"]),
  entry("settings", "Settings gear", "Infrastructure", Settings, ["configuration", "config"]),
  entry("settings-2", "Settings sliders", "Infrastructure", Settings2, ["controls", "tuning"]),
  entry("compass", "Compass", "Infrastructure", Compass, ["navigation", "direction"]),
  entry("map-pin", "Map pin", "Infrastructure", MapPin, ["location", "region"]),
  entry("building", "Building", "Infrastructure", Building, ["office", "company", "organization"]),
  entry("house", "House", "Infrastructure", House, ["home", "local"]),

  // Security
  entry("shield", "Shield", "Security", Shield, ["protection", "defense"]),
  entry("shield-check", "Shield check", "Security", ShieldCheck, ["verified", "secure", "compliant"]),
  entry("lock", "Lock", "Security", Lock, ["encryption", "private"]),
  entry("key-round", "Key", "Security", KeyRound, ["secret", "credential", "access"]),
  entry("eye", "Eye", "Security", Eye, ["visibility", "monitoring", "audit"]),
  entry("scan-face", "Face scan", "Security", ScanFace, ["biometric", "identity"]),
  entry("globe-lock", "Locked globe", "Security", GlobeLock, ["vpn", "private network"]),

  // Database
  entry("database", "Database", "Database", Database, ["sql", "store", "db"]),
  entry("database-zap", "Database fast", "Database", DatabaseZap, ["sql", "performance"]),
  entry("table", "Table", "Database", Table, ["rows", "schema", "records"]),
  entry("cylinder", "Cylinder", "Database", Cylinder, ["storage", "disk"]),

  // Cloud
  entry("cloud", "Cloud", "Cloud", Cloud, ["hosted", "remote", "saas"]),
  entry("cloud-upload", "Cloud upload", "Cloud", CloudUpload, ["deploy", "publish"]),
  entry("cloud-download", "Cloud download", "Cloud", CloudDownload, ["fetch", "sync down"]),
  entry("cloud-cog", "Cloud settings", "Cloud", CloudCog, ["cloud config", "managed"]),

  // Files
  entry("folder", "Folder", "Files", Folder, ["directory"]),
  entry("folder-open", "Open folder", "Files", FolderOpen, ["directory", "expanded"]),
  entry("folder-git-2", "Folder with branch", "Files", FolderGit2, ["repository", "repo", "project"]),
  entry("folder-code", "Code folder", "Files", FolderCode, ["source", "repository"]),
  entry("folder-lock", "Locked folder", "Files", FolderLock, ["private", "secure folder"]),
  entry("file", "File", "Files", File, ["document"]),
  entry("file-text", "Text file", "Files", FileText, ["document", "text", "readme"]),
  entry("archive", "Archive", "Files", Archive, ["backup", "zip", "bundle"]),
  entry("package", "Package", "Files", Package, ["artifact", "build output"]),

  // Communication
  entry("mail", "Mail", "Communication", Mail, ["email", "inbox"]),
  entry("message-square", "Chat bubble", "Communication", MessageSquare, ["chat", "support"]),
  entry("messages-square", "Chat bubbles", "Communication", MessagesSquare, ["discussion", "forum"]),
  entry("bell", "Bell", "Communication", Bell, ["alerts", "notifications"]),
  entry("webhook", "Webhook", "Communication", Webhook, ["events", "callback", "integration"]),
  entry("radio", "Radio", "Communication", Radio, ["streaming", "signal"]),

  // General
  entry("layout-grid", "Grid", "General", LayoutGrid, ["apps", "dashboard", "overview"]),
  entry("shapes", "Shapes", "General", Shapes, ["misc", "assorted"]),
  entry("star", "Star", "General", Star, ["favorite", "important"]),
  entry("heart", "Heart", "General", Heart, ["favorite", "health"]),
  entry("zap", "Lightning bolt", "General", Zap, ["fast", "energy", "power"]),
  entry("rocket", "Rocket", "General", Rocket, ["launch", "deploy", "release"]),
  entry("leaf", "Leaf", "General", Leaf, ["nature", "environment", "green"]),
  entry("tree-pine", "Pine tree", "General", TreePine, ["nature", "forest"]),
  entry("tag", "Tag", "General", Tag, ["label", "marker"]),
  entry("bookmark", "Bookmark", "General", Bookmark, ["saved", "marker"]),
  entry("users", "Users", "General", Users, ["team", "people", "group"]),
  entry("user", "User", "General", User, ["person", "account"]),
  entry("calendar", "Calendar", "General", Calendar, ["schedule", "dates"]),
  entry("clock", "Clock", "General", Clock, ["time", "schedule"]),
  entry("puzzle", "Puzzle piece", "General", Puzzle, ["extension", "integration"]),
]

/** Case-insensitive lookup by stored identifier. */
const BY_ID = new Map(ICON_CATALOG.map((icon) => [icon.id, icon]))

/** True when `id` names a glyph in the curated catalog. */
export function isCatalogIconId(id: string | undefined | null): boolean {
  return !!id && BY_ID.has(id.trim().toLowerCase())
}

/** Catalog entry for a stored identifier, or `undefined` for legacy values. */
export function catalogEntry(id: string | undefined | null): IconCatalogEntry | undefined {
  if (!id) return undefined
  return BY_ID.get(id.trim().toLowerCase())
}

/**
 * Resolve any stored icon value to a renderable glyph: the catalog
 * component for known identifiers, otherwise the default entity glyph.
 * Legacy free-text values (anything outside the catalog) therefore render
 * the default glyph instead of leaking raw text into the UI.
 */
export function resolveEntityIcon(id: string | undefined | null): LucideIcon {
  return catalogEntry(id)?.component ?? FolderGit2
}

/** Human-readable name for a stored icon value; legacy text reads as "Custom icon". */
export function iconLabel(id: string | undefined | null): string {
  if (!id || !id.trim()) return "No icon"
  return catalogEntry(id)?.label ?? "Custom icon"
}

/**
 * Filter the catalog by a search query across labels, keywords, and ids.
 * An empty query returns the full catalog. Matching is case-insensitive
 * substring over the combined searchable text.
 */
export function searchIcons(query: string): IconCatalogEntry[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return ICON_CATALOG
  return ICON_CATALOG.filter((icon) =>
    `${icon.label} ${icon.id} ${icon.keywords.join(" ")}`.toLowerCase().includes(needle),
  )
}

/**
 * Group catalog entries by category in `ICON_CATEGORIES` order, preserving
 * catalog order within each group. Empty groups are omitted (the picker
 * hides them while searching).
 */
export function iconsByCategory(
  icons: IconCatalogEntry[],
): Array<{ category: IconCategory; items: IconCatalogEntry[] }> {
  const groups: Array<{ category: IconCategory; items: IconCatalogEntry[] }> = []
  for (const category of ICON_CATEGORIES) {
    const items = icons.filter((icon) => icon.category === category)
    if (items.length > 0) groups.push({ category, items })
  }
  return groups
}

// ---------------------------------------------------------------------------
// LocalStorage recents (non-sensitive presentation preference only)
// ---------------------------------------------------------------------------

/** Presentation-only preference key; never touches vault data or secrets. */
export const ICON_RECENTS_STORAGE_KEY = "kavrix.icon-recents.v1"

/** Maximum remembered recent icons (most-recent-first). */
export const ICON_RECENTS_LIMIT = 8

function readRecents(): string[] {
  try {
    const raw = window.localStorage.getItem(ICON_RECENTS_STORAGE_KEY)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.filter(
      (value): value is string => typeof value === "string" && BY_ID.has(value),
    )
  } catch {
    return []
  }
}

/** Recently selected icon ids, most recent first. Empty when unavailable. */
export function readIconRecents(): string[] {
  try {
    return readRecents().slice(0, ICON_RECENTS_LIMIT)
  } catch {
    return []
  }
}

/** Record an icon as recently used (deduplicated, most-recent-first, capped). */
export function rememberIcon(id: string): void {
  try {
    const normalized = id.trim().toLowerCase()
    if (!BY_ID.has(normalized)) return
    const next = [normalized, ...readRecents().filter((recent) => recent !== normalized)]
    window.localStorage.setItem(
      ICON_RECENTS_STORAGE_KEY,
      JSON.stringify(next.slice(0, ICON_RECENTS_LIMIT)),
    )
  } catch {
    // Storage unavailable (private mode, quota) — recents are best-effort.
  }
}
