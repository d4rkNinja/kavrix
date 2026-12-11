/**
 * System-wide visual pickers. One implementation serves every entity
 * surface (projects, folders, tags): the color palette vocabulary, the
 * curated Lucide icon catalog, the glyph renderer, and the three picker
 * controls. Feature code must not keep private palette/icon copies.
 */
export {
  COLOR_PALETTE,
  badgeForeground,
  colorLabel,
  colorOptions,
  isHexColor,
  isPaletteColor,
  normalizeHexColor,
  safeCssColor,
  type ColorOption,
} from "./color-palette"
export {
  DEFAULT_ENTITY_ICON_ID,
  ICON_CATEGORIES,
  ICON_CATALOG,
  ICON_RECENTS_LIMIT,
  ICON_RECENTS_STORAGE_KEY,
  catalogEntry,
  iconLabel,
  iconsByCategory,
  isCatalogIconId,
  readIconRecents,
  rememberIcon,
  resolveEntityIcon,
  searchIcons,
  type IconCatalogEntry,
  type IconCategory,
} from "./icon-catalog"
export { EntityIcon } from "./EntityIcon"
export { EntityAppearancePreview } from "./EntityAppearancePreview"
export { ColorPicker } from "./ColorPicker"
export { IconPicker } from "./IconPicker"
export { IconColorPicker } from "./IconColorPicker"
export { EntityAppearanceEditor } from "./EntityAppearanceEditor"
