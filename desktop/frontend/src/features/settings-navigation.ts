export type SettingsNavigationTab = "database" | "updates" | "about"

export const SETTINGS_NAVIGATION_EVENT = "kavrix:navigate-settings"
const PENDING_SETTINGS_TAB_KEY = "kavrix.pending-settings-tab.v1"

export function requestSettingsNavigation(tab: SettingsNavigationTab) {
  window.sessionStorage.setItem(PENDING_SETTINGS_TAB_KEY, tab)
  window.dispatchEvent(new CustomEvent(SETTINGS_NAVIGATION_EVENT, { detail: { tab } }))
}

export function consumePendingSettingsNavigation(): SettingsNavigationTab | null {
  const value = window.sessionStorage.getItem(PENDING_SETTINGS_TAB_KEY)
  if (value === "database" || value === "updates" || value === "about") {
    window.sessionStorage.removeItem(PENDING_SETTINGS_TAB_KEY)
    return value
  }
  window.sessionStorage.removeItem(PENDING_SETTINGS_TAB_KEY)
  return null
}
