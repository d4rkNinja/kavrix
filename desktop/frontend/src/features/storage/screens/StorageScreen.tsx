import type { StorageService } from "../contracts"
import { SettingsScreen } from "./SettingsScreen"

type Props = {
  service: StorageService
  onProfileChanged: () => void
  onVaultChanged: (vaultId?: string) => void
}

/**
 * Backwards-compatible entry: Settings owns both vault storage and
 * appearance. Kept under the old name so existing imports keep working.
 */
export function StorageScreen(props: Props) {
  return <SettingsScreen {...props} />
}
