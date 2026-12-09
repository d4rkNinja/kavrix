import { lazy, Suspense, useCallback, useState } from "react"
import { RefreshCw } from "lucide-react"

import { Page, PageBody, PageHeader } from "@/components/layout/page"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { AppearanceScreen } from "@/features/appearance/screens/AppearanceScreen"
import type { StorageService } from "../contracts"

const StoragePanels = lazy(() =>
  import("./StoragePanels").then((module) => ({ default: module.StoragePanels })),
)

type Props = {
  service: StorageService
  onProfileChanged: () => void
  onVaultChanged: (vaultId?: string) => void
}

type SettingsTab = "vaults" | "appearance"

/**
 * Settings shell. Vault storage management and appearance preferences share
 * one destination with accessible tabs; appearance never requires vault access.
 */
export function SettingsScreen({ service, onProfileChanged, onVaultChanged }: Props) {
  const [tab, setTab] = useState<SettingsTab>("vaults")
  const [storageRefresh, setStorageRefresh] = useState<(() => void) | null>(null)
  const [storageBusy, setStorageBusy] = useState(false)
  const handleRefreshReady = useCallback((refresh: () => void, busy: boolean) => {
    setStorageRefresh(() => refresh)
    setStorageBusy(busy)
  }, [])
  return (
    <Tabs
      value={tab}
      onValueChange={(value) => setTab(value as SettingsTab)}
      className="min-h-0 flex-1 gap-0"
    >
      <Page>
        <PageHeader
          title="Settings"
          description="Vault storage and application appearance."
          actions={
            tab === "vaults" ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={storageBusy || !storageRefresh}
                onClick={() => storageRefresh?.()}
              >
                <RefreshCw /> Refresh
              </Button>
            ) : undefined
          }
        >
          <TabsList variant="line" aria-label="Settings sections">
            <TabsTrigger value="vaults">Vault storage</TabsTrigger>
            <TabsTrigger value="appearance">Appearance</TabsTrigger>
          </TabsList>
        </PageHeader>
        <PageBody>
          <TabsContent value="vaults" className="min-h-0 flex-1">
            <Suspense fallback={(
              <p className="flex items-center gap-2 py-3 text-sm text-muted-foreground">
                <Spinner /> Loading storage…
              </p>
            )}>
              <StoragePanels
                service={service}
                onProfileChanged={onProfileChanged}
                onVaultChanged={onVaultChanged}
                onRefreshReady={handleRefreshReady}
              />
            </Suspense>
          </TabsContent>
          <TabsContent value="appearance" className="min-h-0 flex-1">
            <AppearanceScreen />
          </TabsContent>
        </PageBody>
      </Page>
    </Tabs>
  )
}
