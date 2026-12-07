import { lazy, Suspense, useState } from "react"

import { Page, PageBody, PageHeader } from "@/components/layout/page"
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
        >
          <TabsList variant="line" aria-label="Settings sections">
            <TabsTrigger value="vaults">Vault storage</TabsTrigger>
            <TabsTrigger value="appearance">Appearance</TabsTrigger>
          </TabsList>
        </PageHeader>
        <PageBody className="gap-0 p-0">
          <TabsContent value="vaults" className="min-h-0 flex-1">
            <Suspense fallback={(
              <p className="flex items-center gap-2 p-5 text-sm text-muted-foreground">
                <Spinner /> Loading storage…
              </p>
            )}>
              <StoragePanels
                service={service}
                onProfileChanged={onProfileChanged}
                onVaultChanged={onVaultChanged}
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
