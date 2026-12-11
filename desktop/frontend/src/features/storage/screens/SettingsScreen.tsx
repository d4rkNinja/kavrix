import { useEffect, useState } from "react"
import {
  Database,
  Download,
  Folder,
  Info,
  Palette,
  RefreshCw,
  ShieldAlert,
  UserRound,
} from "lucide-react"

import { Page, PageBody, PageHeader } from "@/components/layout/page"
import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { AppearanceScreen } from "@/features/appearance/screens/AppearanceScreen"
import { AboutKavrixScreen, UpdatesSettingsSection } from "@/features/updates/updates"
import type { ProfileSummary, StorageService, VaultMetadata } from "../contracts"
import {
  NameVaultDialog,
  ProfilesSection,
  RemoveProfileDialog,
  RemoveVaultDialog,
  StorageDatabaseSection,
  SwitchProfileDialog,
  SwitchVaultDialog,
  VaultsSection,
} from "./SettingsSections"
import { useSettingsData } from "./settings-data"

type Props = {
  service: StorageService
  onProfileChanged: () => void
  onVaultChanged: (vaultId?: string) => void
  settingsTabRequest?: {
    tab: "database" | "updates" | "about"
    nonce: number
  } | null
}

type SettingsTab = "database" | "profiles" | "vaults" | "appearance" | "updates" | "about"

const SETTINGS_SECTIONS: Array<{
  value: SettingsTab
  label: string
  icon: typeof Database
}> = [
  { value: "database", label: "Storage & Database", icon: Database },
  { value: "profiles", label: "Profiles", icon: UserRound },
  { value: "vaults", label: "Vault Management", icon: Folder },
  { value: "appearance", label: "Appearance", icon: Palette },
  { value: "updates", label: "Updates", icon: Download },
  { value: "about", label: "About", icon: Info },
]

/**
 * Settings shell: one page, a compact secondary navigation, and one section
 * per destination. Only destinations backed by the engine are listed:
 * storage/profile/vault management comes from the Rust storage services and
 * appearance is local preference state that never touches vault data.
 */
export function SettingsScreen({ service, onProfileChanged, onVaultChanged, settingsTabRequest }: Props) {
  const data = useSettingsData(service)
  const [tab, setTab] = useState<SettingsTab>("database")

  useEffect(() => {
    if (settingsTabRequest) setTab(settingsTabRequest.tab)
  }, [settingsTabRequest])
  const [createVaultOpen, setCreateVaultOpen] = useState(false)
  const [renameTarget, setRenameTarget] = useState<VaultMetadata | null>(null)
  const [switchProfileTarget, setSwitchProfileTarget] = useState<ProfileSummary | null>(null)
  const [removeProfileTarget, setRemoveProfileTarget] = useState<ProfileSummary | null>(null)
  const [switchVaultTarget, setSwitchVaultTarget] = useState<VaultMetadata | null>(null)
  const [removeVaultTarget, setRemoveVaultTarget] = useState<VaultMetadata | null>(null)

  const showsRefresh = tab !== "appearance" && tab !== "updates" && tab !== "about"

  return (
    <Tabs
      value={tab}
      onValueChange={(value) => setTab(value as SettingsTab)}
      className="min-h-0 flex-1 gap-0"
    >
      {/* The Page is the container: settings navigation and every section
          inside respond to the workspace width (which changes when the
          sidebar resizes), never the window width. */}
      <Page className="@container">
        <PageHeader
          title="Settings"
          description="Storage, profiles, vaults, and appearance for this installation."
          actions={
            showsRefresh ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={data.busy}
                onClick={() => void data.refresh()}
              >
                <RefreshCw aria-hidden="true" /> Refresh
              </Button>
            ) : undefined
          }
        >
          {/* Compact container width: a select. The four-tab line would
              exceed ~576px of workspace and previously scroll-clipped the
              Appearance tab against the edge. */}
          <Select
            value={tab}
            onValueChange={(value) => setTab(value as SettingsTab)}
            items={SETTINGS_SECTIONS.map((section) => ({
              value: section.value,
              label: section.label,
            }))}
          >
            <SelectTrigger aria-label="Settings sections" className="w-full min-w-0 @min-[36rem]:hidden">
              <SelectValue>
                {(value: SettingsTab | undefined) => {
                  const section = SETTINGS_SECTIONS.find((entry) => entry.value === value)
                  if (!section) return "Settings section"
                  const Icon = section.icon
                  return (
                    <>
                      <Icon aria-hidden="true" className="size-4 shrink-0" />
                      <span className="truncate">{section.label}</span>
                    </>
                  )
                }}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              {SETTINGS_SECTIONS.map((section) => {
                const Icon = section.icon
                return (
                  <SelectItem key={section.value} value={section.value}>
                    <Icon aria-hidden="true" className="size-4 shrink-0" />
                    <span className="truncate">{section.label}</span>
                  </SelectItem>
                )
              })}
            </SelectContent>
          </Select>
          <TabsList
            variant="line"
            aria-label="Settings sections"
            className="hidden max-w-full @min-[36rem]:inline-flex"
          >
            {SETTINGS_SECTIONS.map((section) => {
              const Icon = section.icon
              return (
                <TabsTrigger key={section.value} value={section.value} className="min-w-0 shrink">
                  <Icon aria-hidden="true" /> {section.label}
                </TabsTrigger>
              )
            })}
          </TabsList>
        </PageHeader>
        <PageBody>
          {data.error ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-sm"
              role="alert"
            >
              <ShieldAlert className="size-4 shrink-0 text-destructive" aria-hidden="true" />
              <span className="font-medium">Storage operation failed</span>
              <span className="text-muted-foreground">{data.error}</span>
            </div>
          ) : null}

          <TabsContent value="database" className="min-h-0 flex-1">
            <StorageDatabaseSection data={data} />
          </TabsContent>
          <TabsContent value="profiles" className="min-h-0 flex-1">
            <ProfilesSection
              data={data}
              onUseProfile={setSwitchProfileTarget}
              onRemoveProfile={setRemoveProfileTarget}
            />
          </TabsContent>
          <TabsContent value="vaults" className="min-h-0 flex-1">
            <VaultsSection
              data={data}
              onCreateVault={() => setCreateVaultOpen(true)}
              onRenameVault={setRenameTarget}
              onUseVault={setSwitchVaultTarget}
              onRemoveVault={setRemoveVaultTarget}
            />
          </TabsContent>
          <TabsContent value="appearance" className="min-h-0 flex-1">
            <AppearanceScreen />
          </TabsContent>
          <TabsContent value="updates" className="min-h-0 flex-1">
            <UpdatesSettingsSection />
          </TabsContent>
          <TabsContent value="about" className="min-h-0 flex-1">
            <AboutKavrixScreen />
          </TabsContent>
        </PageBody>
      </Page>

      <NameVaultDialog
        open={createVaultOpen}
        maxLength={128}
        busy={data.busy}
        submitLabel="Create vault"
        title="Create vault"
        description="The new vault becomes active and the default for this profile. Its contents start empty."
        initialName=""
        onOpenChange={setCreateVaultOpen}
        onSubmit={async (name) => {
          const saved = await data.run(async () => {
            await service.createVault(name)
          })
          if (saved) onVaultChanged(undefined)
          return saved
        }}
      />
      <NameVaultDialog
        open={renameTarget !== null}
        maxLength={128}
        busy={data.busy}
        submitLabel="Rename vault"
        title={renameTarget ? `Rename vault ${renameTarget.name}` : "Rename vault"}
        description="Only the label changes; the vault identity, keys, and contents are unchanged."
        initialName={renameTarget?.name ?? ""}
        onOpenChange={(open) => !open && setRenameTarget(null)}
        onSubmit={async (name) => {
          if (!renameTarget) return false
          return data.run(async () => {
            await service.renameVault(renameTarget.id, name)
          })
        }}
      />
      <SwitchProfileDialog
        profile={switchProfileTarget}
        busy={data.busy}
        onOpenChange={(open) => !open && setSwitchProfileTarget(null)}
        onConfirm={async (profile) => {
          const switched = await data.run(async () => {
            await service.useProfile(profile.id)
          })
          if (switched) onProfileChanged()
          return switched
        }}
      />
      <RemoveProfileDialog
        profile={removeProfileTarget}
        busy={data.busy}
        onOpenChange={(open) => !open && setRemoveProfileTarget(null)}
        onConfirm={async (profile) => {
          const removed = await data.run(async () => {
            await service.removeProfile(profile.id)
          })
          if (removed) onProfileChanged()
          return removed
        }}
      />
      <SwitchVaultDialog
        vault={switchVaultTarget}
        busy={data.busy}
        onOpenChange={(open) => !open && setSwitchVaultTarget(null)}
        onConfirm={async (vault) => {
          const switched = await data.run(async () => {
            await service.useVault(vault.id)
          })
          if (switched) onVaultChanged(vault.id)
          return switched
        }}
      />
      <RemoveVaultDialog
        vault={removeVaultTarget}
        busy={data.busy}
        onOpenChange={(open) => !open && setRemoveVaultTarget(null)}
        onConfirm={async (vault) => {
          return data.run(async () => {
            await service.removeVault(vault.id, vault.name, vault.vaultRevision)
          })
        }}
      />
    </Tabs>
  )
}
