import { useCallback, useEffect, useState } from "react"
import { Database, Plus, RefreshCw, Trash2 } from "lucide-react"

import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { MetadataList, MetadataRow } from "@/components/layout/metadata"
import { Spinner } from "@/components/ui/spinner"
import type { DatabaseStatus, ProfileSummary, StorageService, VaultMetadata } from "../contracts"

type Props = {
  service: StorageService
  onProfileChanged: () => void
  onVaultChanged: (vaultId?: string) => void
}

type PendingRemoval =
  | { kind: "profile"; profile: ProfileSummary }
  | { kind: "vault"; vault: VaultMetadata }

export function StoragePanels({ service, onProfileChanged, onVaultChanged }: Props) {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([])
  const [vaults, setVaults] = useState<VaultMetadata[]>([])
  const [vaultsError, setVaultsError] = useState<string | null>(null)
  const [database, setDatabase] = useState<DatabaseStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [newVault, setNewVault] = useState("")
  const [renames, setRenames] = useState<Record<string, string>>({})
  const [pendingRemoval, setPendingRemoval] = useState<PendingRemoval | null>(null)
  const [removing, setRemoving] = useState(false)

  const refresh = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const [nextProfiles, nextDatabase, vaultsResult] = await Promise.all([
        service.listProfiles(),
        service.databaseStatus(),
        service.listVaults().then(
          (nextVaults) => ({ vaults: nextVaults, error: null as string | null }),
          (cause: unknown) => ({
            vaults: [] as VaultMetadata[],
            error: cause instanceof Error ? cause.message : "Vaults could not be loaded.",
          }),
        ),
      ])
      setProfiles(nextProfiles)
      setDatabase(nextDatabase)
      setVaults(vaultsResult.vaults)
      setVaultsError(vaultsResult.error)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Storage status could not be loaded.")
    } finally {
      setBusy(false)
    }
  }, [service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  async function run(action: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await action()
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The storage operation failed.")
    } finally {
      setBusy(false)
    }
  }

  async function confirmRemoval() {
    if (!pendingRemoval) return
    const target = pendingRemoval
    setRemoving(true)
    setBusy(true)
    setError(null)
    try {
      if (target.kind === "profile") {
        await service.removeProfile(target.profile.id)
        onProfileChanged()
      } else {
        await service.removeVault(target.vault.id, target.vault.name, target.vault.vaultRevision)
      }
      setPendingRemoval(null)
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The item could not be removed.")
      setPendingRemoval(null)
    } finally {
      setRemoving(false)
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 px-5 py-4 lg:px-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold">Storage and profiles</h2>
          <p className="text-sm text-muted-foreground">
            Non-secret database routing, authenticated vault lifecycle, and profile selection.
          </p>
        </div>
        <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
          <RefreshCw /> Refresh
        </Button>
      </div>

      {error ? (
        <Alert variant="destructive">
          <AlertTitle>Storage operation failed</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      <section aria-labelledby="storage-database-heading" className="grid gap-2">
        <div>
          <h2 id="storage-database-heading" className="flex items-center gap-2 text-base font-semibold">
            <Database className="size-4" aria-hidden="true" /> Database
          </h2>
          <p className="text-xs text-muted-foreground">
            Structural status never exposes plaintext or connection secrets.
          </p>
        </div>
        {database ? (
          <MetadataList>
            <MetadataRow label="Backend" value={database.backend} />
            <MetadataRow
              label="Database state"
              value={database.databasePresent ? "Present" : "Not readable"}
            />
            <MetadataRow label="Profile" value={database.profileId} />
            <MetadataRow label="Location" value={database.storageLocation} mono />
            <MetadataRow label="Database id" value={database.databaseId ?? "unbound"} mono />
            <MetadataRow label="Revision" value={database.databaseRevision ?? "unknown"} />
            <MetadataRow label="Vaults" value={database.vaultCount ?? "unknown"} />
            <MetadataRow label="Detail" value={database.detail} />
          </MetadataList>
        ) : busy ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground">
            <Spinner /> Loading database status…
          </p>
        ) : (
          <Alert>
            <AlertTitle>Database status unavailable</AlertTitle>
            <AlertDescription>
              The current storage status could not be read. No plaintext or connection secret is exposed.
            </AlertDescription>
            <AlertAction>
              <Button type="button" variant="outline" size="sm" onClick={() => void refresh()}>
                Retry
              </Button>
            </AlertAction>
          </Alert>
        )}
      </section>

      <section aria-labelledby="storage-profiles-heading" className="grid gap-2">
        <div>
          <h2 id="storage-profiles-heading" className="text-base font-semibold">Profiles</h2>
          <p className="text-xs text-muted-foreground">
            Removing a profile unregisters the route and preserves the underlying encrypted database.
          </p>
        </div>
        {profiles.length === 0 ? (
          busy ? (
            <p className="flex items-center gap-2 rounded-lg border p-4 text-sm text-muted-foreground">
              <Spinner /> Loading profiles…
            </p>
          ) : (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No profiles registered</EmptyTitle>
                <EmptyDescription>
                  Register or select a storage profile before managing vault routing.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )
        ) : (
          <ul className="divide-y rounded-lg border">
            {profiles.map((profile) => (
              <li key={profile.id} className="grid gap-2 p-4 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{profile.id}</span>
                  {profile.current ? <Badge variant="secondary">current</Badge> : null}
                  <span className="text-xs text-muted-foreground">{profile.storage.kind}</span>
                </div>
                <div className="text-xs break-all text-muted-foreground">{profile.keyFile}</div>
                <div className="flex flex-wrap gap-2">
                  {!profile.current ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void run(async () => { await service.useProfile(profile.id); onProfileChanged() })}
                    >
                      Use profile
                    </Button>
                  ) : null}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => setPendingRemoval({ kind: "profile", profile })}
                  >
                    <Trash2 /> Remove profile
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-labelledby="storage-vaults-heading" className="grid gap-3">
        <div>
          <h2 id="storage-vaults-heading" className="text-base font-semibold">Vaults</h2>
          <p className="text-xs text-muted-foreground">
            Vault operations are authenticated by the current unlocked owner context.
          </p>
        </div>

        <div className="flex max-w-xl flex-wrap items-end gap-2">
          <div className="grid min-w-48 flex-1 gap-1.5">
            <Label htmlFor="new-vault-name">New vault name</Label>
            <Input
              id="new-vault-name"
              value={newVault}
              onChange={(event) => setNewVault(event.target.value)}
              maxLength={256}
            />
          </div>
          <Button
            type="button"
            disabled={busy || newVault.trim().length === 0}
            onClick={() => void run(async () => { await service.createVault(newVault.trim()); setNewVault(""); onVaultChanged(undefined) })}
          >
            <Plus /> Create vault
          </Button>
        </div>

        {vaultsError ? (
          <Alert variant="destructive">
            <AlertTitle>Vaults could not be loaded</AlertTitle>
            <AlertDescription>{vaultsError}</AlertDescription>
            <AlertAction>
              <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
                Retry
              </Button>
            </AlertAction>
          </Alert>
        ) : vaults.length === 0 ? (
          busy ? (
            <p className="flex items-center gap-2 rounded-lg border p-4 text-sm text-muted-foreground">
              <Spinner /> Loading vaults…
            </p>
          ) : (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No vaults registered</EmptyTitle>
                <EmptyDescription>
                  Create a vault to store encrypted credentials, notes, folders, tags, and projects.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )
        ) : (
          <ul className="divide-y rounded-lg border">
            {vaults.map((vault) => (
              <li key={vault.id} className="grid gap-2 p-4 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{vault.name}</span>
                  {vault.active ? <Badge variant="secondary">active</Badge> : null}
                  {vault.default ? <Badge variant="outline">default</Badge> : null}
                </div>
                <div className="text-xs text-muted-foreground tabular-nums">
                  {vault.credentialCount} credentials · {vault.folderCount} folders · {vault.tagCount} tags · {vault.noteCount} notes
                </div>
                <div className="font-mono text-xs break-all text-muted-foreground">
                  {vault.id} · revision {vault.vaultRevision}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {!vault.active ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void run(async () => { await service.useVault(vault.id); onVaultChanged(vault.id) })}
                    >
                      Use vault
                    </Button>
                  ) : null}
                  <Input
                    aria-label={`Rename ${vault.name}`}
                    placeholder="New name"
                    value={renames[vault.id] ?? ""}
                    onChange={(event) => setRenames((current) => ({ ...current, [vault.id]: event.target.value }))}
                    className="h-7 w-36"
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy || !(renames[vault.id] ?? "").trim()}
                    onClick={() => void run(async () => {
                      await service.renameVault(vault.id, (renames[vault.id] ?? "").trim())
                      setRenames((current) => ({ ...current, [vault.id]: "" }))
                    })}
                  >
                    Rename
                  </Button>
                  {!vault.active && !vault.default ? (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() => setPendingRemoval({ kind: "vault", vault })}
                    >
                      <Trash2 /> Remove vault
                    </Button>
                  ) : null}
                </div>
                {vault.active || vault.default ? (
                  <p className="text-xs text-muted-foreground">
                    Active or default vaults cannot be removed. Switch to another vault first.
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {vaults.length > 0 ? (
          <p className="text-xs text-muted-foreground">
            Vault identifiers and revisions are shown for support and recovery.
            Active or default vaults cannot be removed until another vault is active.
          </p>
        ) : null}
      </section>

      <AlertDialog open={pendingRemoval !== null} onOpenChange={(open) => !open && !removing && setPendingRemoval(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {pendingRemoval?.kind === "profile"
                ? `Remove profile ${pendingRemoval.profile.id}?`
                : pendingRemoval?.kind === "vault"
                  ? `Remove vault ${pendingRemoval.vault.name}?`
                  : "Remove?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {pendingRemoval?.kind === "profile" ? (
                <span className="block">
                  The profile route is unregistered from this installation. The owner key file and the encrypted
                  database at the routed location are preserved on disk.
                </span>
              ) : pendingRemoval?.kind === "vault" ? (
                <span className="block">
                  The vault and its encrypted credential, note, and project records are deleted at revision{" "}
                  {pendingRemoval.vault.vaultRevision}. This cannot be undone.
                </span>
              ) : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              onClick={(event) => {
                event.preventDefault()
                void confirmRemoval()
              }}
            >
              {removing
                ? "Removing…"
                : pendingRemoval?.kind === "profile"
                  ? "Remove profile"
                  : "Remove vault"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
