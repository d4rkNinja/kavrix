import { useCallback, useEffect, useState } from "react"
import { Database, Plus, RefreshCw, Trash2 } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type { DatabaseStatus, ProfileSummary, StorageService, VaultMetadata } from "../contracts"

type Props = {
  service: StorageService
  onProfileChanged: () => void
  onVaultChanged: (vaultId?: string) => void
}

export function StorageScreen({ service, onProfileChanged, onVaultChanged }: Props) {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([])
  const [vaults, setVaults] = useState<VaultMetadata[]>([])
  const [database, setDatabase] = useState<DatabaseStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [newVault, setNewVault] = useState("")
  const [renames, setRenames] = useState<Record<string, string>>({})

  const refresh = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const [nextProfiles, nextDatabase, nextVaults] = await Promise.all([
        service.listProfiles(),
        service.databaseStatus(),
        service.listVaults().catch(() => [] as VaultMetadata[]),
      ])
      setProfiles(nextProfiles)
      setDatabase(nextDatabase)
      setVaults(nextVaults)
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

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-4 overflow-y-auto p-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Storage and profiles</h1>
          <p className="text-sm text-muted-foreground">
            Non-secret database routing, authenticated vault lifecycle, and profile selection.
          </p>
        </div>
        <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
          <RefreshCw className="size-4" /> Refresh
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertTitle>Storage operation failed</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Database className="size-4" /> Database</CardTitle>
            <CardDescription>Structural status never exposes plaintext or connection secrets.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {database ? (
              <>
                <div className="flex gap-2">
                  <Badge variant={database.malformed ? "destructive" : "secondary"}>{database.backend}</Badge>
                  {database.databasePresent ? <Badge>database present</Badge> : <Badge variant="outline">not readable</Badge>}
                </div>
                <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1">
                  <dt className="text-muted-foreground">Profile</dt><dd>{database.profileId}</dd>
                  <dt className="text-muted-foreground">Location</dt><dd className="break-all">{database.storageLocation}</dd>
                  <dt className="text-muted-foreground">Database id</dt><dd className="break-all">{database.databaseId ?? "unbound"}</dd>
                  <dt className="text-muted-foreground">Revision</dt><dd>{database.databaseRevision ?? "unknown"}</dd>
                  <dt className="text-muted-foreground">Vaults</dt><dd>{database.vaultCount ?? "unknown"}</dd>
                  <dt className="text-muted-foreground">State</dt><dd>{database.detail}</dd>
                </dl>
              </>
            ) : <p className="text-muted-foreground">Loading database status…</p>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Profiles</CardTitle>
            <CardDescription>Removing a profile preserves the underlying encrypted database.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {profiles.map((profile) => (
              <div key={profile.id} className="rounded-md border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{profile.id}</span>
                  {profile.current ? <Badge>current</Badge> : null}
                  <Badge variant="outline">{profile.storage.kind}</Badge>
                </div>
                <div className="mt-1 break-all text-xs text-muted-foreground">{profile.keyFile}</div>
                <div className="mt-3 flex gap-2">
                  {!profile.current ? (
                    <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void run(async () => { await service.useProfile(profile.id); onProfileChanged() })}>Use</Button>
                  ) : null}
                  <Button type="button" size="sm" variant="destructive" disabled={busy} onClick={() => void run(async () => { await service.removeProfile(profile.id); onProfileChanged() })}>
                    <Trash2 className="size-4" /> Remove route
                  </Button>
                </div>
              </div>
            ))}
            {profiles.length === 0 ? <p className="text-sm text-muted-foreground">No profiles registered.</p> : null}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Vaults</CardTitle>
          <CardDescription>Vault operations are authenticated by the current unlocked owner context.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex max-w-xl items-end gap-2">
            <div className="flex-1 space-y-1">
              <Label htmlFor="new-vault-name">New vault name</Label>
              <Input id="new-vault-name" value={newVault} onChange={(event) => setNewVault(event.target.value)} maxLength={256} />
            </div>
            <Button type="button" disabled={busy || newVault.trim().length === 0} onClick={() => void run(async () => { await service.createVault(newVault.trim()); setNewVault(""); onVaultChanged(undefined) })}>
              <Plus className="size-4" /> Create
            </Button>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {vaults.map((vault) => (
              <div key={vault.id} className="rounded-md border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{vault.name}</span>
                  {vault.active ? <Badge>active</Badge> : null}
                  {vault.default ? <Badge variant="secondary">default</Badge> : null}
                </div>
                <div className="mt-1 break-all text-xs text-muted-foreground">{vault.id} · revision {vault.vaultRevision}</div>
                <div className="mt-2 text-xs text-muted-foreground">
                  {vault.credentialCount} credentials · {vault.folderCount} folders · {vault.tagCount} tags · {vault.noteCount} notes
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  {!vault.active ? <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void run(async () => { await service.useVault(vault.id); onVaultChanged(vault.id) })}>Use</Button> : null}
                  <Input aria-label={`Rename ${vault.name}`} placeholder="New name" value={renames[vault.id] ?? ""} onChange={(event) => setRenames((current) => ({ ...current, [vault.id]: event.target.value }))} className="h-8 w-36" />
                  <Button type="button" size="sm" variant="outline" disabled={busy || !(renames[vault.id] ?? "").trim()} onClick={() => void run(async () => { await service.renameVault(vault.id, (renames[vault.id] ?? "").trim()) })}>Rename</Button>
                  {!vault.active && !vault.default ? <Button type="button" size="sm" variant="destructive" disabled={busy} onClick={() => void run(async () => { await service.removeVault(vault.id, vault.name, vault.vaultRevision) })}>Remove</Button> : null}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
