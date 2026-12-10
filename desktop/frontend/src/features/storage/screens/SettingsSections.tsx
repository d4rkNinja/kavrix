import { useEffect, useState } from "react"
import {
  Check,
  ChevronDown,
  Copy,
  Database,
  Folder,
  MoreHorizontal,
  Pencil,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserRound,
} from "lucide-react"

import { MetadataList, MetadataRow } from "@/components/layout/metadata"
import { Section } from "@/components/layout/section"
import { SecurityStatus } from "@/components/security-status"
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
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { cn } from "@/lib/utils"
import type { DatabaseStatus, ProfileSummary, VaultMetadata } from "../contracts"
import type { SettingsData } from "./settings-data"

/** Copy affordance for non-secret metadata (paths and identifiers only). */
export function CopyValue({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = setTimeout(() => setCopied(false), 2000)
    return () => clearTimeout(timer)
  }, [copied])
  return (
    <span className="inline-flex max-w-full items-start gap-1">
      <span className="min-w-0 font-mono text-xs break-all">{value}</span>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        aria-label={copied ? `${label} copied` : `Copy ${label}`}
        className="mt-px shrink-0"
        onClick={() => {
          void navigator.clipboard?.writeText(value)
            .then(() => setCopied(true))
            .catch(() => undefined)
        }}
      >
        {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      </Button>
      <span aria-live="polite" className="sr-only">
        {copied ? `${label} copied` : ""}
      </span>
    </span>
  )
}

function backendLabel(backend: string): string {
  if (backend === "file" || backend === "local") return "Local file"
  if (backend === "mongodb") return "MongoDB"
  return backend
}

function profileLocation(profile: ProfileSummary): string {
  if (profile.storage.dataFile) return profile.storage.dataFile
  const parts = [profile.storage.database, profile.storage.databaseCollection, profile.storage.vaultCollection]
    .filter(Boolean)
  return parts.length > 0 ? parts.join(" / ") : "Not recorded"
}

/* ------------------------------------------------------------------ */
/* Storage & Database                                                  */
/* ------------------------------------------------------------------ */

function databaseState(database: DatabaseStatus) {
  if (database.malformed) {
    return {
      word: "Malformed",
      status: "error" as const,
      label: "Malformed",
      hint: "The stored database could not be read as a valid Kavrix database.",
    }
  }
  if (database.databasePresent) {
    return {
      word: "Present",
      status: "allowed" as const,
      label: "Present",
      hint: "The database file or collection is present and structurally readable.",
    }
  }
  return {
    word: "Not readable",
    status: "locked" as const,
    label: "Not readable",
    hint: "No readable database was found at the routed location.",
  }
}

export function StorageDatabaseSection({
  data,
}: {
  data: SettingsData
}) {
  const { database, databaseError, loading, busy, refresh } = data
  const [showTechnical, setShowTechnical] = useState(false)
  const state = database ? databaseState(database) : null

  return (
    <Section
      title="Storage & Database"
      id="settings-database"
      description="Where this profile's encrypted database lives, and whether it is structurally readable. This is inspection, not authenticated verification: integrity is proven only by a successful unlock or the verification in Security."
    >
      {loading && !database && !databaseError ? (
        <p className="flex items-center gap-2 text-sm text-muted-foreground" aria-busy="true">
          <Spinner /> Loading database status…
        </p>
      ) : databaseError && !database ? (
        <div className="grid gap-2 rounded-lg border p-3" role="alert">
          <p className="flex items-center gap-2 text-sm font-medium">
            <ShieldAlert className="size-4 text-status-warning" aria-hidden="true" />
            Database status unavailable
          </p>
          <p className="text-sm text-muted-foreground">{databaseError}</p>
          <div>
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
              Retry
            </Button>
          </div>
        </div>
      ) : database && state ? (
        <div className="grid gap-3">
          <div className="grid gap-1 rounded-lg border p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Database className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="font-medium">{backendLabel(database.backend)}</span>
              <SecurityStatus status={state.status} label={state.label} />
              <span className="text-xs text-muted-foreground">{state.word}</span>
            </div>
            <p className="text-xs text-muted-foreground">{database.detail}</p>
          </div>

          <MetadataList>
            <MetadataRow label="Storage backend" value={backendLabel(database.backend)} />
            <MetadataRow label="Database status" value={`${state.word} — ${state.hint}`} />
            <MetadataRow label="Active profile" value={database.profileId} />
            <MetadataRow
              label="Storage location"
              value={<CopyValue value={database.storageLocation} label="storage location" />}
            />
            <MetadataRow
              label="Database identifier"
              value={
                database.databaseId ? (
                  <CopyValue value={database.databaseId} label="database identifier" />
                ) : (
                  "Unbound"
                )
              }
            />
            <MetadataRow
              label="Current revision"
              value={database.databaseRevision != null ? String(database.databaseRevision) : "Not available"}
            />
            <MetadataRow
              label="Total vaults"
              value={database.vaultCount != null ? String(database.vaultCount) : "Not available"}
            />
          </MetadataList>

          <Collapsible open={showTechnical} onOpenChange={setShowTechnical}>
            <CollapsibleTrigger
              render={
                <Button type="button" variant="ghost" size="sm" className="-ml-2" aria-label="Toggle technical details" />
              }
            >
              Technical details
              <ChevronDown
                className={cn("size-3.5 transition-transform", showTechnical && "rotate-180")}
                aria-hidden="true"
              />
            </CollapsibleTrigger>
            <CollapsibleContent>
              <MetadataList>
                <MetadataRow label="Storage present" value={database.storagePresent ? "Yes" : "No"} />
                <MetadataRow label="Database present" value={database.databasePresent ? "Yes" : "No"} />
                <MetadataRow label="Malformed" value={database.malformed ? "Yes" : "No"} />
                <MetadataRow
                  label="Default vault"
                  value={
                    database.defaultVaultId ? (
                      <CopyValue value={database.defaultVaultId} label="default vault identifier" />
                    ) : (
                      "None"
                    )
                  }
                />
                <MetadataRow label="Detail" value={database.detail} />
              </MetadataList>
            </CollapsibleContent>
          </Collapsible>
        </div>
      ) : null}
    </Section>
  )
}

/* ------------------------------------------------------------------ */
/* Profiles                                                            */
/* ------------------------------------------------------------------ */

export function ProfilesSection({
  data,
  onUseProfile,
  onRemoveProfile,
}: {
  data: SettingsData
  onUseProfile: (profile: ProfileSummary) => void
  onRemoveProfile: (profile: ProfileSummary) => void
}) {
  const { profiles, profilesError, loading, busy, refresh } = data

  return (
    <Section
      title="Profiles"
      id="settings-profiles"
      description="Each profile routes this installation to one encrypted database and owner key file. Switching profiles locks the workspace; you unlock again as the selected profile. Registering another profile asks for its passphrase, so it happens from the unlock screen's “Use an existing vault” flow rather than here."
    >
      {loading && profiles.length === 0 && !profilesError ? (
        <p className="flex items-center gap-2 rounded-lg border p-3 text-sm text-muted-foreground" aria-busy="true">
          <Spinner /> Loading profiles…
        </p>
      ) : profilesError && profiles.length === 0 ? (
        <div className="grid gap-2 rounded-lg border p-3" role="alert">
          <p className="flex items-center gap-2 text-sm font-medium">
            <ShieldAlert className="size-4 text-status-warning" aria-hidden="true" />
            Profiles could not be loaded
          </p>
          <p className="text-sm text-muted-foreground">{profilesError}</p>
          <div>
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
              Retry
            </Button>
          </div>
        </div>
      ) : profiles.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>No profiles registered</EmptyTitle>
            <EmptyDescription>
              No storage profile is registered on this installation. Set one up from the unlock screen.
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ul className="divide-y rounded-lg border">
          {profiles.map((profile) => (
            <li key={profile.id} className="flex min-w-0 items-start gap-3 p-3">
              <UserRound className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <div className="grid min-w-0 flex-1 gap-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{profile.id}</span>
                  {profile.current ? <Badge variant="secondary">Current profile</Badge> : null}
                  <span className="text-xs text-muted-foreground">{backendLabel(profile.storage.kind)}</span>
                </div>
                <div className="min-w-0">
                  <CopyValue value={profileLocation(profile)} label={`storage location for ${profile.id}`} />
                </div>
                <div className="text-xs text-muted-foreground">
                  {!profile.keyFilePresent
                    ? "Owner key file not found"
                    : !profile.storagePresent
                      ? "Storage not found"
                      : "Owner key file and storage present"}
                </div>
              </div>
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Actions for profile ${profile.id}`}
                      disabled={busy}
                    />
                  }
                >
                  <MoreHorizontal aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {!profile.current ? (
                    <>
                      <DropdownMenuItem onClick={() => onUseProfile(profile)}>
                        Use profile
                      </DropdownMenuItem>
                      <DropdownMenuItem variant="destructive" onClick={() => onRemoveProfile(profile)}>
                        <Trash2 aria-hidden="true" /> Remove profile
                      </DropdownMenuItem>
                    </>
                  ) : (
                    <DropdownMenuItem disabled>
                      Current profile — switch to another profile to remove this one
                    </DropdownMenuItem>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </li>
          ))}
        </ul>
      )}
    </Section>
  )
}

/* ------------------------------------------------------------------ */
/* Vault Management                                                    */
/* ------------------------------------------------------------------ */

export function VaultsSection({
  data,
  onCreateVault,
  onRenameVault,
  onUseVault,
  onRemoveVault,
}: {
  data: SettingsData
  onCreateVault: () => void
  onRenameVault: (vault: VaultMetadata) => void
  onUseVault: (vault: VaultMetadata) => void
  onRemoveVault: (vault: VaultMetadata) => void
}) {
  const { vaults, vaultsError, loading, busy, refresh } = data

  return (
    <Section
      title="Vault Management"
      id="settings-vaults"
      description="Vaults in this profile's database. Switching vaults keeps the same identity and asks you to unlock the selected vault. Switching also makes it the default vault for the next unlock."
      actions={
        <Button type="button" size="sm" disabled={busy || Boolean(vaultsError)} onClick={onCreateVault}>
          <Plus aria-hidden="true" /> Create vault
        </Button>
      }
    >
      {vaultsError ? (
        <div className="grid gap-2 rounded-lg border p-3" role="alert">
          <p className="flex items-center gap-2 text-sm font-medium">
            <ShieldAlert className="size-4 text-status-warning" aria-hidden="true" />
            Vaults could not be loaded
          </p>
          <p className="text-sm text-muted-foreground">{vaultsError}</p>
          <div>
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void refresh()}>
              Retry
            </Button>
          </div>
        </div>
      ) : loading && vaults.length === 0 ? (
        <p className="flex items-center gap-2 rounded-lg border p-3 text-sm text-muted-foreground" aria-busy="true">
          <Spinner /> Loading vaults…
        </p>
      ) : vaults.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>No vaults registered</EmptyTitle>
            <EmptyDescription>
              Create a vault to store encrypted credentials, notes, folders, tags, and projects.
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <ul className="divide-y rounded-lg border">
          {vaults.map((vault) => (
            <li key={vault.id} className="flex min-w-0 items-start gap-3 p-3">
              <Folder className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <div className="grid min-w-0 flex-1 gap-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{vault.name}</span>
                  {vault.active ? <Badge variant="secondary">Active</Badge> : null}
                  {vault.default ? <Badge variant="outline">Default</Badge> : null}
                </div>
                <div className="text-xs text-muted-foreground tabular-nums">
                  {vault.credentialCount} credentials · {vault.folderCount} folders · {vault.noteCount}{" "}
                  secure notes
                </div>
                {vault.active || vault.default ? (
                  <div className="text-xs text-muted-foreground">
                    {!vault.active && vault.default
                      ? "Default vault. Switch to another vault to change the default before removing this one."
                      : vault.active && !vault.default
                        ? "Active vault. Switch to another vault before removing this one."
                        : "Active and default vault. Switch to another vault before removing this one."}
                  </div>
                ) : null}
                <VaultTechnicalDetails vault={vault} />
              </div>
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Actions for vault ${vault.name}`}
                      disabled={busy}
                    />
                  }
                >
                  <MoreHorizontal aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {!vault.active ? (
                    <DropdownMenuItem onClick={() => onUseVault(vault)}>
                      Switch to vault
                    </DropdownMenuItem>
                  ) : null}
                  <DropdownMenuItem onClick={() => onRenameVault(vault)}>
                    <Pencil aria-hidden="true" /> Rename vault
                  </DropdownMenuItem>
                  {vault.default ? (
                    <DropdownMenuItem disabled>
                      <ShieldCheck aria-hidden="true" /> Default vault
                    </DropdownMenuItem>
                  ) : null}
                  <DropdownMenuItem
                    variant="destructive"
                    disabled={vault.active || vault.default}
                    onClick={() => onRemoveVault(vault)}
                  >
                    <Trash2 aria-hidden="true" /> Remove vault
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </li>
          ))}
        </ul>
      )}
    </Section>
  )
}

function VaultTechnicalDetails({ vault }: { vault: VaultMetadata }) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger
        render={<Button type="button" variant="ghost" size="xs" className="-ml-1.5 h-auto px-1.5" aria-label={`Toggle technical details for ${vault.name}`} />}
      >
        Technical details
        <ChevronDown
          className={cn("size-3.5 transition-transform", open && "rotate-180")}
          aria-hidden="true"
        />
      </CollapsibleTrigger>
      <CollapsibleContent>
        <MetadataList>
          <MetadataRow label="Vault identifier" value={<CopyValue value={vault.id} label="vault identifier" />} />
          <MetadataRow label="Database identifier" value={<CopyValue value={vault.databaseId} label="database identifier" />} />
          <MetadataRow label="Vault revision" value={String(vault.vaultRevision)} />
          <MetadataRow label="Database revision" value={String(vault.databaseRevision)} />
          <MetadataRow label="Tags" value={String(vault.tagCount)} />
          <MetadataRow label="History entries" value={String(vault.historyCount)} />
          <MetadataRow label="Created" value={vault.createdAt} />
          <MetadataRow label="Last updated" value={vault.updatedAt} />
        </MetadataList>
      </CollapsibleContent>
    </Collapsible>
  )
}

/* ------------------------------------------------------------------ */
/* Dialogs                                                             */
/* ------------------------------------------------------------------ */

export function NameVaultDialog({
  open,
  maxLength,
  busy,
  submitLabel,
  title,
  description,
  initialName,
  onOpenChange,
  onSubmit,
}: {
  open: boolean
  maxLength: number
  busy: boolean
  submitLabel: string
  title: string
  description: string
  initialName: string
  onOpenChange: (open: boolean) => void
  onSubmit: (name: string) => Promise<boolean>
}) {
  const [name, setName] = useState(initialName)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (open) setName(initialName)
  }, [open, initialName])

  const trimmed = name.trim()
  const canSubmit = trimmed.length > 0 && trimmed !== initialName.trim() && !submitting && !busy

  async function submit() {
    if (!canSubmit) return
    setSubmitting(true)
    try {
      const saved = await onSubmit(trimmed)
      if (saved) onOpenChange(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !submitting && onOpenChange(next)}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <Label htmlFor="vault-name-input">Vault name</Label>
          <Input
            id="vault-name-input"
            value={name}
            maxLength={maxLength}
            autoFocus
            onChange={(event) => setName(event.target.value)}
          />
          <DialogFooter>
            <Button type="button" variant="outline" disabled={submitting} onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={!canSubmit}>
              {submitting ? "Saving…" : submitLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function RemoveVaultDialog({
  vault,
  busy,
  onOpenChange,
  onConfirm,
}: {
  vault: VaultMetadata | null
  busy: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: (vault: VaultMetadata) => Promise<boolean>
}) {
  const [confirmation, setConfirmation] = useState("")
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (vault) setConfirmation("")
  }, [vault])

  const matches = vault !== null && confirmation === vault.name

  async function submit() {
    if (!vault || !matches || submitting) return
    setSubmitting(true)
    try {
      const removed = await onConfirm(vault)
      if (removed) onOpenChange(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AlertDialog open={vault !== null} onOpenChange={(next) => !submitting && !next && onOpenChange(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{vault ? `Remove vault ${vault.name}?` : "Remove vault?"}</AlertDialogTitle>
          <AlertDialogDescription>
            {vault ? (
              <span className="block">
                This permanently deletes the vault and its encrypted credentials, notes, and projects at
                revision {vault.vaultRevision}. This cannot be undone. The database and its other vaults
                are not affected.
              </span>
            ) : null}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {vault ? (
          <form
            className="grid gap-2"
            onSubmit={(event) => {
              event.preventDefault()
              void submit()
            }}
          >
            <Label htmlFor="remove-vault-confirmation">
              Type {vault.name} to confirm removal
            </Label>
            <Input
              id="remove-vault-confirmation"
              value={confirmation}
              autoFocus
              onChange={(event) => setConfirmation(event.target.value)}
            />
            <AlertDialogFooter>
              <AlertDialogCancel disabled={submitting}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                type="submit"
                variant="destructive"
                disabled={!matches || submitting || busy}
                onClick={(event) => {
                  event.preventDefault()
                  void submit()
                }}
              >
                {submitting ? "Removing…" : "Remove vault"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </form>
        ) : null}
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function RemoveProfileDialog({
  profile,
  busy,
  onOpenChange,
  onConfirm,
}: {
  profile: ProfileSummary | null
  busy: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: (profile: ProfileSummary) => Promise<boolean>
}) {
  const [submitting, setSubmitting] = useState(false)

  async function submit() {
    if (!profile || submitting) return
    setSubmitting(true)
    try {
      const removed = await onConfirm(profile)
      if (removed) onOpenChange(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AlertDialog open={profile !== null} onOpenChange={(next) => !submitting && !next && onOpenChange(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {profile ? `Remove profile ${profile.id}?` : "Remove profile?"}
          </AlertDialogTitle>
          <AlertDialogDescription>
            <span className="block">
              This only unregisters the profile from this installation. The owner key file at{" "}
              {profile?.keyFile} and the encrypted database at its routed location are preserved on disk —
              nothing is deleted. The workspace will lock, and you can register the profile again later
              from the unlock screen.
            </span>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={submitting}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={submitting || busy}
            onClick={(event) => {
              event.preventDefault()
              void submit()
            }}
          >
            {submitting ? "Removing…" : "Remove profile"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function SwitchProfileDialog({
  profile,
  busy,
  onOpenChange,
  onConfirm,
}: {
  profile: ProfileSummary | null
  busy: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: (profile: ProfileSummary) => Promise<boolean>
}) {
  const [submitting, setSubmitting] = useState(false)

  async function submit() {
    if (!profile || submitting) return
    setSubmitting(true)
    try {
      const switched = await onConfirm(profile)
      if (switched) onOpenChange(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AlertDialog open={profile !== null} onOpenChange={(next) => !submitting && !next && onOpenChange(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {profile ? `Switch to profile ${profile.id}?` : "Switch profile?"}
          </AlertDialogTitle>
          <AlertDialogDescription>
            <span className="block">
              Switching profiles locks this workspace and discards any unsaved editor state. You will
              unlock again as {profile?.id}, with that profile's database and vaults.
            </span>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={submitting}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={submitting || busy}
            onClick={(event) => {
              event.preventDefault()
              void submit()
            }}
          >
            {submitting ? "Switching…" : "Switch profile"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function SwitchVaultDialog({
  vault,
  busy,
  onOpenChange,
  onConfirm,
}: {
  vault: VaultMetadata | null
  busy: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: (vault: VaultMetadata) => Promise<boolean>
}) {
  const [submitting, setSubmitting] = useState(false)

  async function submit() {
    if (!vault || submitting) return
    setSubmitting(true)
    try {
      const switched = await onConfirm(vault)
      if (switched) onOpenChange(false)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AlertDialog open={vault !== null} onOpenChange={(next) => !submitting && !next && onOpenChange(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{vault ? `Switch to vault ${vault.name}?` : "Switch vault?"}</AlertDialogTitle>
          <AlertDialogDescription>
            <span className="block">
              Switching locks this workspace. You will unlock {vault?.name} as the default vault for
              this profile; the current vault remains in the database unchanged.
            </span>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={submitting}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={submitting || busy}
            onClick={(event) => {
              event.preventDefault()
              void submit()
            }}
          >
            {submitting ? "Switching…" : "Switch vault"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
