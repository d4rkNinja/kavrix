import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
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
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { FolderTree, ArrowLeft } from "lucide-react"
import { cn } from "cn"
import type {
  CredentialDetails,
  CredentialListPage,
  CredentialListRequest,
  CredentialSummary,
  CredentialTemplateMetadata,
  VaultSummary,
} from "../contracts"
import type { CredentialService } from "../service"
import type { CredentialUsageReader } from "../usage"
import { CredentialDetailsPane } from "../components/CredentialDetailsPane"
import { CredentialEditor } from "../components/CredentialEditor"
import { CredentialList } from "../components/CredentialList"
import { CredentialToolbar } from "../components/CredentialToolbar"
import { CredentialActionDialog, type CredentialActionKind, type CredentialActionRequest, type CredentialActionTarget } from "../components/CredentialActionDialog"
import type { CredentialRowMenuActions } from "../components/CredentialRowContextMenu"
import { OrganizationSidebar, createTauriOrganizationService, type OrganizationSelection } from "@/features/organization"
import { BulkActionsBar } from "@/features/organization/components/BulkActionsBar"
import { CredentialOrganizeDialog, type CredentialOrganizeKind, type CredentialOrganizeRequest } from "@/features/organization/components/CredentialOrganizeDialog"
import { moveCredentialsToFolder } from "@/features/organization/operations"

export function CredentialsScreen({
  service,
  activeVaultId,
  usageReader,
  onDirtyChange,
  onVaultSwitch,
}: {
  service: CredentialService
  activeVaultId?: string
  usageReader?: CredentialUsageReader
  onDirtyChange?: (dirty: boolean) => void
  onVaultSwitch?: (vaultId: string) => void
}) {
  // Credential operations are scoped to the vault selected at unlock, so the
  // list request never carries a caller-chosen vault filter: the engine's
  // active-vault scope is authoritative and no selection here may produce a
  // cross-vault operation.
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [organizationSelection, setOrganizationSelection] = useState<OrganizationSelection>({ kind: "all" })
  const [organizationOpen, setOrganizationOpen] = useState(false)
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set())
  const [filters, setFilters] = useState<CredentialListRequest>({
    sort: "name",
    direction: "ascending",
    limit: 100,
  })
  const [pendingVaultSwitch, setPendingVaultSwitch] = useState<string | null>(null)
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const [page, setPage] = useState<CredentialListPage | null>(null)
  const [vaults, setVaults] = useState<VaultSummary[]>([])
  const [templates, setTemplates] = useState<CredentialTemplateMetadata[]>([])
  const [selected, setSelected] = useState<CredentialSummary | null>(null)
  const [details, setDetails] = useState<CredentialDetails | null>(null)
  // Below the lg breakpoint the list and the detail pane share one column, so
  // only one of them is shown at a time: selecting a credential opens details.
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetails, setLoadingDetails] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorExisting, setEditorExisting] = useState<CredentialDetails | null>(null)
  const [editorDirty, setEditorDirty] = useState(false)
  const [credentialAction, setCredentialAction] = useState<CredentialActionRequest | null>(null)
  const [organizeRequest, setOrganizeRequest] = useState<CredentialOrganizeRequest | null>(null)
  const listRequest = useRef(0)
  const detailsRequest = useRef(0)

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      setSubmittedQuery(query.trim())
      setFilters((current) => ({ ...current, offset: 0 }))
    }, 250)
    return () => window.clearTimeout(timeout)
  }, [query])

  // A mode switch unmounts this screen, so an open dirty editor must be
  // confirmed before that happens: its plaintext draft is deliberately not
  // retained anywhere else.
  useEffect(() => {
    onDirtyChange?.(editorOpen && editorDirty)
  }, [editorOpen, editorDirty, onDirtyChange])

  const refresh = useCallback(async () => {
    const requestId = ++listRequest.current
    setLoadingList(true)
    try {
      const request = {
        ...filters,
        ...(submittedQuery ? { query: submittedQuery } : {}),
      }
      // The vault inventory only changes through vault administration, which
      // re-locks the app, so it is loaded once per service instead of on every
      // list refresh (search, filter, sort, page, and each mutation).
      const list = await service.list(request)
      if (requestId !== listRequest.current) {
        return
      }
      setPage(list)
      setError(null)
      // Bulk actions only ever act on rows the user can still see. Prune
      // selections that left the page (pagination, filter, or refresh)
      // instead of silently carrying them into an invisible operation.
      const visible = new Set(list.items.map((item) => item.id))
      setCheckedIds((current) => {
        if (current.size === 0) return current
        const next = new Set([...current].filter((id) => visible.has(id)))
        return next.size === current.size ? current : next
      })
    } catch (cause) {
      if (requestId === listRequest.current) {
        setError(cause instanceof Error ? cause.message : "Failed to load credentials.")
      }
    } finally {
      if (requestId === listRequest.current) {
        setLoadingList(false)
      }
    }
  }, [filters, submittedQuery, service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    service
      .templateList()
      .then(setTemplates)
      .catch(() => setTemplates([]))
  }, [service])

  useEffect(() => {
    service
      .vaults()
      .then(setVaults)
      .catch(() => setVaults([]))
  }, [service])

  useEffect(() => {
    setFilters((current) => {
      const next = { ...current, offset: 0 }
      delete next.folder
      delete next.unfiled
      delete next.tags
      delete next.tagMatch
      delete next.withoutTags
      delete next.includeDescendants
      if (organizationSelection.kind === "folder") {
        next.folder = organizationSelection.folder.id
        next.includeDescendants = true
      } else if (organizationSelection.kind === "unfiled") {
        next.unfiled = true
      } else if (organizationSelection.kind === "tag") {
        next.tags = [organizationSelection.tag.name]
        next.tagMatch = "all"
      }
      return next
    })
  }, [organizationSelection])


  const loadDetails = useCallback(
    async (item: CredentialSummary) => {
      const requestId = ++detailsRequest.current
      setLoadingDetails(true)
      try {
        const result = await service.get({
          reference: { id: item.id },
          vaultId: item.vaultId,
        })
        if (requestId !== detailsRequest.current) {
          return
        }
        setDetails(result)
        setError(null)
      } catch (cause) {
        if (requestId === detailsRequest.current) {
          setDetails(null)
          setError(cause instanceof Error ? cause.message : "Failed to load credential.")
        }
      } finally {
        if (requestId === detailsRequest.current) {
          setLoadingDetails(false)
        }
      }
    },
    [service],
  )

  function select(item: CredentialSummary) {
    setSelected(item)
    setMobileDetailOpen(true)
    void loadDetails(item)
  }

  function refreshSelected() {
    void refresh()
    if (selected) {
      void loadDetails(selected)
    }
  }

  function handleCredentialRemoved() {
    setSelected(null)
    setDetails(null)
    setMobileDetailOpen(false)
    void refresh()
  }

  // Shared credential operation invocation points. Detail-pane buttons, the
  // bulk-action bar, and row context menus all call these exact handlers, so
  // there is precisely one implementation of every operation.
  function openCredentialAction(kind: CredentialActionKind, target: CredentialActionTarget) {
    setCredentialAction({ kind, target })
  }

  function openOrganizeDialog(kind: CredentialOrganizeKind, items: CredentialSummary[]) {
    if (items.length === 0) return
    setOrganizeRequest({ kind, items })
  }

  function uncheckItems(items: CredentialSummary[]) {
    setCheckedIds((current) => {
      const next = new Set(current)
      for (const item of items) next.delete(item.id)
      return next
    })
  }

  async function moveItemsToRoot(items: CredentialSummary[]) {
    if (items.length === 0) return
    setError(null)
    try {
      await moveCredentialsToFolder(organizationService, items, undefined)
      uncheckItems(items)
      refreshSelected()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The credentials could not be moved.")
    }
  }

  async function openEditorForSummary(item: CredentialSummary) {
    setError(null)
    try {
      const result = await service.get({
        reference: { id: item.id },
        vaultId: item.vaultId,
      })
      setEditorExisting(result)
      setEditorOpen(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load credential.")
    }
  }

  // Standard context-menu selection behavior: opening the menu selects the
  // row, and an existing multi-selection is preserved exactly when the row
  // participates in it; otherwise the selection collapses to just the row.
  function handleRowMenuOpen(item: CredentialSummary) {
    if (selected?.id !== item.id) {
      select(item)
    }
    setCheckedIds((current) => (current.has(item.id) ? current : new Set([item.id])))
  }

  function menuTargetsFor(item: CredentialSummary): CredentialSummary[] {
    if (checkedIds.has(item.id) && checkedIds.size > 1) {
      const targets = (page?.items ?? []).filter((candidate) => checkedIds.has(candidate.id))
      if (targets.length > 1) return targets
    }
    return [item]
  }

  const rowMenuActions: CredentialRowMenuActions = {
    onMenuOpen: handleRowMenuOpen,
    targetsFor: menuTargetsFor,
    onOpen: (item) => {
      if (selected?.id !== item.id) select(item)
    },
    onEdit: (item) => void openEditorForSummary(item),
    onAction: openCredentialAction,
    onMoveToFolder: (items) => openOrganizeDialog("move", items),
    onMoveToRoot: (items) => void moveItemsToRoot(items),
    onAddTags: (items) => openOrganizeDialog("add-tags", items),
    onRemoveTags: (items) => openOrganizeDialog("remove-tags", items),
    onClearSelection: () => setCheckedIds(new Set()),
  }

  function openNewEditor() {
    setEditorExisting(null)
    setEditorOpen(true)
  }

  return (
    <div className="flex h-full flex-col">
      <CredentialToolbar
        query={query}
        activeVaultId={activeVaultId}
        templateId={filters.templateId}
        sort={filters.sort ?? "name"}
        direction={filters.direction ?? "ascending"}
        vaults={vaults}
        templates={templates}
        refreshing={loadingList}
        onQueryChange={setQuery}
        onVaultSwitch={(vaultId) => {
          if (onVaultSwitch) {
            setPendingVaultSwitch(vaultId)
          }
        }}
        onTemplateChange={(value) =>
          setFilters((f) => ({ ...f, templateId: value, offset: 0 }))
        }
        onSortChange={(sort, direction) =>
          setFilters((f) => ({ ...f, sort, direction, offset: 0 }))
        }
        onRefresh={() => void refresh()}
        onCreate={openNewEditor}
      />
      {error ? (
        <Alert variant="destructive" className="m-3 mb-0">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      <BulkActionsBar
        selected={(page?.items ?? []).filter((item) => checkedIds.has(item.id))}
        onOrganize={openOrganizeDialog}
        onMoveToRoot={(items) => void moveItemsToRoot(items)}
        onClear={() => setCheckedIds(new Set())}
      />
      <div className="flex items-center gap-2 border-b px-4 py-2 lg:hidden">
        <Button type="button" variant="outline" size="sm" onClick={() => setOrganizationOpen(true)}>
          <FolderTree className="size-4" aria-hidden="true" />
          Folders &amp; tags
        </Button>
        <span className="truncate text-xs text-muted-foreground">
          {organizationSelection.kind === "all"
            ? "Showing everything in this vault"
            : organizationSelection.kind === "folder"
              ? `Folder: ${organizationSelection.folder.name}`
              : organizationSelection.kind === "unfiled"
                ? "Unfiled credentials"
                : `Tag: ${organizationSelection.tag.name}`}
        </span>
      </div>
      <div className="flex min-h-0 flex-1 flex-col lg:grid lg:grid-cols-[220px_minmax(220px,300px)_1fr]">
        <div className="hidden min-h-0 border-r lg:flex lg:flex-col">
          <OrganizationSidebar
            service={organizationService}
            selection={organizationSelection}
            selectedCredential={selected}
            onSelect={setOrganizationSelection}
            onChanged={refreshSelected}
          />
        </div>
        <div
          className={cn(
            "min-h-0 flex-col border-b lg:flex lg:border-b-0 lg:border-r",
            mobileDetailOpen ? "hidden lg:flex" : "flex flex-1",
          )}
        >
          <ScrollArea className="min-h-0 flex-1">
            <CredentialList
              items={page?.items ?? null}
              loading={loadingList}
              selectedId={selected?.id}
              checkedIds={checkedIds}
              onToggleChecked={(item, checked) =>
                setCheckedIds((current) => {
                  const next = new Set(current)
                  if (checked) next.add(item.id)
                  else next.delete(item.id)
                  return next
                })
              }
              onSelect={select}
              onCreate={openNewEditor}
              menuActions={rowMenuActions}
            />
          </ScrollArea>
          {page && page.total > (page.limit || 1) ? (
            <div className="flex items-center justify-between gap-2 border-t p-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={(filters.offset ?? 0) === 0 || loadingList}
                onClick={() =>
                  setFilters((current) => ({
                    ...current,
                    offset: Math.max(
                      0,
                      (current.offset ?? 0) - (current.limit ?? 100),
                    ),
                  }))
                }
              >
                Previous
              </Button>
              <span className="text-xs text-muted-foreground">
                {Math.min(page.offset + 1, page.total)}–
                {Math.min(page.offset + page.items.length, page.total)} of {page.total}
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={page.offset + page.items.length >= page.total || loadingList}
                onClick={() =>
                  setFilters((current) => ({
                    ...current,
                    offset: (current.offset ?? 0) + (current.limit ?? 100),
                  }))
                }
              >
                Next
              </Button>
            </div>
          ) : null}
        </div>
        <div className={cn("min-h-0 flex-col lg:flex", mobileDetailOpen ? "flex flex-1" : "hidden")}>
          <div className="flex items-center border-b px-3 py-1.5 lg:hidden">
            <Button type="button" variant="ghost" size="sm" onClick={() => setMobileDetailOpen(false)}>
              <ArrowLeft className="size-4" aria-hidden="true" /> Back to list
            </Button>
          </div>
          <ScrollArea className="min-h-0 flex-1">
            <CredentialDetailsPane
              credential={details}
              loading={loadingDetails}
              service={service}
              usageReader={usageReader}
              onChanged={refreshSelected}
              onEdit={() => {
                setEditorExisting(details)
                setEditorOpen(true)
              }}
              onCredentialAction={openCredentialAction}
            />
          </ScrollArea>
        </div>
      </div>
      <Sheet open={organizationOpen} onOpenChange={setOrganizationOpen}>
        <SheetContent side="left" className="w-80 gap-0 p-0">
          <SheetHeader className="border-b p-3">
            <SheetTitle className="text-sm">Folders and tags</SheetTitle>
            <SheetDescription className="text-xs">
              Filter this vault or manage its organization.
            </SheetDescription>
          </SheetHeader>
          <div className="min-h-0 flex-1">
            <OrganizationSidebar
              service={organizationService}
              selection={organizationSelection}
              selectedCredential={selected}
              onSelect={(next) => {
                setOrganizationSelection(next)
                setOrganizationOpen(false)
              }}
              onChanged={refreshSelected}
            />
          </div>
        </SheetContent>
      </Sheet>
      <CredentialEditor
        open={editorOpen}
        templates={templates}
        existing={editorExisting}
        vaultId={activeVaultId}
        service={service}
        onClose={() => setEditorOpen(false)}
        onSaved={refreshSelected}
        onDirtyChange={setEditorDirty}
      />
      <CredentialActionDialog
        action={credentialAction}
        service={service}
        onClose={() => setCredentialAction(null)}
        onChanged={refreshSelected}
        onRemoved={handleCredentialRemoved}
      />
      <CredentialOrganizeDialog
        request={organizeRequest}
        service={organizationService}
        onClose={() => setOrganizeRequest(null)}
        onCompleted={(items) => {
          uncheckItems(items)
          refreshSelected()
        }}
      />
      <AlertDialog
        open={pendingVaultSwitch !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingVaultSwitch(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Switch vault?</AlertDialogTitle>
            <AlertDialogDescription>
              Credential operations are scoped to the one vault selected at unlock.
              Switching to vault{" "}
              <code className="font-mono text-xs">{pendingVaultSwitch}</code> locks the
              current session; you will need the master passphrase again. Unsaved edits
              are discarded.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay in this vault</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const target = pendingVaultSwitch
                setPendingVaultSwitch(null)
                if (target && onVaultSwitch) {
                  onVaultSwitch(target)
                }
              }}
            >
              Lock and switch vault
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
