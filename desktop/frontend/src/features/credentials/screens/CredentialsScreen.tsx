import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { PageBody } from "@/components/layout/page"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { ScrollArea } from "@/components/ui/scroll-area"
import { useContainerMinWidth } from "@/hooks/use-media-query"
import { ArrowLeft } from "lucide-react"
import { cn } from "cn"
import type {
  CredentialDetails,
  CredentialListPage,
  CredentialListRequest,
  CredentialSummary,
} from "../contracts"
import type { CredentialService } from "../service"
import type { CredentialUsageReader } from "../usage"
import { CredentialDetailsPane } from "../components/CredentialDetailsPane"
import { CredentialEditor } from "../components/CredentialEditor"
import { CredentialList } from "../components/CredentialList"
import { CredentialToolbar } from "../components/CredentialToolbar"
import { CredentialActionDialog, type CredentialActionKind, type CredentialActionRequest, type CredentialActionTarget } from "../components/CredentialActionDialog"
import type { CredentialRowMenuActions } from "../components/CredentialRowContextMenu"
import { createTauriOrganizationService, type OrganizationSelection, type OrganizationService } from "@/features/organization"
import { BulkActionsBar } from "@/features/organization/components/BulkActionsBar"
import { CredentialOrganizeDialog, type CredentialOrganizeKind, type CredentialOrganizeRequest } from "@/features/organization/components/CredentialOrganizeDialog"
import { moveCredentialsToFolder } from "@/features/organization/operations"
import type { FolderDetails, FolderTreeNode, TagDetails } from "@/features/organization/contracts"
import {
  clampListPct,
  readCredentialsLayout,
  writeCredentialsLayout,
  type CredentialListDensity,
  type CredentialsWorkspaceLayout,
} from "../workspace-layout"

const LIST_PANEL_ID = "credentials-list"
const DETAIL_PANEL_ID = "credentials-detail"

const PAGE_LIMIT = 100

/** Flatten a folder tree into a flat list (presentation-only derivation). */
function flattenTree(nodes: FolderTreeNode[]): FolderDetails[] {
  const out: FolderDetails[] = []
  const visit = (list: FolderTreeNode[]) => {
    for (const node of list) {
      out.push(node.folder)
      visit(node.children)
    }
  }
  visit(nodes)
  return out
}

/** Exactly one layout tree at wide container widths: resizable split.
 * Below 720px of workspace the panes stack, one visible at a time. The
 * width is measured on the workspace container, never the window, so
 * resizing or collapsing the sidebar reflows the split correctly. */
const SPLIT_MIN_WIDTH_PX = 720
function useSplitLayout(containerRef: React.RefObject<HTMLDivElement | null>): boolean {
  return useContainerMinWidth(containerRef, SPLIT_MIN_WIDTH_PX)
}

export function CredentialsScreen({
  service,
  organizationService: organizationServiceProp,
  activeVaultId,
  organizationSelection,
  organizationRevision = 0,
  usageReader,
  restoreSelectionId,
  createCredentialRequest,
  onConsumeCreateCredentialRequest,
  onSelectionChange,
  onSelectedSummaryChange,
  onOpenFolder,
  onOpenTag,
  onClearOrganization,
  onOrganizationChanged,
  onDirtyChange,
  vaultLabel,
}: {
  service: CredentialService
  organizationService?: OrganizationService
  activeVaultId?: string
  organizationSelection: OrganizationSelection
  organizationRevision?: number
  usageReader?: CredentialUsageReader
  restoreSelectionId?: string
  /** Folder-context "New credential" signal from the sidebar: opens the
   * editor preselected to `folderId` (stable id; "" = vault root). Consumed
   * exactly once via `onConsumeCreateCredentialRequest`. */
  createCredentialRequest?: { folderId: string; nonce: number } | null
  onConsumeCreateCredentialRequest?: () => void
  onSelectionChange?: (credentialId: string) => void
  /** Metadata-only summary for sidebar highlight sync. Null clears it. */
  onSelectedSummaryChange?: (summary: CredentialSummary | null) => void
  onOpenFolder?: (folder: FolderDetails) => void
  onOpenTag?: (tag: TagDetails) => void
  onClearOrganization?: () => void
  onOrganizationChanged?: () => void
  onDirtyChange?: (dirty: boolean) => void
  vaultLabel?: string
}) {
  // Credential operations are scoped to the vault selected at unlock, so the
  // list request never carries a caller-chosen vault filter: the engine's
  // active-vault scope is authoritative and no selection here may produce a
  // cross-vault operation.
  const localOrganizationService = useMemo(() => createTauriOrganizationService(), [])
  const organizationService = organizationServiceProp ?? localOrganizationService
  const [selectionMode, setSelectionMode] = useState(false)
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set())
  const [filters, setFilters] = useState<CredentialListRequest>({
    sort: "name",
    direction: "ascending",
    limit: PAGE_LIMIT,
  })
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const [page, setPage] = useState<CredentialListPage | null>(null)
  const [selected, setSelected] = useState<CredentialSummary | null>(null)
  const [details, setDetails] = useState<CredentialDetails | null>(null)
  // Below the split width the list and the detail pane share one column, so
  // only one of them is shown at a time: selecting a credential opens details.
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetails, setLoadingDetails] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorExisting, setEditorExisting] = useState<CredentialDetails | null>(null)
  const [editorInitialFolderId, setEditorInitialFolderId] = useState("")
  const [editorDirty, setEditorDirty] = useState(false)
  const [credentialAction, setCredentialAction] = useState<CredentialActionRequest | null>(null)
  const [organizeRequest, setOrganizeRequest] = useState<CredentialOrganizeRequest | null>(null)
  const [folders, setFolders] = useState<FolderDetails[]>([])
  const [tags, setTags] = useState<TagDetails[]>([])
  const [layout, setLayout] = useState<CredentialsWorkspaceLayout>(() =>
    readCredentialsLayout(),
  )
  const splitRef = useRef<HTMLDivElement>(null)
  const isSplit = useSplitLayout(splitRef)
  const listRequest = useRef(0)
  const detailsRequest = useRef(0)
  const consumedCreateNonce = useRef<number | null>(null)
  const initialPanelLayout = useRef<Record<string, number> | undefined>(undefined)
  if (initialPanelLayout.current === undefined) {
    initialPanelLayout.current = {
      [LIST_PANEL_ID]: clampListPct(readCredentialsLayout().listPct),
      [DETAIL_PANEL_ID]: 100 - clampListPct(readCredentialsLayout().listPct),
    }
  }

  const foldersById = useMemo(
    () => new Map(folders.map((folder) => [folder.id, folder])),
    [folders],
  )
  const tagsById = useMemo(() => new Map(tags.map((tag) => [tag.id, tag])), [tags])

  const loadOrganizationMeta = useCallback(async () => {
    try {
      const [tree, tagList] = await Promise.all([
        organizationService.folderTree(),
        organizationService.tagList(),
      ])
      setFolders(flattenTree(tree))
      setTags(tagList)
    } catch {
      // Folder/tag metadata is presentation-only; a load failure degrades to
      // name-only rows rather than blocking the credential list.
      setFolders([])
      setTags([])
    }
  }, [organizationService])

  useEffect(() => {
    void loadOrganizationMeta()
  }, [loadOrganizationMeta])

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

  // Location filter mapping: folder by stable id (incl. descendants), unfiled,
  // or tag by managed tag id (robust against renames; legacy names with no
  // managed id fall back to the name, which only matches via `any` semantics).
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
        next.tags = [organizationSelection.tag.id]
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

  // A loaded collection always has a meaningful selection: restore the one the
  // user left behind, otherwise open the first active credential. Details are
  // metadata only; no field value is revealed by selecting.
  useEffect(() => {
    if (selected || !page) return
    const preferred = restoreSelectionId
      ? page.items.find((item) => item.id === restoreSelectionId && !item.deletedAt)
      : undefined
    const first = preferred ?? page.items.find((item) => !item.deletedAt)
    if (!first) return
    setSelected(first)
    onSelectionChange?.(first.id)
    onSelectedSummaryChange?.(first)
    void loadDetails(first)
  }, [loadDetails, onSelectionChange, onSelectedSummaryChange, page, restoreSelectionId, selected])

  // A filter or refresh must never leave details open for a credential that is
  // no longer part of the visible collection.
  useEffect(() => {
    if (!page || !selected) return
    if (page.items.some((item) => item.id === selected.id)) return
    setSelected(null)
    setDetails(null)
    setMobileDetailOpen(false)
    onSelectedSummaryChange?.(null)
  }, [onSelectedSummaryChange, page, selected])

  function select(item: CredentialSummary) {
    setSelected(item)
    setMobileDetailOpen(true)
    onSelectionChange?.(item.id)
    onSelectedSummaryChange?.(item)
    void loadDetails(item)
  }

  function refreshSelected() {
    void refresh()
    if (selected) {
      void loadDetails(selected)
    }
    void loadOrganizationMeta()
  }

  function notifyOrganizationChanged() {
    onOrganizationChanged?.()
    void loadOrganizationMeta()
  }

  const organizationRevisionRef = useRef(organizationRevision)
  useEffect(() => {
    if (organizationRevisionRef.current === organizationRevision) return
    organizationRevisionRef.current = organizationRevision
    refreshSelected()
    // Organization mutations change folder/tag metadata: refresh in place
    // instead of remounting the workspace or re-authenticating.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organizationRevision])

  function handleCredentialRemoved() {
    setSelected(null)
    setDetails(null)
    setMobileDetailOpen(false)
    onSelectedSummaryChange?.(null)
    void refresh()
    notifyOrganizationChanged()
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
      notifyOrganizationChanged()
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
    // Context-aware preselection: creating while a folder is selected (by
    // row click, filter, or tree navigation) targets that exact folder by
    // stable id. Root (or any non-folder selection) preselects vault root.
    // The user can always override in the editor's folder picker.
    setEditorInitialFolderId(
      organizationSelection.kind === "folder" ? organizationSelection.folder.id : "",
    )
    setEditorOpen(true)
  }

  // Folder context-menu "New credential here" (App-level signal): open the
  // editor preselected to the menu's folder id exactly once; then consume
  // the request so returning to this screen never reopens the editor.
  const createRequestNonce = createCredentialRequest?.nonce ?? null
  useEffect(() => {
    if (!createCredentialRequest || createRequestNonce === null) {
      return
    }
    if (consumedCreateNonce.current === createRequestNonce) {
      return
    }
    consumedCreateNonce.current = createRequestNonce
    setEditorExisting(null)
    setEditorInitialFolderId(createCredentialRequest.folderId)
    setEditorOpen(true)
    onConsumeCreateCredentialRequest?.()
  }, [createCredentialRequest, createRequestNonce, onConsumeCreateCredentialRequest])

  // An empty list has two very different causes: an empty vault (offer
  // creation) or filters that matched nothing (offer to clear them). Clearing
  // search stays local; clearing the organization location goes through the
  // App-level selection so sidebar highlight stays truthful.
  const listFiltered = Boolean(
    submittedQuery || organizationSelection.kind !== "all",
  )
  function clearSearchFilters() {
    setQuery("")
    setSubmittedQuery("")
    setFilters((current) => ({ ...current, offset: 0 }))
  }
  function clearAllFilters() {
    clearSearchFilters()
    onClearOrganization?.()
  }

  function handleDensityChange(density: CredentialListDensity) {
    setLayout((current) => {
      const next = { ...current, density }
      writeCredentialsLayout(next)
      return next
    })
  }

  function handlePanelLayout(layoutValues: Record<string, number>, isUserInteraction: boolean) {
    if (!isUserInteraction) return
    const listPct = clampListPct(layoutValues[LIST_PANEL_ID] ?? layout.listPct)
    setLayout((current) => {
      const next = { ...current, listPct }
      writeCredentialsLayout(next)
      return next
    })
  }

  const listPanel = (
    <div className="flex h-full min-h-0 flex-col">
      <ScrollArea className="min-h-0 flex-1">
        <CredentialList
          items={page?.items ?? null}
          loading={loadingList}
          selectedId={selected?.id}
          selectionMode={selectionMode}
          checkedIds={checkedIds}
          density={layout.density}
          foldersById={foldersById}
          tagsById={tagsById}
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
          filtered={listFiltered}
          onClearFilters={clearAllFilters}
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
                  (current.offset ?? 0) - (current.limit ?? PAGE_LIMIT),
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
                offset: (current.offset ?? 0) + (current.limit ?? PAGE_LIMIT),
              }))
            }
          >
            Next
          </Button>
        </div>
      ) : null}
    </div>
  )

  const detailPanel = (
    <div className="flex h-full min-h-0 flex-col">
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
          folders={folders}
          tags={tags}
          vaultLabel={vaultLabel}
          onChanged={refreshSelected}
          onEdit={() => {
            setEditorExisting(details)
            setEditorOpen(true)
          }}
          onCredentialAction={openCredentialAction}
          onMove={
            details
              ? () =>
                  openOrganizeDialog("move", [
                    {
                      id: details.id,
                      vaultId: details.vaultId,
                      name: details.name,
                      templateId: details.templateId,
                      tags: details.tags,
                      folderId: details.folderId,
                      tagIds: details.tagIds,
                      createdAt: details.createdAt,
                      updatedAt: details.updatedAt,
                      revision: details.revision,
                      expiresAt: details.expiresAt,
                    },
                  ])
              : undefined
          }
          onManageTags={
            details
              ? () =>
                  openOrganizeDialog("add-tags", [
                    {
                      id: details.id,
                      vaultId: details.vaultId,
                      name: details.name,
                      templateId: details.templateId,
                      tags: details.tags,
                      folderId: details.folderId,
                      tagIds: details.tagIds,
                      createdAt: details.createdAt,
                      updatedAt: details.updatedAt,
                      revision: details.revision,
                      expiresAt: details.expiresAt,
                    },
                  ])
              : undefined
          }
          onSelectTag={(tag) => onOpenTag?.(tag)}
          onOpenFolder={(folder) => {
            if (folder) onOpenFolder?.(folder)
            else onClearOrganization?.()
          }}
        />
      </ScrollArea>
    </div>
  )

  return (
    <div ref={splitRef} className="flex h-full min-w-0 flex-col">
      <CredentialToolbar
        title={
          organizationSelection.kind === "folder"
            ? organizationSelection.folder.name
            : organizationSelection.kind === "tag"
              ? organizationSelection.tag.name
              : organizationSelection.kind === "unfiled"
                ? "Unfiled"
                : "All Credentials"
        }
        query={query}
        sort={filters.sort ?? "name"}
        direction={filters.direction ?? "ascending"}
        refreshing={loadingList}
        selectionMode={selectionMode}
        density={layout.density}
        onQueryChange={setQuery}
        onSortChange={(sort, direction) =>
          setFilters((f) => ({ ...f, sort, direction, offset: 0 }))
        }
        onRefresh={() => void refresh()}
        onCreate={openNewEditor}
        onToggleSelectionMode={() => {
          setSelectionMode((current) => !current)
          setCheckedIds(new Set())
        }}
        onDensityChange={handleDensityChange}
      />
      {error ? (
        <PageBody className="flex-none py-3">
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        </PageBody>
      ) : null}
      {selectionMode ? (
        <BulkActionsBar
          selected={(page?.items ?? []).filter((item) => checkedIds.has(item.id))}
          onOrganize={openOrganizeDialog}
          onMoveToRoot={(items) => void moveItemsToRoot(items)}
          onClear={() => setCheckedIds(new Set())}
        />
      ) : null}
      {isSplit ? (
        <div className="min-h-0 min-w-0 flex-1">
          <ResizablePanelGroup
            orientation="horizontal"
            defaultLayout={initialPanelLayout.current}
            onLayoutChanged={(panelLayout, details) =>
              handlePanelLayout(panelLayout, details.isUserInteraction)
            }
          >
            <ResizablePanel id={LIST_PANEL_ID} minSize="18%" maxSize="45%">
              <div className="h-full min-h-0 border-r">{listPanel}</div>
            </ResizablePanel>
            <ResizableHandle />
            <ResizablePanel id={DETAIL_PANEL_ID}>
              <div className="flex h-full min-h-0 flex-col">{detailPanel}</div>
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>
      ) : (
        <div
          className={cn(
            "flex min-h-0 flex-1 flex-col",
            mobileDetailOpen ? "[&>*:first-child]:flex [&>*:last-child]:hidden" : "",
          )}
        >
          {/* Below the split width exactly one pane is visible at a time.
              Rendering both panes here mirrors the split branch's structure
              without mounting two detail views: visibility is toggled by
              the wrapper. */}
          <div className={cn(mobileDetailOpen ? "hidden min-h-0 flex-1" : "flex min-h-0 flex-1 flex-col border-b")}>
            {listPanel}
          </div>
          <div className={cn(mobileDetailOpen ? "flex min-h-0 flex-1 flex-col" : "hidden min-h-0 flex-1")}>
            {detailPanel}
          </div>
        </div>
      )}
      <CredentialEditor
        open={editorOpen}
        existing={editorExisting}
        organizationService={organizationService}
        vaultId={activeVaultId}
        initialFolderId={editorInitialFolderId}
        service={service}
        onClose={() => setEditorOpen(false)}
        onSaved={() => {
          refreshSelected()
          notifyOrganizationChanged()
        }}
        onDirtyChange={setEditorDirty}
      />
      <CredentialActionDialog
        action={credentialAction}
        service={service}
        onClose={() => setCredentialAction(null)}
        onChanged={() => {
          refreshSelected()
          notifyOrganizationChanged()
        }}
        onRemoved={handleCredentialRemoved}
      />
      <CredentialOrganizeDialog
        request={organizeRequest}
        service={organizationService}
        onClose={() => setOrganizeRequest(null)}
        onCompleted={(items) => {
          uncheckItems(items)
          refreshSelected()
          notifyOrganizationChanged()
        }}
      />
    </div>
  )
}
