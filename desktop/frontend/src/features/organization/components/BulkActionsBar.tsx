import { FolderInput, Tag, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import type { CredentialSummary } from "@/features/credentials/contracts"
import type { CredentialOrganizeKind } from "./CredentialOrganizeDialog"

/**
 * Bulk operations over the current checkbox selection. This bar is only the
 * invocation surface: every button funnels into the same screen-level dialog
 * and operation handlers that credential row context menus use, so bulk and
 * single-credential organization can never diverge.
 */
export function BulkActionsBar({
  selected,
  onOrganize,
  onMoveToRoot,
  onClear,
}: {
  selected: CredentialSummary[]
  onOrganize(kind: CredentialOrganizeKind, items: CredentialSummary[]): void
  onMoveToRoot(items: CredentialSummary[]): void
  onClear(): void
}) {
  if (selected.length === 0) return null

  return (
    <div className="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-3 py-1.5 text-sm">
      <span className="font-medium">{selected.length} selected</span>
      <Button type="button" variant="outline" size="sm" onClick={() => onOrganize("move", selected)}>
        <FolderInput className="size-4" /> Move to folder
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => onMoveToRoot(selected)}>
        Move to root
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => onOrganize("add-tags", selected)}>
        <Tag className="size-4" /> Add tags
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => onOrganize("remove-tags", selected)}>
        Remove tags
      </Button>
      <div className="flex-1" />
      <Button type="button" variant="ghost" size="sm" onClick={onClear}>
        <X className="size-4" /> Clear selection
      </Button>
    </div>
  )
}
