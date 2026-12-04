import type { ReactElement } from "react"
import { Copy, FolderInput, FolderOutput, Pencil, Tag, Trash2 } from "lucide-react"

import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuGroup,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu"
import type { CredentialSummary } from "../contracts"
import type { CredentialActionKind } from "./CredentialActionDialog"

/**
 * Invocation surface for credential row context menus. Every callback is the
 * exact screen-level handler the detail-pane buttons and the bulk-action bar
 * use; the menu never implements operation logic itself.
 */
export interface CredentialRowMenuActions {
  /**
   * Selection standardization when the menu opens (right-click, long press,
   * or a keyboard-synthesized contextmenu event): the row becomes the primary
   * selection, and an existing multi-selection is preserved exactly when the
   * row is inside it.
   */
  onMenuOpen(item: CredentialSummary): void
  /**
   * Effective operation targets for the row: the multi-selection when the
   * row participates in it, otherwise just the row itself.
   */
  targetsFor(item: CredentialSummary): CredentialSummary[]
  onOpen(item: CredentialSummary): void
  onEdit(item: CredentialSummary): void
  onAction(kind: CredentialActionKind, item: CredentialSummary): void
  onMoveToFolder(items: CredentialSummary[]): void
  onMoveToRoot(items: CredentialSummary[]): void
  onAddTags(items: CredentialSummary[]): void
  onRemoveTags(items: CredentialSummary[]): void
  onClearSelection(): void
}

/**
 * Wraps a credential list row with its context menu. The trigger renders as
 * the row element itself, so no wrapper elements alter the list layout and
 * drag-and-drop behavior is preserved. Browsers synthesize `contextmenu`
 * events for the platform keyboard shortcut (ContextMenu key / Shift+F10)
 * on the focused row, so keyboard invocation is inherited from the platform.
 */
export function CredentialRowContextMenu({
  item,
  actions,
  row,
}: {
  item: CredentialSummary
  actions: CredentialRowMenuActions
  row: ReactElement
}) {
  const targets = actions.targetsFor(item)
  const multi = targets.length > 1
  return (
    <ContextMenu
      onOpenChange={(open) => {
        if (open) actions.onMenuOpen(item)
      }}
    >
      <ContextMenuTrigger render={row} />
      <ContextMenuContent>
        {multi ? (
          <>
            <ContextMenuGroup>
              <ContextMenuLabel>{targets.length} credentials selected</ContextMenuLabel>
            </ContextMenuGroup>
            <ContextMenuItem onClick={() => actions.onMoveToFolder(targets)}>
              <FolderInput /> Move to folder…
            </ContextMenuItem>
            <ContextMenuItem
              disabled={targets.every((target) => !target.folderId)}
              onClick={() => actions.onMoveToRoot(targets)}
            >
              <FolderOutput /> Move to vault root
            </ContextMenuItem>
            <ContextMenuItem onClick={() => actions.onAddTags(targets)}>
              <Tag /> Add tags…
            </ContextMenuItem>
            <ContextMenuItem onClick={() => actions.onRemoveTags(targets)}>
              <Tag /> Remove tags…
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem onClick={() => actions.onClearSelection()}>Clear selection</ContextMenuItem>
          </>
        ) : (
          <>
            <ContextMenuItem onClick={() => actions.onOpen(item)}>Open</ContextMenuItem>
            <ContextMenuItem onClick={() => actions.onEdit(item)}>
              <Pencil /> Edit fields…
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem onClick={() => actions.onAction("rename", item)}>
              <Pencil /> Rename…
            </ContextMenuItem>
            <ContextMenuItem onClick={() => actions.onAction("duplicate", item)}>
              <Copy /> Duplicate…
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem onClick={() => actions.onMoveToFolder([item])}>
              <FolderInput /> Move to folder…
            </ContextMenuItem>
            <ContextMenuItem disabled={!item.folderId} onClick={() => actions.onMoveToRoot([item])}>
              <FolderOutput /> Move to vault root
            </ContextMenuItem>
            <ContextMenuItem onClick={() => actions.onAddTags([item])}>
              <Tag /> Add tags…
            </ContextMenuItem>
            <ContextMenuItem disabled={item.tags.length === 0} onClick={() => actions.onRemoveTags([item])}>
              <Tag /> Remove tags…
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem variant="destructive" onClick={() => actions.onAction("remove", item)}>
              <Trash2 /> Remove…
            </ContextMenuItem>
          </>
        )}
      </ContextMenuContent>
    </ContextMenu>
  )
}
