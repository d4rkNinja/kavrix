import { useRef, useState } from "react"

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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import type { NoteMetadata, NoteService } from "../contracts"
import { NoteEditorPane, type NoteEditorPaneHandle } from "./NoteEditorPane"

/**
 * Modal wrapper around the shared editor pane (used for credential-attached
 * notes). All editing, save-state, and downgrade logic lives in
 * `NoteEditorPane`; this wrapper only owns the dialog lifecycle and the
 * dirty-discard confirmation.
 */
export function NoteEditorDialog({
  open,
  service,
  existing,
  initialContent,
  credential,
  onClose,
  onSaved,
}: {
  open: boolean
  service: NoteService
  existing?: NoteMetadata | null
  initialContent?: string
  credential?: { id: string } | { name: string }
  onClose(): void
  onSaved(): void
}) {
  const paneRef = useRef<NoteEditorPaneHandle | null>(null)
  const [dirty, setDirty] = useState(false)
  const [confirmDiscard, setConfirmDiscard] = useState(false)

  function requestClose() {
    if (dirty) {
      setConfirmDiscard(true)
    } else {
      onClose()
    }
  }

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (!next) requestClose()
        }}
      >
        <DialogContent
          size="full"
          framed
          className="w-[min(1100px,calc(100vw-2rem))]"
        >
          <DialogHeader>
            <DialogTitle>{existing ? "Edit note" : "New note"}</DialogTitle>
            <DialogDescription>
              {credential
                ? "Attached to this credential. Folder and tags come from the credential."
                : "Stored encrypted in the vault."}
            </DialogDescription>
          </DialogHeader>
          {open ? (
            <NoteEditorPane
              key={existing ? `${existing.id}:${existing.revision}` : "new"}
              ref={paneRef}
              service={service}
              existing={existing ?? null}
              initialContent={initialContent ?? ""}
              credential={credential}
              onDirtyChange={setDirty}
              onDiscard={requestClose}
              onSaved={() => {
                setDirty(false)
                onSaved()
                onClose()
              }}
            />
          ) : null}
        </DialogContent>
      </Dialog>
      <AlertDialog open={confirmDiscard} onOpenChange={setConfirmDiscard}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Discard unsaved changes?</AlertDialogTitle>
            <AlertDialogDescription>
              This note draft stays in memory only. Closing now discards it permanently.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep editing</AlertDialogCancel>
            <div className="flex gap-2">
              <Button
                variant="outline"
                onClick={async () => {
                  if (await paneRef.current?.save()) {
                    setConfirmDiscard(false)
                  }
                }}
              >
                Save and close
              </Button>
              <AlertDialogAction
                onClick={() => {
                  setConfirmDiscard(false)
                  setDirty(false)
                  onClose()
                }}
              >
                Discard draft
              </AlertDialogAction>
            </div>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
