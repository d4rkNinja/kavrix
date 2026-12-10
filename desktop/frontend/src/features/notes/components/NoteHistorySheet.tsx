import { useCallback, useEffect, useState } from "react"
import { Eye, History, RotateCcw } from "lucide-react"

import { formatTimestamp } from "@/lib/format"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import type { NoteHistoryEntry, NoteMetadata, NoteService } from "../contracts"
import { MarkdownPreview } from "./MarkdownPreview"

/**
 * Version history for one secure note. Lists secret-free metadata only;
 * revealing a version or restoring it goes through the parent's explicit
 * confirmation flow (the same authorization weight as reveal/edit).
 * Restoring always creates a new revision — history is never overwritten.
 */
export function NoteHistorySheet({
  note,
  service,
  credential,
  includeArchived,
  revealedVersion,
  onClose,
  onRestored,
  onRevealRequest,
  onHideVersion,
}: {
  note: NoteMetadata | null
  service: NoteService
  credential?: { id: string } | { name: string }
  includeArchived: boolean
  /** Plaintext of a parent-authorized historical reveal, if any. */
  revealedVersion: { versionId: string; content: string } | null
  onClose(): void
  onRestored(): void
  onRevealRequest(entry: NoteHistoryEntry): void
  onHideVersion(): void
}) {
  const [entries, setEntries] = useState<NoteHistoryEntry[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [restorePending, setRestorePending] = useState<NoteHistoryEntry | null>(null)
  const [restoring, setRestoring] = useState(false)
  const archived = includeArchived

  const refresh = useCallback(async () => {
    if (!note) return
    setLoading(true)
    setError(null)
    try {
      const rows = await service.historyList({
        reference: note.id,
        ...(credential ? { credential } : {}),
        includeArchived: archived,
        limit: 100,
      })
      setEntries(rows)
    } catch (cause) {
      setEntries(null)
      setError(cause instanceof Error ? cause.message : "Note history could not be loaded.")
    } finally {
      setLoading(false)
    }
  }, [note, credential, archived, service])

  useEffect(() => {
    if (!note) {
      setEntries(null)
      setRestorePending(null)
      return
    }
    void refresh()
  }, [note, refresh])

  async function restore(entry: NoteHistoryEntry) {
    if (!note || restoring) return
    setRestoring(true)
    setError(null)
    try {
      await service.historyRestore({
        reference: note.id,
        ...(credential ? { credential } : {}),
        versionId: entry.versionId,
        expectedRevision: note.revision,
        includeArchived: archived,
        confirmed: true,
      })
      setRestorePending(null)
      onRestored()
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The historical version could not be restored.")
    } finally {
      setRestoring(false)
    }
  }

  return (
    <Sheet
      open={note !== null}
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
    >
      <SheetContent className="flex w-full flex-col sm:max-w-lg" aria-label="Note history">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <History className="size-4" aria-hidden="true" />
            History{note ? ` — ${note.title}` : ""}
          </SheetTitle>
          <SheetDescription>
            Earlier versions are stored encrypted in the vault (up to 100 per note). Restoring creates a new
            revision; the current version is kept in history too.
          </SheetDescription>
        </SheetHeader>

        {error ? (
          <Alert variant="destructive">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
              <span>{error}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void refresh()}>
                Retry
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        <ScrollArea className="min-h-0 flex-1">
          {loading && entries === null ? (
            <div className="grid gap-2 p-3" aria-busy="true" aria-label="Loading note history">
              {Array.from({ length: 4 }, (_, i) => (
                <Skeleton key={i} className="h-16" />
              ))}
            </div>
          ) : entries !== null && entries.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">
              No earlier versions yet. Edits, restores, archiving, and unarchiving create history entries.
            </p>
          ) : (
            <div className="grid gap-2 p-3">
              {(entries ?? []).map((entry) => (
                <div key={entry.versionId} className="rounded-md border px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{entry.changeSummary}</span>
                    {entry.sensitivity === "sensitive" ? <Badge variant="secondary">sensitive</Badge> : null}
                    {entry.archivedAt ? <Badge variant="outline">archived</Badge> : null}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {formatTimestamp(entry.createdAt)} · was revision {entry.sourceRevision}
                    {entry.changedFields.length > 0 ? ` · changed ${entry.changedFields.join(", ")}` : ""}
                    {entry.restoredFromVersion ? " · restored from history" : ""}
                  </p>
                  {revealedVersion?.versionId === entry.versionId ? (
                    <div className="mt-2 rounded-md border p-3">
                      {note?.format === "markdown" ? (
                        <MarkdownPreview content={revealedVersion.content} />
                      ) : (
                        <pre className="whitespace-pre-wrap break-words text-sm leading-6">{revealedVersion.content}</pre>
                      )}
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="mt-2"
                        onClick={onHideVersion}
                      >
                        Hide version
                      </Button>
                    </div>
                  ) : null}
                  <div className="mt-2 flex flex-wrap gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => onRevealRequest(entry)}
                      data-history-reveal={entry.versionId}
                    >
                      <Eye className="size-4" /> Reveal version…
                    </Button>
                    {restorePending?.versionId === entry.versionId ? (
                      <>
                        <Button
                          type="button"
                          size="sm"
                          disabled={restoring}
                          onClick={() => void restore(entry)}
                        >
                          {restoring ? "Restoring…" : "Confirm restore"}
                        </Button>
                        <Button type="button" variant="outline" size="sm" onClick={() => setRestorePending(null)}>
                          Cancel
                        </Button>
                      </>
                    ) : (
                      <Button type="button" variant="outline" size="sm" onClick={() => setRestorePending(entry)}>
                        <RotateCcw className="size-4" /> Restore…
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </ScrollArea>
      </SheetContent>
    </Sheet>
  )
}
