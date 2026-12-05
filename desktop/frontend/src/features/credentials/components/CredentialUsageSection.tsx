import { useCallback, useEffect, useState } from "react"
import { Activity, RefreshCw } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { formatTimestamp } from "@/lib/format"
import type { CredentialUsageEvent, CredentialUsageReader } from "../usage"

/**
 * Compact, metadata-only usage summary for one credential.
 *
 * It requests events filtered by credential id from the usage service; no
 * variable, field, or decrypted value is ever part of the request or render.
 */
export function CredentialUsageSection({
  credentialId,
  reader,
}: {
  credentialId: string
  reader?: CredentialUsageReader
}) {
  const [events, setEvents] = useState<CredentialUsageEvent[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    if (!reader) return
    setLoading(true)
    setError(null)
    try {
      setEvents(await reader.listCredentialUsage(credentialId, 5))
    } catch (cause) {
      setEvents([])
      setError(cause instanceof Error ? cause.message : "Usage could not be loaded.")
    } finally {
      setLoading(false)
    }
  }, [credentialId, reader])

  useEffect(() => {
    void refresh()
  }, [refresh])

  return (
    <section aria-label="Credential usage" className="rounded-xl border bg-muted/20 p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="size-4 text-muted-foreground" aria-hidden="true" />
          <h3 className="text-sm font-medium">Usage</h3>
          {events.length > 0 ? <Badge variant="outline">{events.length} recent</Badge> : null}
        </div>
        {reader ? (
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label="Refresh usage"
            disabled={loading}
            onClick={() => void refresh()}
          >
            <RefreshCw className={loading ? "animate-spin motion-reduce:animate-none" : undefined} aria-hidden="true" />
          </Button>
        ) : null}
      </div>
      {!reader ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Usage metadata is available in the desktop app.
        </p>
      ) : loading && events.length === 0 ? (
        <div className="mt-2 grid gap-1.5" aria-busy="true">
          <Skeleton className="h-4 w-2/3" />
          <Skeleton className="h-4 w-1/2" />
        </div>
      ) : error ? (
        <p className="mt-2 text-xs text-destructive">{error}</p>
      ) : events.length === 0 ? (
        <p className="mt-2 text-xs text-muted-foreground">
          No recorded usage references this credential.
        </p>
      ) : (
        <ul className="mt-2 grid gap-1.5">
          {events.map((event) => (
            <li key={event.id} className="flex min-w-0 items-center justify-between gap-2 text-xs">
              <span className="flex min-w-0 items-center gap-1.5">
                <span className="truncate font-medium">{event.eventType}</span>
                <Badge variant="secondary" className="shrink-0">{event.status}</Badge>
              </span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {formatTimestamp(event.timestamp)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
