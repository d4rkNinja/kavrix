import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import { FIELD_TYPE_LABELS } from "../contracts"
import type {
  CredentialTemplateDetail,
  CredentialTemplateMetadata,
} from "../contracts"
import { CredentialServiceError, type CredentialService } from "../service"
import { TemplatePicker } from "../components/TemplatePicker"

export function CredentialTemplatesScreen({
  service,
}: {
  service: CredentialService
}) {
  const [templates, setTemplates] = useState<CredentialTemplateMetadata[] | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<CredentialTemplateDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const detailRequest = useRef(0)

  useEffect(() => {
    service
      .templateList()
      .then(setTemplates)
      .catch((cause: unknown) =>
        setError(cause instanceof Error ? cause.message : "Failed to load templates."),
      )
  }, [service])

  useEffect(() => {
    if (!selectedId) {
      return
    }
    const requestId = ++detailRequest.current
    setLoadingDetail(true)
    service
      .templateGet(selectedId)
      .then((result) => {
        if (requestId === detailRequest.current) {
          setDetail(result)
          setError(null)
        }
      })
      .catch((cause: unknown) => {
        if (requestId === detailRequest.current) {
          setDetail(null)
          setError(cause instanceof Error ? cause.message : "Failed to load template.")
        }
      })
      .finally(() => {
        if (requestId === detailRequest.current) {
          setLoadingDetail(false)
        }
      })
  }, [selectedId, service])

  const unsupported = useCallback(async (action: () => Promise<void>) => {
    setActionError(null)
    try {
      await action()
    } catch (cause) {
      if (
        cause instanceof CredentialServiceError &&
        cause.category === "unsupported"
      ) {
        setActionError(
          "User-defined templates are not supported by this engine yet. Built-in templates are read-only.",
        )
      } else {
        setActionError(cause instanceof Error ? cause.message : "Operation failed.")
      }
    }
  }, [])

  const sortedFields = useMemo(
    () => (detail ? detail.fields.slice().sort((a, b) => a.sortOrder - b.sortOrder) : []),
    [detail],
  )

  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[minmax(220px,340px)_1fr]">
      <div className="grid content-start gap-3 border-b p-3 lg:border-b-0 lg:border-r">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">Built-in templates</h2>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void unsupported(() => service.templateCreate())}
          >
            New template
          </Button>
        </div>
        {templates === null && error !== null ? (
          <p className="text-sm text-muted-foreground">Templates could not be loaded.</p>
        ) : templates === null ? (
          <div className="grid gap-2">
            {Array.from({ length: 5 }, (_, index) => (
              <Skeleton key={index} className="h-12 w-full" />
            ))}
          </div>
        ) : (
          <TemplatePicker
            templates={templates}
            selectedId={selectedId ?? undefined}
            onSelect={(templateId) => {
              setDetail(null)
              setError(null)
              setActionError(null)
              setSelectedId(templateId)
            }}
          />
        )}
      </div>
      <ScrollArea>
        <div className="grid gap-4 p-4">
          {actionError ? (
            <Alert>
              <AlertDescription>{actionError}</AlertDescription>
            </Alert>
          ) : null}
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {loadingDetail ? (
            <div className="grid gap-2" aria-busy="true" aria-label="Loading template details">
              <Skeleton className="h-7 w-1/3" />
              {Array.from({ length: 4 }, (_, index) => (
                <Skeleton key={index} className="h-12 w-full" />
              ))}
            </div>
          ) : !detail ? (
            <p className="pt-10 text-center text-sm text-muted-foreground">
              Select a template to preview its field schema.
            </p>
          ) : (
            <>
              <div>
                <h2 className="text-lg font-semibold">{detail.displayName}</h2>
                <p className="text-sm text-muted-foreground">{detail.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  <Badge variant="outline">{detail.category}</Badge>
                  <Badge variant="outline">schema v{detail.schemaVersion}</Badge>
                  {detail.customFieldsAllowed ? (
                    <Badge variant="secondary">custom fields allowed</Badge>
                  ) : null}
                </div>
              </div>
              <div className="grid gap-1">
                {sortedFields.map((field) => (
                  <div
                    key={field.key}
                    className="flex items-center justify-between gap-3 rounded-md border px-3 py-2"
                  >
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{field.label}</p>
                      <p className="truncate text-xs text-muted-foreground">
                        {field.key} · {FIELD_TYPE_LABELS[field.fieldType]}
                        {field.description ? ` · ${field.description}` : ""}
                      </p>
                    </div>
                    <div className="flex shrink-0 gap-1">
                      {field.required ? <Badge>required</Badge> : null}
                      {field.sensitive ? <Badge variant="secondary">sensitive</Badge> : null}
                      {field.repeatable ? <Badge variant="outline">repeatable</Badge> : null}
                    </div>
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void unsupported(() => service.templateUpdate())}
                >
                  Edit template
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void unsupported(() => service.templateRemove())}
                >
                  Remove template
                </Button>
              </div>
            </>
          )}
        </div>
      </ScrollArea>
    </div>
  )
}
