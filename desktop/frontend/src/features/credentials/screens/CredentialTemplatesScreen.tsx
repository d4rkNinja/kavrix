import { useEffect, useMemo, useRef, useState } from "react"

import { PageBody } from "@/components/layout/page"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import { FIELD_TYPE_LABELS } from "../contracts"
import type {
  CredentialTemplateDetail,
  CredentialTemplateMetadata,
} from "../contracts"
import { type CredentialService } from "../service"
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

  const sortedFields = useMemo(
    () => (detail ? detail.fields.slice().sort((a, b) => a.sortOrder - b.sortOrder) : []),
    [detail],
  )

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-x-clip overflow-y-auto lg:grid lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)] lg:overflow-hidden">
      <PageBody flush className="gap-3 border-b max-lg:shrink-0 lg:border-r lg:border-b-0">
        <h2 className="text-sm font-semibold">Built-in templates</h2>
        <p className="text-xs leading-5 text-muted-foreground">
          Built-in templates are read-only in this engine; create credentials from them in the vault.
        </p>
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
            className="min-h-0 lg:flex-1"
            templates={templates}
            selectedId={selectedId ?? undefined}
            onSelect={(templateId) => {
              setDetail(null)
              setError(null)
              setSelectedId(templateId)
            }}
          />
        )}
      </PageBody>
      <ScrollArea className="max-lg:shrink-0">
        <div className="grid min-w-0 grid-cols-1 gap-3 p-3 lg:p-4">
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
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No template selected</EmptyTitle>
                <EmptyDescription>
                  Select a template to preview its field schema.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <div>
                <h2 className="text-panel-title leading-6 font-semibold">{detail.displayName}</h2>
                <p className="mt-1 text-sm leading-5 text-muted-foreground">{detail.description}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {detail.category} · schema v{detail.schemaVersion}
                  {detail.customFieldsAllowed ? " · custom fields allowed" : ""}
                </p>
              </div>
              <div className="divide-y border-y">
                {sortedFields.map((field) => (
                  <div
                    key={field.key}
                    className="flex items-center justify-between gap-3 py-2.5"
                  >
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{field.label}</p>
                      <p className="truncate text-xs text-muted-foreground" title={field.description ? `${field.key} · ${FIELD_TYPE_LABELS[field.fieldType]} · ${field.description}` : undefined}>
                        <span className="font-mono">{field.key}</span> · {FIELD_TYPE_LABELS[field.fieldType]}
                        {field.description ? ` · ${field.description}` : ""}
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-wrap justify-end gap-1">
                      {field.required ? <Badge variant="outline">required</Badge> : null}
                      {field.sensitive ? <Badge variant="secondary">sensitive</Badge> : null}
                      {field.repeatable ? <Badge variant="outline">repeatable</Badge> : null}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </ScrollArea>
    </div>
  )
}
