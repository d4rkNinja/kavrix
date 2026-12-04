import { useState } from "react"
import { LoaderCircle, SearchCheck, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import type { OnboardingDraft } from "../contracts/form"
import type { OnboardingIncompleteInspectionResult } from "../contracts"
import { sanitizeDisplayText } from "../contracts/validation"
import { normalizeOnboardingError, type OnboardingService } from "../service"
import { SecretInput } from "./SecretInput"

const INSPECTION_STATE_LABELS: Record<
  OnboardingIncompleteInspectionResult["state"],
  string
> = {
  none: "no incomplete setup found",
  incomplete: "incomplete setup found",
  ambiguous: "inspection result is uncertain",
}

export function IncompleteInspectionAction({
  draft,
  service,
}: {
  draft: OnboardingDraft
  service: OnboardingService
}) {
  const [pending, setPending] = useState(false)
  const [inspection, setInspection] =
    useState<OnboardingIncompleteInspectionResult | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [mongoInspectionUri, setMongoInspectionUri] = useState("")

  async function inspect(): Promise<void> {
    setPending(true)
    setErrorMessage(null)
    try {
      const result = await service.inspectIncomplete({
        profileId: draft.profileId,
        storage:
          draft.storageType === "mongodb"
            ? {
                type: "mongodb",
                database: draft.mongoDatabase,
                databaseCollection: draft.mongoDatabaseCollection,
                vaultCollection: draft.mongoVaultCollection,
                allowInsecureTransport: draft.mongoAllowInsecureTransport,
              }
            : { type: "local", dataFile: draft.localDataFile },
        keyFile: draft.keyFile,
        recoveryFile: draft.recoveryFile,
        ...(draft.storageType === "mongodb" && mongoInspectionUri.length > 0
          ? { mongoUri: mongoInspectionUri }
          : {}),
      })
      setInspection(result)
    } catch (error) {
      setInspection(null)
      setErrorMessage(normalizeOnboardingError(error).message)
    } finally {
      // The one-time server-inspection credential is dropped immediately after
      // the IPC operation settles. JavaScript string erasure is best-effort,
      // but retaining it in React state would be an avoidable copy.
      setMongoInspectionUri("")
      setPending(false)
    }
  }

  return (
    <div className="rounded-lg border border-dashed p-3">
      <div className="flex flex-col gap-3">
        <div>
          <h4 className="text-sm font-medium">Incomplete setup inspection</h4>
          <p className="mt-1 text-xs leading-5 text-muted-foreground">
            Inspection examines files left behind by an interrupted setup without
            decrypting them; it cannot prove a passphrase is correct. If you
            supply the MongoDB URI, it is used once for a server lookup, held
            only in memory, and never stored.
          </p>
        </div>
        {draft.storageType === "mongodb" ? (
          <SecretInput
            id="mongodb-inspection-uri"
            label="MongoDB URI for one-time inspection"
            value={mongoInspectionUri}
            onChange={setMongoInspectionUri}
            description="Optional. Used only for this inspection, never persisted or returned. Leave empty to receive an explicit server-state-unknown result."
            placeholder="mongodb://…"
            disabled={pending || !service.isBackendAvailable()}
            autoComplete="off"
          />
        ) : null}
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={pending || !service.isBackendAvailable()}
            onClick={() => {
              void inspect()
            }}
          >
            {pending ? (
              <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
            ) : (
              <SearchCheck aria-hidden="true" />
            )}
            Inspect incomplete setup
          </Button>
        </div>
      </div>

      {errorMessage ? (
        <Alert className="mt-3" variant="destructive">
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>Inspection failed safely</AlertTitle>
          <AlertDescription>{errorMessage}</AlertDescription>
        </Alert>
      ) : null}

      {inspection ? (
        <div className="mt-3 rounded-lg bg-muted/50 p-3" role="status">
          <p className="text-sm font-medium">
            Backend inspection: {INSPECTION_STATE_LABELS[inspection.state]}
          </p>
          <ul className="mt-2 list-inside list-disc space-y-1 text-xs leading-5 text-muted-foreground">
            {inspection.guidance.map((item) => (
              <li key={item}>{sanitizeDisplayText(item, 320)}</li>
            ))}
          </ul>
          {inspection.artifacts.length > 0 ? (
            <ul className="mt-3 space-y-1 text-xs break-words text-muted-foreground">
              {inspection.artifacts.map((artifact) => (
                <li key={`${artifact.artifactKind}:${artifact.path}`}>
                  <span className="font-medium text-foreground">
                    {sanitizeDisplayText(artifact.artifactKind, 96)}
                  </span>{" "}
                  · {sanitizeDisplayText(artifact.kind, 96)} · {artifact.consistency} ·{" "}
                  {sanitizeDisplayText(artifact.path, 320)}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
