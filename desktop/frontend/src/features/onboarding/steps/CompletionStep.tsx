import { useState } from "react"
import { CircleCheck, LoaderCircle, ShieldCheck, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { IncompleteInspectionAction } from "../components/IncompleteInspectionAction"
import type { OnboardingInitializationResult } from "../contracts"
import type { OnboardingDraft } from "../contracts/form"
import { sanitizeDisplayText } from "../contracts/validation"
import {
  normalizeOnboardingError,
  type OnboardingService,
} from "../service"

export function CompletionStep({
  result,
  draft,
  service,
}: {
  result: OnboardingInitializationResult | null
  draft: OnboardingDraft
  service: OnboardingService
}) {
  const [actionPending, setActionPending] = useState<"status" | null>(null)
  const [actionMessage, setActionMessage] = useState<string | null>(null)

  async function checkStatus(): Promise<void> {
    setActionPending("status")
    setActionMessage(null)
    try {
      const status = await service.status()
      setActionMessage(
        `Backend status: ${status.state}${status.message ? ` — ${sanitizeDisplayText(status.message, 240)}` : ""}`,
      )
    } catch (error) {
      setActionMessage(normalizeOnboardingError(error).message)
    } finally {
      setActionPending(null)
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary">
          <CircleCheck className="size-5" aria-hidden="true" />
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight">Setup result</h2>
          <p className="text-sm leading-6 text-muted-foreground">
            Setup is complete only when the backend verifies the owner key,
            encrypted database, recovery kit, and profile selection. Nothing
            beyond that evidence is claimed.
          </p>
        </div>
      </div>

      {result === null ? (
        <Alert>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>No verified setup result</AlertTitle>
          <AlertDescription>
            The backend did not return a verified initialization result, so
            setup is not complete. This window never fabricates completion —
            repeat the steps with the backend connected to finish setup.
          </AlertDescription>
        </Alert>
      ) : (
        <section className="rounded-lg border border-dashed p-4" aria-label="Verified initialization result">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">Verified initialization</Badge>
            <Badge variant="outline">{result.storageType}</Badge>
          </div>
          <dl className="mt-4 grid gap-3 text-sm md:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">Profile</dt>
              <dd className="font-medium break-words">{sanitizeDisplayText(result.profileId)}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Vault ID</dt>
              <dd className="font-medium break-words">{sanitizeDisplayText(result.vaultId)}</dd>
            </div>
            <div className="md:col-span-2">
              <dt className="text-muted-foreground">Storage location</dt>
              <dd className="font-medium break-words">{sanitizeDisplayText(result.storageLocation)}</dd>
            </div>
            <div className="md:col-span-2">
              <dt className="text-muted-foreground">Recovery kit</dt>
              <dd className="font-medium break-words">{sanitizeDisplayText(result.recoveryFile)}</dd>
            </div>
          </dl>
          <ul className="mt-4 grid gap-2 text-sm md:grid-cols-2">
            {[
              ["Owner key authenticated", result.verification.keyFileAuthenticated],
              ["Datastore readback authenticated", result.verification.datastoreReadbackAuthenticated],
              ["Recovery kit authenticated", result.verification.recoveryKitAuthenticated],
              ["Profile selected", result.verification.profileSelected],
            ].map(([label, verified]) => (
              <li key={String(label)} className="flex items-center gap-2">
                {verified ? (
                  <CircleCheck className="size-4 text-primary" aria-hidden="true" />
                ) : (
                  <TriangleAlert className="size-4 text-muted-foreground" aria-hidden="true" />
                )}
                {label}: {verified ? "verified" : "not verified"}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="rounded-lg border border-dashed p-4" aria-label="Finishing up">
        <h3 className="flex items-center gap-2 text-sm font-medium">
          <ShieldCheck className="size-4" aria-hidden="true" />
          Finishing up
        </h3>
        {result !== null ? (
          <ul className="mt-3 list-inside list-disc space-y-2 text-sm leading-6 text-muted-foreground">
            <li>
              Move the recovery kit to separate secure storage and keep its
              passphrase independent. Together they are the only way back into
              your data if the master passphrase is lost.
            </li>
            <li>
              You can close this window when you are done — your passphrases
              were cleared from the form after initialization, and the encrypted
              files do not depend on this window staying open.
            </li>
            <li>
              Continue in the vault workspace: unlock with your master
              passphrase to manage credentials, projects, and secure notes. The
              verified installation above is the complete setup result.
            </li>
          </ul>
        ) : (
          <p className="mt-3 text-sm leading-6 text-muted-foreground">
            There is nothing to finish because the backend did not verify an
            initialization. No completion, encryption, or storage success is
            implied by reaching this screen.
          </p>
        )}
        <div className="mt-4 flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
          <Button
            type="button"
            variant="outline"
            disabled={actionPending !== null || !service.isBackendAvailable()}
            onClick={() => {
              void checkStatus()
            }}
          >
            {actionPending === "status" ? (
              <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
            ) : null}
            Re-check installation status
          </Button>
          <p className="text-xs leading-5 text-muted-foreground">
            Asks the backend to report the current installation state again; it
            does not change anything.
          </p>
        </div>
        <div className="mt-4">
          <IncompleteInspectionAction draft={draft} service={service} />
        </div>
        {actionMessage ? (
          <p className="mt-3 text-sm text-muted-foreground" role="status">
            {actionMessage}
          </p>
        ) : null}
      </section>
    </div>
  )
}
