import { useState } from "react"
import {
  CircleCheck,
  FolderKanban,
  KeyRound,
  LoaderCircle,
  TriangleAlert,
} from "lucide-react"

import { DetailItem, DetailList } from "@/components/layout/section"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
  onOpenWorkspace,
}: {
  result: OnboardingInitializationResult | null
  draft: OnboardingDraft
  service: OnboardingService
  onOpenWorkspace: (destination: "credentials" | "projects") => void
}) {
  const [actionPending, setActionPending] = useState<"status" | null>(null)
  const [actionMessage, setActionMessage] = useState<string | null>(null)

  async function checkStatus(): Promise<void> {
    setActionPending("status")
    setActionMessage(null)
    try {
      const status = await service.status()
      setActionMessage(
        `Backend status: ${status.state}${status.message ? ` â€” ${sanitizeDisplayText(status.message, 240)}` : ""}`,
      )
    } catch (error) {
      setActionMessage(normalizeOnboardingError(error).message)
    } finally {
      setActionPending(null)
    }
  }

  const verifications = result
    ? [
        ["Owner key authenticated", result.verification.keyFileAuthenticated],
        ["Datastore readback authenticated", result.verification.datastoreReadbackAuthenticated],
        ["Recovery kit authenticated", result.verification.recoveryKitAuthenticated],
        ["Profile selected", result.verification.profileSelected],
      ] as const
    : []

  return (
    <div className="flex flex-col gap-4">
      {result === null ? (
        <Alert>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>No verified setup result</AlertTitle>
          <AlertDescription>
            The engine did not return a verified initialization result, so setup
            is not complete. This window never fabricates completion. Repeat the
            steps with the engine connected to finish setup.
          </AlertDescription>
        </Alert>
      ) : (
        <section aria-label="Verified initialization result" className="flex flex-col gap-4 border-b pb-4">
          <div className="flex items-start gap-3">
            <CircleCheck className="mt-0.5 size-5 shrink-0 text-primary" aria-hidden="true" />
            <div className="min-w-0">
              <h2 className="text-section-title font-semibold tracking-tight">
                Vault initialized
              </h2>
              <p className="mt-1 text-sm leading-5 text-muted-foreground">
                The engine verified every protected artifact before reporting
                this {result.storageType === "local" ? "local" : "MongoDB"} result.
              </p>
            </div>
          </div>

          <ul className="grid gap-2 border-y py-4 sm:grid-cols-2">
            {verifications.map(([label, verified]) => (
              <li key={label} className="flex items-center gap-2 text-sm">
                {verified ? (
                  <CircleCheck className="size-4 shrink-0 text-primary" aria-hidden="true" />
                ) : (
                  <TriangleAlert className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                )}
                <span className={verified ? undefined : "text-muted-foreground"}>
                  {label}: {verified ? "verified" : "not verified"}
                </span>
              </li>
            ))}
          </ul>

          <DetailList columns={2}>
            <DetailItem mono label="Profile" value={sanitizeDisplayText(result.profileId)} />
            <DetailItem mono label="Vault ID" value={sanitizeDisplayText(result.vaultId)} />
            <DetailItem mono className="md:col-span-2" label="Storage location" value={sanitizeDisplayText(result.storageLocation)} />
            <DetailItem mono className="md:col-span-2" label="Recovery kit" value={sanitizeDisplayText(result.recoveryFile)} />
          </DetailList>
        </section>
      )}

      {result !== null ? (
        <section className="flex flex-col gap-3" aria-label="Open a workspace">
          <p className="text-sm leading-5 text-muted-foreground">
            Unlock the vault once, then land in the workspace you choose.
            Both options open the same initialized vault.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Button type="button" onClick={() => onOpenWorkspace("credentials")}>
              <KeyRound aria-hidden="true" />
              Open Credentials
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenWorkspace("projects")}
            >
              <FolderKanban aria-hidden="true" />
              Open Projects
            </Button>
          </div>
        </section>
      ) : null}

      <section className="flex flex-col gap-3 border-t pt-4" aria-label="Finishing up">
        <h2 className="text-section-title font-semibold">Finishing up</h2>
        {result !== null ? (
          <ul className="list-inside list-disc space-y-2 text-sm leading-6 text-muted-foreground">
            <li>
              Move the recovery kit to separate secure storage and keep its
              passphrase independent. Together they are the only way back into
              your data if the master passphrase is lost.
            </li>
            <li>
              You can close this window when you are done. Your passphrases were
              cleared from the form after initialization, and the encrypted
              files do not depend on this window staying open.
            </li>
          </ul>
        ) : (
          <p className="text-sm leading-6 text-muted-foreground">
            There is nothing to finish because the engine did not verify an
            initialization. No completion, encryption, or storage success is
            implied by reaching this screen.
          </p>
        )}
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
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
            Asks the engine to report the current installation state again; it
            does not change anything.
          </p>
        </div>
        <IncompleteInspectionAction draft={draft} service={service} />
        {actionMessage ? (
          <p className="text-sm text-muted-foreground" role="status">
            {actionMessage}
          </p>
        ) : null}
      </section>
    </div>
  )
}
