import { useState } from "react"
import { FileKey, FolderOpen, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type {
  OnboardingDraft,
  OnboardingPickerOutcome,
  OnboardingSecretDraft,
  OnboardingStepValidationState,
} from "../contracts"
import { firstIssueForField, unmappedIssues } from "../contracts/validation"
import { describedBy } from "@/lib/utils"
import { OnboardingTooltip } from "../components/OnboardingTooltip"
import { PassphraseStrength } from "../components/PassphraseStrength"
import { SecretInput } from "../components/SecretInput"

const SECURITY_FIELDS = [
  "keyFile",
  "masterPassphrase",
  "masterPassphraseConfirmation",
]

export function SecurityStep({
  draft,
  secrets,
  validation,
  disabled = false,
  onDraftChange,
  onSecretsChange,
  onPickFile,
}: {
  draft: OnboardingDraft
  secrets: OnboardingSecretDraft
  validation: OnboardingStepValidationState
  disabled?: boolean
  onDraftChange: (patch: Partial<OnboardingDraft>) => void
  onSecretsChange: (patch: Partial<OnboardingSecretDraft>) => void
  onPickFile: () => Promise<OnboardingPickerOutcome>
}) {
  const [pickerMessage, setPickerMessage] = useState<string | null>(null)
  const keyFileIssue = firstIssueForField(validation.issues, "keyFile")
  const masterIssue = firstIssueForField(validation.issues, "masterPassphrase")
  const confirmationIssue = firstIssueForField(
    validation.issues,
    "masterPassphraseConfirmation",
  )
  const remainingIssues = unmappedIssues(validation.issues, SECURITY_FIELDS)

  async function chooseKeyFile(): Promise<void> {
    setPickerMessage(null)
    const outcome = await onPickFile()
    if (outcome.status === "unavailable" || outcome.status === "error") {
      setPickerMessage(
        `${outcome.message} Enter the protected destination path manually instead.`,
      )
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-secondary text-secondary-foreground">
          <FileKey className="size-5" aria-hidden="true" />
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight">Protect the owner key</h2>
          <p className="text-sm leading-6 text-muted-foreground">
            The master passphrase protects the owner key file. It is not a vault
            item password and it is never displayed in the review.
          </p>
        </div>
      </div>

      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-1">
          <Label htmlFor="owner-key-file">Owner key file</Label>
          <OnboardingTooltip
            label="About the owner key file"
            content="The owner key controls access to everything in the encrypted database. It is stored in its own protected file and encrypted with the master passphrase you choose here."
          />
        </div>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            id="owner-key-file"
            value={draft.keyFile}
            onChange={(event) => onDraftChange({ keyFile: event.target.value })}
            placeholder="/path/to/kavrix/owner.key"
            disabled={disabled}
            aria-invalid={keyFileIssue ? true : undefined}
            aria-describedby={describedBy(
              "owner-key-file-help",
              keyFileIssue ? "owner-key-file-error" : null,
            )}
            autoComplete="off"
          />
          <Button
            type="button"
            variant="outline"
            disabled={disabled}
            onClick={() => {
              void chooseKeyFile()
            }}
          >
            <FolderOpen aria-hidden="true" />
            Choose file
          </Button>
        </div>
        <FieldDescription id="owner-key-file-help">
          Choose a destination for a new protected file. Kavrix enforces
          owner-only permissions and checks for conflicts before creation.
        </FieldDescription>
        {keyFileIssue ? (
          <FieldError id="owner-key-file-error">{keyFileIssue.message}</FieldError>
        ) : null}
        {pickerMessage ? (
          <p className="text-sm text-muted-foreground" role="status">{pickerMessage}</p>
        ) : null}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <SecretInput
          id="master-passphrase"
          label="Master passphrase"
          value={secrets.masterPassphrase}
          onChange={(value) => onSecretsChange({ masterPassphrase: value })}
          placeholder="Enter a unique master passphrase"
          disabled={disabled}
          error={masterIssue?.message ?? null}
          description="Use a unique passphrase. Policy and confirmation checks are verified by the Kavrix backend when you continue."
        />
        <SecretInput
          id="master-passphrase-confirmation"
          label="Confirm master passphrase"
          value={secrets.masterPassphraseConfirmation}
          onChange={(value) =>
            onSecretsChange({ masterPassphraseConfirmation: value })
          }
          placeholder="Repeat the master passphrase"
          disabled={disabled}
          error={confirmationIssue?.message ?? null}
          description="Visibility is explicit and temporary. Be aware of screen sharing and shoulder surfing."
        />
      </div>

      <PassphraseStrength
        status={validation.status}
        authoritative={validation.authoritative}
        strength={validation.strength}
        label="Master passphrase strength"
      />

      <Alert>
        <TriangleAlert aria-hidden="true" />
        <AlertTitle>Passphrases cannot be recovered by Kavrix</AlertTitle>
        <AlertDescription>
          The recovery step creates an independent recovery path. If both the
          master passphrase and recovery material are lost, encrypted data is
          unrecoverable by design.
        </AlertDescription>
      </Alert>

      {validation.message ? (
        <Alert variant={validation.status === "invalid" ? "destructive" : "default"}>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>
            {validation.authoritative ? "Backend validation feedback" : "Preliminary form feedback"}
          </AlertTitle>
          <AlertDescription>{validation.message}</AlertDescription>
        </Alert>
      ) : null}
      {remainingIssues.length > 0 ? (
        <ul className="list-inside list-disc text-sm text-destructive" role="alert">
          {remainingIssues.map((issue) => (
            <li key={`${issue.field}:${issue.code}`}>{issue.message}</li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}
