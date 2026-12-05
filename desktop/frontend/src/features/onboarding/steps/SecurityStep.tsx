import { useState } from "react"
import { FileKey, Sparkles, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import type {
  OnboardingDraft,
  OnboardingPickerOutcome,
  OnboardingSecretDraft,
  OnboardingStepValidationState,
} from "../contracts"
import { firstIssueForField, unmappedIssues } from "../contracts/validation"
import { ArtifactPathField } from "../components/ArtifactPathField"
import { PassphraseGeneratorDialog } from "../components/PassphraseGeneratorDialog"
import { PassphraseStrength } from "../components/PassphraseStrength"
import { SecretInput } from "../components/SecretInput"
import type { OnboardingService } from "../service"

const SECURITY_FIELDS = [
  "keyFile",
  "masterPassphrase",
  "masterPassphraseConfirmation",
]

export function SecurityStep({
  service,
  draft,
  secrets,
  validation,
  disabled = false,
  onDraftChange,
  onSecretsChange,
  onPickFile,
}: {
  service: OnboardingService
  draft: OnboardingDraft
  secrets: OnboardingSecretDraft
  validation: OnboardingStepValidationState
  disabled?: boolean
  onDraftChange: (patch: Partial<OnboardingDraft>) => void
  onSecretsChange: (patch: Partial<OnboardingSecretDraft>) => void
  onPickFile: () => Promise<OnboardingPickerOutcome>
}) {
  const [pickerMessage, setPickerMessage] = useState<string | null>(null)
  const [generatorOpen, setGeneratorOpen] = useState(false)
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

      <ArtifactPathField
        inputId="owner-key-file"
        label="Owner key file"
        tooltipContent="The owner key controls access to everything in the encrypted database. It is stored in its own protected file and encrypted with the master passphrase you choose here."
        value={draft.keyFile}
        placeholder="/path/to/kavrix/owner.key"
        disabled={disabled}
        error={keyFileIssue?.message ?? null}
        pickerMessage={pickerMessage}
        onChange={(keyFile) => onDraftChange({ keyFile })}
        onPickFile={chooseKeyFile}
      />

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

      <div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          onClick={() => setGeneratorOpen(true)}
        >
          <Sparkles aria-hidden="true" /> Generate a strong master passphrase
        </Button>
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
            {validation.authoritative ? "Validation feedback" : "Preliminary form feedback"}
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
      {generatorOpen ? (
        <PassphraseGeneratorDialog
          service={service}
          title="Generate master passphrase"
          description="Pick one 8-character word you can remember. Kavrix builds a strong passphrase around it with random letters, digits, and symbols."
          length={24}
          onClose={() => setGeneratorOpen(false)}
          onUse={(passphrase) => {
            onSecretsChange({
              masterPassphrase: passphrase,
              masterPassphraseConfirmation: passphrase,
            })
            setGeneratorOpen(false)
          }}
        />
      ) : null}
    </div>
  )
}
