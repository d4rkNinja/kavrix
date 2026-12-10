import { useState } from "react"
import { Dices } from "lucide-react"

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
import { StepValidationFeedback } from "../components/StepValidationFeedback"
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
        `${outcome.message} Enter the ${draft.mode === "existing" ? "existing owner key file" : "protected destination"} path manually instead.`,
      )
    }
  }

  const existingMode = draft.mode === "existing"

  return (
    <div className="flex flex-col gap-5">
      <section className="flex flex-col gap-4">
        <div>
          <h2 className="text-section-title font-semibold">Owner key</h2>
          <p className="mt-1 text-sm leading-5 text-muted-foreground">
            {existingMode
              ? "Point to the owner key file created when this vault was initialized. Registration proves your passphrase opens it and that it belongs to the container you chose."
              : "The owner key controls the encrypted database. It is stored in a protected file and encrypted with the master passphrase below."}
          </p>
        </div>
        <ArtifactPathField
          inputId="owner-key-file"
          label={existingMode ? "Existing owner key file" : "Owner key file"}
          tooltipContent={
            existingMode
              ? "The owner key file from the original initialization. Registration only reads it to prove access — it is never rewritten."
              : "The owner key controls access to everything in the encrypted database. It is stored in its own protected file and encrypted with the master passphrase you choose here."
          }
          value={draft.keyFile}
          placeholder="/path/to/kavrix/owner.key"
          disabled={disabled}
          error={keyFileIssue?.message ?? null}
          pickerMessage={pickerMessage}
          onChange={(keyFile) => onDraftChange({ keyFile })}
          onPickFile={chooseKeyFile}
        />
      </section>

      <section className="flex flex-col gap-4 border-t pt-4">
        <div>
          <h2 className="text-section-title font-semibold">Master passphrase</h2>
          <p className="mt-1 text-sm leading-5 text-muted-foreground">
            {existingMode
              ? "Enter the passphrase that protects this owner key file. It is checked by the engine during registration and is never saved by this window."
              : "It protects the owner key file. It is not a vault item password and is never displayed in the review."}
          </p>
        </div>

        {existingMode ? (
          <div className="grid gap-4 lg:grid-cols-2">
            <SecretInput
              id="master-passphrase"
              label="Existing master passphrase"
              value={secrets.masterPassphrase}
              onChange={(value) => onSecretsChange({ masterPassphrase: value })}
              placeholder="Enter the existing master passphrase"
              disabled={disabled}
              error={masterIssue?.message ?? null}
              description="Visibility is explicit and temporary. Be aware of screen sharing and shoulder surfing."
            />
          </div>
        ) : (
          <>
            <div className="grid gap-4 lg:grid-cols-2">
              <SecretInput
                id="master-passphrase"
                label="Master passphrase"
                value={secrets.masterPassphrase}
                onChange={(value) => onSecretsChange({ masterPassphrase: value })}
                placeholder="Enter a unique master passphrase"
                disabled={disabled}
                error={masterIssue?.message ?? null}
                description="Use a unique passphrase. Policy and confirmation checks are verified by the Kavrix engine when you continue."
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
                <Dices aria-hidden="true" /> Generate a strong master passphrase
              </Button>
            </div>

            <PassphraseStrength
              status={validation.status}
              authoritative={validation.authoritative}
              strength={validation.strength}
              label="Master passphrase strength"
            />
          </>
        )}
      </section>

      <StepValidationFeedback
        message={validation.message}
        authoritative={validation.authoritative}
        status={validation.status}
        issues={remainingIssues}
      />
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
