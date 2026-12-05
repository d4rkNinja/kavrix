import { useState } from "react"
import { LifeBuoy, Sparkles, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { FieldDescription, FieldError } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import type {
  OnboardingDraft,
  OnboardingPickerOutcome,
  OnboardingSecretDraft,
  OnboardingStepValidationState,
} from "../contracts"
import { firstIssueForField, unmappedIssues } from "../contracts/validation"
import { describedBy } from "@/lib/utils"
import { ArtifactPathField } from "../components/ArtifactPathField"
import { PassphraseGeneratorDialog } from "../components/PassphraseGeneratorDialog"
import { PassphraseStrength } from "../components/PassphraseStrength"
import { SecretInput } from "../components/SecretInput"
import type { OnboardingService } from "../service"

const RECOVERY_FIELDS = [
  "recoveryFile",
  "recoveryPassphrase",
  "recoveryPassphraseConfirmation",
  "recoveryAcknowledged",
]

export function RecoveryStep({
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
  const recoveryFileIssue = firstIssueForField(validation.issues, "recoveryFile")
  const passphraseIssue = firstIssueForField(
    validation.issues,
    "recoveryPassphrase",
  )
  const confirmationIssue = firstIssueForField(
    validation.issues,
    "recoveryPassphraseConfirmation",
  )
  const acknowledgementIssue = firstIssueForField(
    validation.issues,
    "recoveryAcknowledged",
  )
  const remainingIssues = unmappedIssues(validation.issues, RECOVERY_FIELDS)

  async function chooseRecoveryFile(): Promise<void> {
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
          <LifeBuoy className="size-5" aria-hidden="true" />
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight">Create independent recovery</h2>
          <p className="text-sm leading-6 text-muted-foreground">
            The recovery kit is protected by a separate passphrase. Initialization
            must authenticate the kit before completion is reported.
          </p>
        </div>
      </div>

      <Alert variant="destructive">
        <TriangleAlert aria-hidden="true" />
        <AlertTitle>Recovery is powerful and easy to misuse</AlertTitle>
        <AlertDescription>
          Anyone who obtains both the recovery kit and its independent passphrase
          can recover protected data. Store them separately. If both recovery
          material and the master passphrase are lost, Kavrix cannot decrypt your
          data.
        </AlertDescription>
      </Alert>

      <ArtifactPathField
        inputId="recovery-kit-file"
        label="Recovery kit file"
        tooltipContent="The recovery kit is the only independent way back into your data if the master passphrase is lost. Move it to separate secure storage after setup finishes."
        value={draft.recoveryFile}
        placeholder="/path/to/kavrix/recovery.kvx"
        disabled={disabled}
        error={recoveryFileIssue?.message ?? null}
        pickerMessage={pickerMessage}
        onChange={(recoveryFile) => onDraftChange({ recoveryFile })}
        onPickFile={chooseRecoveryFile}
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <SecretInput
          id="recovery-passphrase"
          label="Recovery passphrase"
          value={secrets.recoveryPassphrase}
          onChange={(value) => onSecretsChange({ recoveryPassphrase: value })}
          placeholder="Enter an independent recovery passphrase"
          disabled={disabled}
          error={passphraseIssue?.message ?? null}
          description="Must be different from the master passphrase. Kavrix verifies independence and strength during validation and initialization."
        />
        <SecretInput
          id="recovery-passphrase-confirmation"
          label="Confirm recovery passphrase"
          value={secrets.recoveryPassphraseConfirmation}
          onChange={(value) =>
            onSecretsChange({ recoveryPassphraseConfirmation: value })
          }
          placeholder="Repeat the recovery passphrase"
          disabled={disabled}
          error={confirmationIssue?.message ?? null}
          description="Use visibility only when your screen and surroundings are private."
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
          <Sparkles aria-hidden="true" /> Generate a strong recovery passphrase
        </Button>
      </div>

      <PassphraseStrength
        status={validation.status}
        authoritative={validation.authoritative}
        strength={validation.strength}
        label="Recovery passphrase strength"
      />

      <div className="rounded-lg border border-dashed p-4">
        <div className="flex items-start gap-3">
          <Checkbox
            id="recovery-acknowledged"
            checked={draft.recoveryAcknowledged}
            disabled={disabled}
            onCheckedChange={(checked) =>
              onDraftChange({ recoveryAcknowledged: checked })
            }
            aria-invalid={acknowledgementIssue ? true : undefined}
            aria-describedby={describedBy(
              "recovery-acknowledged-help",
              acknowledgementIssue ? "recovery-acknowledged-error" : null,
            )}
          />
          <div className="flex flex-col gap-1">
            <Label htmlFor="recovery-acknowledged" className="leading-5">
              I understand that recovery material must be stored separately and
              cannot be replaced if lost.
            </Label>
            <FieldDescription id="recovery-acknowledged-help">
              This acknowledgment is a reminder only — the recovery kit itself
              is verified cryptographically during initialization.
            </FieldDescription>
            {acknowledgementIssue ? (
              <FieldError id="recovery-acknowledged-error">
                {acknowledgementIssue.message}
              </FieldError>
            ) : null}
          </div>
        </div>
      </div>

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
          title="Generate recovery passphrase"
          description="Pick one 8-character word you can remember. Kavrix builds a strong independent recovery passphrase around it with random letters, digits, and symbols."
          length={32}
          onClose={() => setGeneratorOpen(false)}
          onUse={(passphrase) => {
            onSecretsChange({
              recoveryPassphrase: passphrase,
              recoveryPassphraseConfirmation: passphrase,
            })
            setGeneratorOpen(false)
          }}
        />
      ) : null}
    </div>
  )
}
