import { Vault } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type {
  OnboardingDraft,
  OnboardingStepValidationState,
} from "../contracts"
import { firstIssueForField, unmappedIssues } from "../contracts/validation"
import { describedBy } from "@/lib/utils"

const VAULT_FIELDS = ["vault.name"]

export function VaultStep({
  draft,
  validation,
  disabled = false,
  onDraftChange,
}: {
  draft: OnboardingDraft
  validation: OnboardingStepValidationState
  disabled?: boolean
  onDraftChange: (patch: Partial<OnboardingDraft>) => void
}) {
  const nameIssue = firstIssueForField(validation.issues, "vault.name")
  const remainingIssues = unmappedIssues(validation.issues, VAULT_FIELDS)

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-secondary text-secondary-foreground">
          <Vault className="size-5" aria-hidden="true" />
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight">Create the first vault</h2>
          <p className="text-sm leading-6 text-muted-foreground">
            The default vault is named Personal. Vaults are isolated spaces
            inside the encrypted database; this step creates the first one.
          </p>
        </div>
      </div>

      <div className="grid gap-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor="vault-name">Vault name</Label>
          <Input
            id="vault-name"
            value={draft.vaultName}
            onChange={(event) => onDraftChange({ vaultName: event.target.value })}
            placeholder="Personal"
            disabled={disabled}
            aria-invalid={nameIssue ? true : undefined}
            aria-describedby={describedBy(
              "vault-name-help",
              nameIssue ? "vault-name-error" : null,
            )}
            autoComplete="off"
          />
          <FieldDescription id="vault-name-help">
            Personal is the recommended default. Kavrix validates the name when
            you continue; this window does not decide acceptance.
          </FieldDescription>
          {nameIssue ? (
            <FieldError id="vault-name-error">{nameIssue.message}</FieldError>
          ) : null}
        </div>

      </div>

      <Alert>
        <Vault aria-hidden="true" />
        <AlertTitle>Isolation starts with the first vault</AlertTitle>
        <AlertDescription>
          Initialization creates the vault as independently encrypted storage
          and verifies it before setup can complete.
        </AlertDescription>
      </Alert>

      {validation.message ? (
        <Alert variant={validation.status === "invalid" ? "destructive" : "default"}>
          <Vault aria-hidden="true" />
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
