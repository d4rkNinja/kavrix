import { FolderKanban, KeyRound } from "lucide-react"

import { FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type {
  OnboardingDraft,
  OnboardingStepValidationState,
} from "../contracts"
import { firstIssueForField, unmappedIssues } from "../contracts/validation"
import { describedBy } from "@/lib/utils"
import { StepValidationFeedback } from "../components/StepValidationFeedback"

const VAULT_FIELDS = ["profileId", "vault.name"]

const workspaces = [
  {
    icon: KeyRound,
    title: "Credentials",
    description:
      "Store passwords, API keys, and individual secrets with their own fields and tags.",
  },
  {
    icon: FolderKanban,
    title: "Projects",
    description:
      "Manage dynamic environments and securely run applications with injected secrets.",
  },
]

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
  const profileIssue = firstIssueForField(validation.issues, "profileId")
  const nameIssue = firstIssueForField(validation.issues, "vault.name")
  const remainingIssues = unmappedIssues(validation.issues, VAULT_FIELDS)

  const existingMode = draft.mode === "existing"
  const showProfileId = draft.additionalProfile || existingMode

  return (
    <div className="flex flex-col gap-4">
      {showProfileId ? (
        <div className="flex flex-col gap-2">
          <Label htmlFor="profile-id">New profile id</Label>
          <Input
            id="profile-id"
            value={draft.profileId}
            onChange={(event) => onDraftChange({ profileId: event.target.value })}
            placeholder="second"
            disabled={disabled}
            aria-invalid={profileIssue ? true : undefined}
            aria-describedby={describedBy(
              "profile-id-help",
              profileIssue ? "profile-id-error" : null,
            )}
            autoComplete="off"
          />
          <FieldDescription id="profile-id-help">
            {existingMode
              ? draft.existingProfileIds.length > 0
                ? `This profile routes to the existing vault. ${draft.existingProfileIds.join(", ")} is already registered — choose a different id.`
                : "This profile routes to the existing vault. Keep the default id or choose your own."
              : draft.existingProfileIds.length > 0
                ? `Another profile is already registered (${draft.existingProfileIds.join(", ")}). Choose a new id; the existing profile is never changed.`
                : "Choose a new id; the existing profile is never changed."}
          </FieldDescription>
          {profileIssue ? (
            <FieldError id="profile-id-error">{profileIssue.message}</FieldError>
          ) : null}
        </div>
      ) : null}

      {existingMode ? null : (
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
            Personal is the recommended default. The engine validates the name
            when you continue.
          </FieldDescription>
          {nameIssue ? (
            <FieldError id="vault-name-error">{nameIssue.message}</FieldError>
          ) : null}
        </div>
      )}

      <section className="flex flex-col gap-3 border-t pt-4">
        <h2 className="text-section-title font-semibold">What lives in this vault</h2>
        <ul className="grid gap-3 sm:grid-cols-2">
          {workspaces.map((workspace) => (
            <li key={workspace.title} className="flex min-w-0 items-start gap-2.5">
              <workspace.icon
                className="mt-0.5 size-4 shrink-0 text-muted-foreground"
                aria-hidden="true"
              />
              <div className="min-w-0">
                <h3 className="text-section-title font-semibold">{workspace.title}</h3>
                <p className="mt-0.5 text-sm leading-5 text-muted-foreground">
                  {workspace.description}
                </p>
              </div>
            </li>
          ))}
        </ul>
        <p className="text-xs leading-5 text-muted-foreground">
          {existingMode
            ? "Both workspaces use the same encrypted vault. Registration does not create a project or change the vault; the engine verifies your owner key against it before completing."
            : "Both workspaces use the same encrypted vault. Setup does not create a project, and the vault is verified before setup can complete."}
        </p>
      </section>

      <StepValidationFeedback
        message={validation.message}
        authoritative={validation.authoritative}
        status={validation.status}
        issues={remainingIssues}
      />
    </div>
  )
}
