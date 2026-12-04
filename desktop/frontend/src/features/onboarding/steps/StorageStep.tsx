import { useState } from "react"
import { Database, FolderOpen, LoaderCircle, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type {
  OnboardingConnectionCheckState,
  OnboardingDraft,
  OnboardingPickerOutcome,
  OnboardingStepValidationState,
} from "../contracts"
import {
  firstIssueForField,
  unmappedIssues,
} from "../contracts/validation"
import { describedBy } from "@/lib/utils"
import { OnboardingTooltip } from "../components/OnboardingTooltip"
import { SecretInput } from "../components/SecretInput"
import { StorageSelector } from "../components/StorageSelector"

const STORAGE_FIELDS = [
  "storage.dataFile",
  "storage.database",
  "storage.databaseCollection",
  "storage.vaultCollection",
  "mongoUri",
]

export function StorageStep({
  draft,
  mongoUri,
  validation,
  connectionCheck,
  disabled = false,
  onDraftChange,
  onMongoUriChange,
  onPickFile,
  onTestConnection,
}: {
  draft: OnboardingDraft
  mongoUri: string
  validation: OnboardingStepValidationState
  connectionCheck: OnboardingConnectionCheckState
  disabled?: boolean
  onDraftChange: (patch: Partial<OnboardingDraft>) => void
  onMongoUriChange: (value: string) => void
  onPickFile: () => Promise<OnboardingPickerOutcome>
  onTestConnection: () => Promise<boolean>
}) {
  const [pickerMessage, setPickerMessage] = useState<string | null>(null)
  const dataFileIssue = firstIssueForField(validation.issues, "storage.dataFile")
  const databaseIssue = firstIssueForField(validation.issues, "storage.database")
  const databaseCollectionIssue = firstIssueForField(
    validation.issues,
    "storage.databaseCollection",
  )
  const vaultCollectionIssue = firstIssueForField(
    validation.issues,
    "storage.vaultCollection",
  )
  const mongoUriIssue = firstIssueForField(validation.issues, "mongoUri")
  const remainingIssues = unmappedIssues(validation.issues, STORAGE_FIELDS)

  async function chooseDataFile(): Promise<void> {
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
      <div className="space-y-2">
        <h2 className="text-xl font-semibold tracking-tight">Choose encrypted storage</h2>
        <p className="text-sm leading-6 text-muted-foreground">
          Local storage on this device is the recommended default. MongoDB is
          available as advanced zero-knowledge storage and never receives
          readable vault data.
        </p>
      </div>

      <StorageSelector
        value={draft.storageType}
        disabled={disabled}
        onChange={(storageType) => onDraftChange({ storageType })}
      />

      {draft.storageType === "local" ? (
        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-1">
            <Label htmlFor="storage-data-file">Encrypted container file</Label>
            <OnboardingTooltip
              label="About the encrypted container file"
              content="A single protected file that will hold the encrypted database on this device. It is created during initialization, not when you choose the path."
            />
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              id="storage-data-file"
              value={draft.localDataFile}
              onChange={(event) =>
                onDraftChange({ localDataFile: event.target.value })
              }
              placeholder="/path/to/kavrix/container.kvx"
              disabled={disabled}
              aria-invalid={dataFileIssue ? true : undefined}
              aria-describedby={describedBy(
                "storage-data-file-help",
                dataFileIssue ? "storage-data-file-error" : null,
              )}
              autoComplete="off"
            />
            <Button
              type="button"
              variant="outline"
              disabled={disabled}
              onClick={() => {
                void chooseDataFile()
              }}
            >
              <FolderOpen aria-hidden="true" />
              Choose file
            </Button>
          </div>
          <FieldDescription id="storage-data-file-help">
            Choose a destination for a new protected file. Kavrix checks
            ownership, permissions, and conflicts before creation — nothing is
            written until initialization.
          </FieldDescription>
          {dataFileIssue ? (
            <FieldError id="storage-data-file-error">{dataFileIssue.message}</FieldError>
          ) : null}
          {pickerMessage ? (
            <p className="text-sm text-muted-foreground" role="status">
              {pickerMessage}
            </p>
          ) : null}
        </div>
      ) : (
        <div className="flex flex-col gap-5 rounded-xl border bg-card p-4">
          <div className="flex items-start gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-secondary-foreground">
              <Database className="size-4" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-sm font-medium">MongoDB zero-knowledge settings</h3>
              <p className="mt-1 text-xs leading-5 text-muted-foreground">
                Database and collection names are non-secret configuration. The
                connection URI is a secret used only to validate, test, and
                initialize your storage — it is never saved.
              </p>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <div className="flex flex-col gap-2">
              <Label htmlFor="mongo-database">Database</Label>
              <Input
                id="mongo-database"
                value={draft.mongoDatabase}
                onChange={(event) =>
                  onDraftChange({ mongoDatabase: event.target.value })
                }
                placeholder="kavrix"
                disabled={disabled}
                aria-invalid={databaseIssue ? true : undefined}
                aria-describedby={describedBy(
                  databaseIssue ? "mongo-database-error" : null,
                )}
                autoComplete="off"
              />
              {databaseIssue ? (
                <FieldError id="mongo-database-error">{databaseIssue.message}</FieldError>
              ) : null}
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="mongo-database-collection">Database collection</Label>
              <Input
                id="mongo-database-collection"
                value={draft.mongoDatabaseCollection}
                onChange={(event) =>
                  onDraftChange({ mongoDatabaseCollection: event.target.value })
                }
                placeholder="databases"
                disabled={disabled}
                aria-invalid={databaseCollectionIssue ? true : undefined}
                aria-describedby={describedBy(
                  databaseCollectionIssue ? "mongo-database-collection-error" : null,
                )}
                autoComplete="off"
              />
              {databaseCollectionIssue ? (
                <FieldError id="mongo-database-collection-error">
                  {databaseCollectionIssue.message}
                </FieldError>
              ) : null}
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="mongo-vault-collection">Vault collection</Label>
              <Input
                id="mongo-vault-collection"
                value={draft.mongoVaultCollection}
                onChange={(event) =>
                  onDraftChange({ mongoVaultCollection: event.target.value })
                }
                placeholder="vaults"
                disabled={disabled}
                aria-invalid={vaultCollectionIssue ? true : undefined}
                aria-describedby={describedBy(
                  vaultCollectionIssue ? "mongo-vault-collection-error" : null,
                )}
                autoComplete="off"
              />
              {vaultCollectionIssue ? (
                <FieldError id="mongo-vault-collection-error">
                  {vaultCollectionIssue.message}
                </FieldError>
              ) : null}
            </div>
          </div>

          <SecretInput
            id="mongo-uri"
            label="MongoDB connection URI"
            value={mongoUri}
            onChange={onMongoUriChange}
            placeholder="mongodb+srv://…"
            disabled={disabled}
            autoComplete="off"
            error={mongoUriIssue?.message ?? null}
            description="Never written to the profile configuration, browser storage, logs, progress events, or the review summary."
          />

          <div className="flex items-start gap-3 rounded-lg border border-dashed p-3">
            <Checkbox
              id="mongo-allow-insecure"
              checked={draft.mongoAllowInsecureTransport}
              disabled={disabled}
              onCheckedChange={(checked) =>
                onDraftChange({ mongoAllowInsecureTransport: checked })
              }
              aria-describedby="mongo-allow-insecure-help"
            />
            <div className="flex flex-col gap-1">
              <Label htmlFor="mongo-allow-insecure" className="leading-5">
                Allow insecure remote transport
              </Label>
              <FieldDescription id="mongo-allow-insecure-help">
                Leave this off for normal deployments. Kavrix checks transport
                encryption before connecting and may still reject an insecure
                remote deployment even when this is enabled.
              </FieldDescription>
            </div>
          </div>

          {draft.mongoAllowInsecureTransport ? (
            <Alert variant="destructive">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Insecure transport explicitly enabled</AlertTitle>
              <AlertDescription>
                Zero-knowledge encryption protects content confidentiality, but
                insecure transport still exposes metadata and is inappropriate for
                normal remote deployments.
              </AlertDescription>
            </Alert>
          ) : null}

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <Button
              type="button"
              variant="outline"
              disabled={
                disabled ||
                connectionCheck.status === "pending" ||
                mongoUri.length === 0
              }
              onClick={() => {
                void onTestConnection()
              }}
            >
              {connectionCheck.status === "pending" ? (
                <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
              ) : null}
              Test connection
            </Button>
            {connectionCheck.message ? (
              <p
                className={
                  connectionCheck.status === "failed"
                    ? "text-sm text-destructive"
                    : "text-sm text-muted-foreground"
                }
                role="status"
              >
                {connectionCheck.message}
              </p>
            ) : (
              <p className="text-sm text-muted-foreground">
                Optional advance check. Initialization always performs its own
                connection and transaction verification.
              </p>
            )}
          </div>
        </div>
      )}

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
