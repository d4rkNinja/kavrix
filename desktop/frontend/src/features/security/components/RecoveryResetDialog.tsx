import { useState } from "react"
import { ChevronDownIcon, FolderOpen, LifeBuoy, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { SecretInput } from "@/features/onboarding/components/SecretInput"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import type { KeyContextInput } from "../contracts"
import {
  normalizeKeyRecoveryResetError,
  type KeyRecoveryResetClient,
  type KeyRecoveryResetResult,
} from "../recovery-reset"

export type RecoveryResetPickPurpose = "owner-key-file" | "recovery-kit-file"

interface ResetContextState {
  profileId: string
  configDir: string
  keyFile: string
  mongoUri: string
  allowInsecureTransport: boolean
}

const emptyContext: ResetContextState = {
  profileId: "",
  configDir: "",
  keyFile: "",
  mongoUri: "",
  allowInsecureTransport: false,
}

function toKeyContext(context: ResetContextState): KeyContextInput {
  return {
    ...(context.profileId.trim() ? { profileId: context.profileId.trim() } : {}),
    ...(context.configDir.trim() ? { configDir: context.configDir.trim() } : {}),
    ...(context.keyFile.trim() ? { keyFile: context.keyFile.trim() } : {}),
    ...(context.mongoUri ? { mongoUri: context.mongoUri } : {}),
    ...(context.allowInsecureTransport ? { allowInsecureTransport: true } : {}),
  }
}

function describeResetError(cause: unknown): string {
  const normalized = normalizeKeyRecoveryResetError(cause)
  if (normalized.category === "authentication") {
    return "The recovery kit or its passphrase was not accepted. Check the kit file and passphrase, then try again."
  }
  if (normalized.category === "backend-unavailable") {
    return "Recovery reset is not available right now — the secure backend did not respond. Nothing was changed."
  }
  if (normalized.category === "unsupported") {
    return "Recovery reset is not supported by this version of Kavrix."
  }
  return normalized.message
}

function ContextFields({
  idPrefix,
  value,
  onChange,
  disabled,
}: {
  idPrefix: string
  value: ResetContextState
  onChange: (value: ResetContextState) => void
  disabled: boolean
}) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="border-t pt-3">
      <CollapsibleTrigger
        type="button"
        className="cursor-pointer flex w-full items-center justify-between text-left text-sm font-medium transition-colors outline-none hover:bg-hover focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
      >
        Advanced: profile, storage, or key-file location
        <ChevronDownIcon
          className={`transition-transform motion-reduce:transition-none${open ? " rotate-180" : ""}`}
          aria-hidden="true"
        />
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-3 pt-3">
        <p className="text-xs leading-5 text-muted-foreground">
          Only change these if Kavrix cannot find your installation
          automatically. Leave empty to use the active profile.
        </p>
        <div className="grid gap-2">
          <Label htmlFor={`${idPrefix}-profile`}>Profile ID</Label>
          <Input
            id={`${idPrefix}-profile`}
            value={value.profileId}
            disabled={disabled}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => onChange({ ...value, profileId: event.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${idPrefix}-config-dir`}>Configuration folder</Label>
          <Input
            id={`${idPrefix}-config-dir`}
            value={value.configDir}
            disabled={disabled}
            autoComplete="off"
            spellCheck={false}
            placeholder="/path/to/kavrix-config"
            onChange={(event) => onChange({ ...value, configDir: event.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${idPrefix}-key-file`}>Owner key file</Label>
          <Input
            id={`${idPrefix}-key-file`}
            value={value.keyFile}
            disabled={disabled}
            autoComplete="off"
            spellCheck={false}
            placeholder="/path/to/owner.key"
            onChange={(event) => onChange({ ...value, keyFile: event.target.value })}
          />
        </div>
        <SecretInput
          id={`${idPrefix}-mongo-uri`}
          label="MongoDB connection URI"
          value={value.mongoUri}
          disabled={disabled}
          onChange={(mongoUri) => onChange({ ...value, mongoUri })}
          autoComplete="off"
          description="Only needed when your vault uses remote database storage. Used once for this operation and never stored."
        />
        <label className="flex items-start gap-2 text-sm">
          <Checkbox
            checked={value.allowInsecureTransport}
            disabled={disabled}
            onCheckedChange={(checked) =>
              onChange({ ...value, allowInsecureTransport: checked === true })
            }
          />
          <span>Allow insecure remote transport for this operation.</span>
        </label>
      </CollapsibleContent>
    </Collapsible>
  )
}

export function RecoveryResetDialog({
  open,
  client,
  onOpenChange,
  onPickFile,
  onRecovered,
}: {
  open: boolean
  client: KeyRecoveryResetClient
  onOpenChange: (open: boolean) => void
  onPickFile?: (purpose: RecoveryResetPickPurpose) => Promise<string | null>
  onRecovered?: () => void
}) {
  const [step, setStep] = useState<0 | 1>(0)
  const [recoveryFile, setRecoveryFile] = useState("")
  const [recoveryPassphrase, setRecoveryPassphrase] = useState("")
  const [newPassphrase, setNewPassphrase] = useState("")
  const [confirmation, setConfirmation] = useState("")
  const [context, setContext] = useState<ResetContextState>(emptyContext)
  const [busy, setBusy] = useState(false)
  const [picking, setPicking] = useState<RecoveryResetPickPurpose | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<KeyRecoveryResetResult | null>(null)

  const backendAvailable = client.isBackendAvailable()
  const passphraseMismatch =
    newPassphrase.length >= 8 &&
    confirmation.length > 0 &&
    newPassphrase !== confirmation

  const clearSecrets = () => {
    setRecoveryPassphrase("")
    setNewPassphrase("")
    setConfirmation("")
    setContext((current) => ({ ...current, mongoUri: "" }))
  }

  const close = (next: boolean) => {
    if (!next) {
      clearSecrets()
      setStep(0)
      setRecoveryFile("")
      setError(null)
      setResult(null)
    }
    onOpenChange(next)
  }

  async function chooseFile(purpose: RecoveryResetPickPurpose): Promise<void> {
    if (!onPickFile || picking !== null) {
      return
    }
    setPicking(purpose)
    try {
      const path = await onPickFile(purpose)
      if (path !== null) {
        if (purpose === "recovery-kit-file") {
          setRecoveryFile(path)
        } else {
          setContext((current) => ({ ...current, keyFile: path }))
        }
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The file could not be selected.")
    } finally {
      setPicking(null)
    }
  }

  async function submit(): Promise<void> {
    setBusy(true)
    setError(null)
    try {
      const reset = await client.resetMasterPassphrase({
        context: toKeyContext(context),
        recoveryFile: recoveryFile.trim(),
        recoveryPassphrase,
        newPassphrase,
        newPassphraseConfirmation: confirmation,
      })
      setResult(reset)
      onRecovered?.()
    } catch (cause) {
      setError(describeResetError(cause))
    } finally {
      clearSecrets()
      setBusy(false)
    }
  }

  const stepOneReady =
    recoveryFile.trim().length > 0 && recoveryPassphrase.length > 0
  const stepTwoReady =
    newPassphrase.length >= 8 &&
    confirmation.length > 0 &&
    newPassphrase === confirmation

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="dialog-body sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <LifeBuoy className="size-4" aria-hidden="true" />
            Reset your master passphrase
          </DialogTitle>
          <DialogDescription>
            Use your recovery kit to set a new master passphrase. This does not
            reveal your stored secrets. It replaces owner-key access using the recovery
            kit while leaving database and vault root keys unchanged.
          </DialogDescription>
        </DialogHeader>

        <ol className="flex gap-2 text-xs" aria-label="Recovery reset steps">
          {["Recovery kit", "New passphrase"].map((name, index) => (
            <li
              key={name}
              aria-current={index === step ? "step" : undefined}
              className={
                index === step
                  ? "font-semibold text-foreground"
                  : "text-muted-foreground"
              }
            >
              {index + 1}. {name}
            </li>
          ))}
        </ol>

        <div className="grid gap-4">
          {!backendAvailable ? (
            <Alert>
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Recovery reset unavailable</AlertTitle>
              <AlertDescription>
                The secure backend is not connected to this window, so the
                reset cannot run. You can review the steps, but nothing will be
                changed.
              </AlertDescription>
            </Alert>
          ) : null}

          {step === 0 ? (
            <>
              <div className="grid gap-2">
                <Label htmlFor="reset-recovery-file">Recovery kit file</Label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    id="reset-recovery-file"
                    value={recoveryFile}
                    disabled={busy}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="/path/to/recovery.kvx"
                    onChange={(event) => setRecoveryFile(event.target.value)}
                  />
                  {onPickFile ? (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={busy || picking !== null}
                      onClick={() => {
                        void chooseFile("recovery-kit-file")
                      }}
                    >
                      <FolderOpen aria-hidden="true" />
                      {picking === "recovery-kit-file" ? "Choosing…" : "Choose file"}
                    </Button>
                  ) : null}
                </div>
                <p className="text-xs leading-5 text-muted-foreground">
                  The recovery kit file created during setup. You can also type
                  its full path.
                </p>
              </div>

              <SecretInput
                id="reset-recovery-passphrase"
                label="Recovery kit passphrase"
                value={recoveryPassphrase}
                disabled={busy}
                onChange={setRecoveryPassphrase}
                autoComplete="off"
                description="The independent passphrase that protects the recovery kit — not your old master passphrase."
              />

              <ContextFields
                idPrefix="reset-context"
                value={context}
                onChange={setContext}
                disabled={busy}
              />
            </>
          ) : null}

          {step === 1 ? (
            <>
              <Alert variant="destructive">
                <TriangleAlert aria-hidden="true" />
                <AlertTitle>Choose a passphrase you can keep safe</AlertTitle>
                <AlertDescription>
                  Your old master passphrase stops working once the reset
                  completes. Store the new one somewhere private — Kavrix cannot
                  recover it for you.
                </AlertDescription>
              </Alert>

              <SecretInput
                id="reset-new-passphrase"
                label="New master passphrase"
                value={newPassphrase}
                disabled={busy}
                onChange={setNewPassphrase}
                description="At least 8 characters. Protects the replacement owner key going forward."
              />
              <SecretInput
                id="reset-confirm-passphrase"
                label="Confirm new master passphrase"
                value={confirmation}
                disabled={busy}
                onChange={setConfirmation}
                error={
                  passphraseMismatch
                    ? "The new passphrases do not match."
                    : null
                }
              />
            </>
          ) : null}

          {error ? (
            <Alert variant="destructive">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Reset failed</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}

          {result ? (
            <Alert>
              <AlertTitle>Master passphrase reset</AlertTitle>
              <AlertDescription>
                The replacement owner key was published and verified by the backend
                {result.keyFile
                  ? ` (${sanitizeDisplayText(result.keyFile, 240)})`
                  : ""}
                . Close this window and unlock with your new master passphrase.
              </AlertDescription>
            </Alert>
          ) : null}
        </div>

        <DialogFooter>
          {step === 0 ? (
            <>
              <Button type="button" variant="outline" disabled={busy} onClick={() => close(false)}>
                Cancel
              </Button>
              <Button
                type="button"
                disabled={busy || !stepOneReady}
                onClick={() => {
                  setError(null)
                  setStep(1)
                }}
              >
                Continue
              </Button>
            </>
          ) : (
            <>
              <Button
                type="button"
                variant="outline"
                disabled={busy || result !== null}
                onClick={() => {
                  setError(null)
                  setStep(0)
                }}
              >
                Back
              </Button>
              {result ? (
                <Button type="button" onClick={() => close(false)}>
                  Done
                </Button>
              ) : (
                <Button
                  type="button"
                  disabled={
                    busy ||
                    !backendAvailable ||
                    !stepTwoReady ||
                    passphraseMismatch
                  }
                  onClick={() => void submit()}
                >
                  {busy ? "Resetting…" : "Reset master passphrase"}
                </Button>
              )}
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
