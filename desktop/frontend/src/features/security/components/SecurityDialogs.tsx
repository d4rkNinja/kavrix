import { useState } from "react"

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
  DialogScroll,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { PathInput } from "@/components/ui/path-input"
import { ChevronDownIcon } from "lucide-react"
import { SecretInput } from "@/features/onboarding/components/SecretInput"
import type { KeyOperationReceipt, SecurityService, SecurityVerification } from "../contracts"
import { normalizeSecurityError } from "../service"

interface ContextState {
  profileId: string
  keyFile: string
  mongoUri: string
  allowInsecureTransport: boolean
}

const emptyContext: ContextState = {
  profileId: "",
  keyFile: "",
  mongoUri: "",
  allowInsecureTransport: false,
}

function transportContext(context: ContextState) {
  return {
    ...(context.profileId ? { profileId: context.profileId } : {}),
    ...(context.keyFile ? { keyFile: context.keyFile } : {}),
    ...(context.mongoUri ? { mongoUri: context.mongoUri } : {}),
    ...(context.allowInsecureTransport ? { allowInsecureTransport: true } : {}),
  }
}

function ContextFields({
  idPrefix,
  value,
  onChange,
  disabled,
  onPickKeyFile,
}: {
  idPrefix: string
  value: ContextState
  onChange: (value: ContextState) => void
  disabled: boolean
  onPickKeyFile?: (defaultPath?: string, mode?: "open" | "save") => Promise<string | null>
}) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="border-t pt-3">
      <CollapsibleTrigger type="button">
        Advanced profile or storage routing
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
          <Label htmlFor={`${idPrefix}-profile`}>Profile ID override</Label>
          <Input
            id={`${idPrefix}-profile`}
            value={value.profileId}
            disabled={disabled}
            autoComplete="off"
            onChange={(event) => onChange({ ...value, profileId: event.target.value })}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`${idPrefix}-key-file`}>Protected key-file override</Label>
          <PathInput
            id={`${idPrefix}-key-file`}
            value={value.keyFile}
            disabled={disabled}
            placeholder="/path/to/owner.key"
            browseLabel="Choose file…"
            clearable
            onBrowse={onPickKeyFile ? () => onPickKeyFile(value.keyFile || undefined, "open") : undefined}
            onChange={(keyFile) => onChange({ ...value, keyFile })}
          />
        </div>
        <SecretInput
          id={`${idPrefix}-mongo-uri`}
          label="MongoDB URI for this operation"
          value={value.mongoUri}
          disabled={disabled}
          onChange={(mongoUri) => onChange({ ...value, mongoUri })}
          description="Used only for this operation. It is not stored in browser storage or profile configuration."
        />
        <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
          <Checkbox
            checked={value.allowInsecureTransport}
            disabled={disabled}
            onCheckedChange={(checked) => onChange({ ...value, allowInsecureTransport: checked === true })}
          />
          <span>Allow insecure MongoDB transport for this operation. Prefer encrypted transport.</span>
        </label>
      </CollapsibleContent>
    </Collapsible>
  )
}

function OperationError({ message }: { message: string | null }) {
  if (!message) return null
  return (
    <Alert variant="destructive">
      <AlertTitle>Operation failed</AlertTitle>
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  )
}

function ReceiptNotice({ receipt }: { receipt: KeyOperationReceipt | null }) {
  if (!receipt) return null
  return (
    <Alert>
      <AlertTitle>{receipt.verified ? "Verified protected key operation" : "Protected key operation"}</AlertTitle>
      <AlertDescription>{receipt.keyFile} — {receipt.semantics}</AlertDescription>
    </Alert>
  )
}

export function VerifySecurityDialog({
  open,
  service,
  onOpenChange,
  onChanged,
  onVerified,
}: {
  open: boolean
  service: SecurityService
  onOpenChange: (open: boolean) => void
  onChanged?: () => void
  onVerified?: (result: SecurityVerification) => void
}) {
  const [passphrase, setPassphrase] = useState("")
  const [context, setContext] = useState<ContextState>(emptyContext)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<SecurityVerification | null>(null)

  const clearSecrets = () => {
    setPassphrase("")
    setContext((current) => ({ ...current, mongoUri: "" }))
  }
  const close = (next: boolean) => {
    if (!next) {
      clearSecrets()
      setError(null)
      setResult(null)
    }
    onOpenChange(next)
  }

  async function submit() {
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const verification = await service.verify({ context: transportContext(context), passphrase })
      setResult(verification)
      onChanged?.()
      onVerified?.(verification)
    } catch (cause) {
      setError(normalizeSecurityError(cause).message)
    } finally {
      clearSecrets()
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="xl" framed>
        <DialogHeader>
          <DialogTitle>Verify security integrity</DialogTitle>
          <DialogDescription>
            Performs one authenticated end-to-end verification. Inspection alone is not proof of integrity.
          </DialogDescription>
        </DialogHeader>
        <DialogScroll className="grid gap-4">
          <SecretInput
            id="security-verify-passphrase"
            label="Owner key passphrase"
            value={passphrase}
            disabled={busy}
            onChange={setPassphrase}
            autoComplete="current-password"
          />
          <ContextFields idPrefix="security-verify" value={context} onChange={setContext} disabled={busy} />
          <OperationError message={error} />
          {result ? (
            <Alert>
              <AlertTitle>Integrity verified</AlertTitle>
              <AlertDescription>
                {result.key.vaultCount} vault(s), database revision {result.key.databaseRevision}. Catalog:{" "}
                {result.catalogVerified ? "verified" : "not verified"}. Revision anchor:{" "}
                {result.revisionAnchorVerified ? "verified" : "not verified"}. Vaults:{" "}
                {result.vaultsVerified ? "verified" : "not verified"}.
              </AlertDescription>
            </Alert>
          ) : null}
        </DialogScroll>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={() => close(false)}>Close</Button>
          <Button type="button" disabled={busy || passphrase.length === 0} onClick={() => void submit()}>
            {busy ? "Verifying…" : "Verify integrity"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function ChangePassphraseDialog({
  open,
  service,
  onOpenChange,
  onChanged,
}: {
  open: boolean
  service: SecurityService
  onOpenChange: (open: boolean) => void
  onChanged: () => void
}) {
  const [step, setStep] = useState(0)
  const [currentPassphrase, setCurrentPassphrase] = useState("")
  const [newPassphrase, setNewPassphrase] = useState("")
  const [confirmation, setConfirmation] = useState("")
  const [confirmed, setConfirmed] = useState(false)
  const [context, setContext] = useState<ContextState>(emptyContext)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [receipt, setReceipt] = useState<KeyOperationReceipt | null>(null)

  const clearSecrets = () => {
    setCurrentPassphrase("")
    setNewPassphrase("")
    setConfirmation("")
    setContext((current) => ({ ...current, mongoUri: "" }))
  }
  const close = (next: boolean) => {
    if (!next) {
      clearSecrets()
      setStep(0)
      setConfirmed(false)
      setError(null)
      setReceipt(null)
    }
    onOpenChange(next)
  }

  async function submit() {
    setBusy(true)
    setError(null)
    setReceipt(null)
    try {
      const next = await service.changePassphrase({
        context: transportContext(context),
        currentPassphrase,
        newPassphrase,
        newPassphraseConfirmation: confirmation,
        confirmRewrap: confirmed,
      })
      setReceipt(next)
      onChanged()
    } catch (cause) {
      setError(normalizeSecurityError(cause).message)
    } finally {
      clearSecrets()
      setBusy(false)
    }
  }

  const stepNames = ["Authenticate", "Choose replacement", "Review"]
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="2xl" framed>
        <DialogHeader>
          <DialogTitle>Change owner key passphrase</DialogTitle>
          <DialogDescription>
            Authenticated rewrapping only. It does not rotate the portable key, database root key, vault keys, or
            previously copied key files.
          </DialogDescription>
        </DialogHeader>
        <DialogScroll>
        <div className="grid gap-4">
        <ol className="flex flex-wrap gap-2 text-xs" aria-label="Passphrase change steps">
          {stepNames.map((name, index) => (
            <li
              key={name}
              aria-current={index === step ? "step" : undefined}
              className={index === step ? "font-semibold text-foreground" : "text-muted-foreground"}
            >
              {index + 1}. {name}
            </li>
          ))}
        </ol>
        <div className="grid gap-4">
          {step === 0 ? (
            <>
              <SecretInput
                id="change-current-passphrase"
                label="Current owner key passphrase"
                value={currentPassphrase}
                disabled={busy}
                onChange={setCurrentPassphrase}
                autoComplete="current-password"
              />
              <ContextFields idPrefix="change-passphrase" value={context} onChange={setContext} disabled={busy} />
            </>
          ) : null}
          {step === 1 ? (
            <>
              <SecretInput id="change-new-passphrase" label="New passphrase" value={newPassphrase} disabled={busy} onChange={setNewPassphrase} />
              <SecretInput id="change-confirm-passphrase" label="Confirm new passphrase" value={confirmation} disabled={busy} onChange={setConfirmation} />
              {confirmation.length > 0 && newPassphrase !== confirmation ? (
                <p className="text-xs text-destructive">The two passphrases do not match.</p>
              ) : null}
            </>
          ) : null}
          {step === 2 ? (
            <>
              <Alert>
                <AlertTitle>Limited operation</AlertTitle>
                <AlertDescription>
                  Only the owner key file is rewrapped. Previously copied owner key files and share keys are not
                  updated or revoked.
                </AlertDescription>
              </Alert>
              <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
                <Checkbox
                  checked={confirmed}
                  disabled={busy}
                  onCheckedChange={(checked) => setConfirmed(checked === true)}
                />
                <span>I understand this is a passphrase rewrap, not cryptographic key rotation.</span>
              </label>
            </>
          ) : null}
          <OperationError message={error} />
          <ReceiptNotice receipt={receipt} />
        </div>
        </div>
        </DialogScroll>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => (step === 0 ? close(false) : setStep(step - 1))}
          >
            {step === 0 ? "Cancel" : "Back"}
          </Button>
          {step < 2 ? (
            <Button
              type="button"
              disabled={
                busy ||
                (step === 0
                  ? currentPassphrase.length === 0
                  : newPassphrase.length === 0 || confirmation.length === 0 || newPassphrase !== confirmation)
              }
              onClick={() => setStep(step + 1)}
            >
              Continue
            </Button>
          ) : (
            <Button type="button" disabled={busy || !confirmed || receipt !== null} onClick={() => void submit()}>
              {busy ? "Rewrapping…" : "Change passphrase"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function CopyProtectedKeyDialog({
  open,
  service,
  onOpenChange,
  onPickKeyFile,
}: {
  open: boolean
  service: SecurityService
  onOpenChange: (open: boolean) => void
  onPickKeyFile?: (defaultPath?: string, mode?: "open" | "save") => Promise<string | null>
}) {
  const [currentPassphrase, setCurrentPassphrase] = useState("")
  const [destination, setDestination] = useState("")
  const [destinationPassphrase, setDestinationPassphrase] = useState("")
  const [confirmation, setConfirmation] = useState("")
  const [overwrite, setOverwrite] = useState(false)
  const [confirmOverwrite, setConfirmOverwrite] = useState(false)
  const [confirmAuthority, setConfirmAuthority] = useState(false)
  const [context, setContext] = useState<ContextState>(emptyContext)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [receipt, setReceipt] = useState<KeyOperationReceipt | null>(null)
  const clearSecrets = () => {
    setCurrentPassphrase("")
    setDestinationPassphrase("")
    setConfirmation("")
    setContext((current) => ({ ...current, mongoUri: "" }))
  }
  const close = (next: boolean) => {
    if (!next) {
      clearSecrets()
      setError(null)
      setReceipt(null)
    }
    onOpenChange(next)
  }

  async function submit() {
    setBusy(true)
    setError(null)
    setReceipt(null)
    try {
      setReceipt(
        await service.copyProtected({
          context: transportContext(context),
          currentPassphrase,
          destination,
          destinationPassphrase,
          destinationPassphraseConfirmation: confirmation,
          overwrite,
          confirmSameAuthority: confirmAuthority,
          confirmOverwrite,
        }),
      )
    } catch (cause) {
      setError(normalizeSecurityError(cause).message)
    } finally {
      clearSecrets()
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="2xl" framed>
        <DialogHeader>
          <DialogTitle>Create protected key copy</DialogTitle>
          <DialogDescription>
            Creates another encrypted copy of the same database authority. It is not a backup of plaintext and
            does not create independent access.
          </DialogDescription>
        </DialogHeader>
        <DialogScroll className="grid gap-4">
          <Alert variant="destructive">
            <AlertTitle>Same database authority</AlertTitle>
            <AlertDescription>
              Anyone who can open this copy can access the same database as the owner key. Losing a copy is
              equivalent to losing the owner authority until recovery and rotation procedures exist.
            </AlertDescription>
          </Alert>
          <SecretInput
            id="copy-current-passphrase"
            label="Current owner key passphrase"
            value={currentPassphrase}
            disabled={busy}
            onChange={setCurrentPassphrase}
            autoComplete="current-password"
          />
          <div className="grid gap-2">
            <Label htmlFor="copy-destination">Destination protected key file</Label>
            <PathInput
              id="copy-destination"
              value={destination}
              disabled={busy}
              placeholder="/path/to/protected-copy.key"
              browseLabel="Choose destination…"
              onBrowse={onPickKeyFile ? () => onPickKeyFile(destination || undefined, "save") : undefined}
              onChange={setDestination}
            />
          </div>
          <SecretInput
            id="copy-destination-passphrase"
            label="Copy passphrase"
            value={destinationPassphrase}
            disabled={busy}
            onChange={setDestinationPassphrase}
          />
          <SecretInput
            id="copy-confirm-passphrase"
            label="Confirm copy passphrase"
            value={confirmation}
            disabled={busy}
            onChange={setConfirmation}
          />
          {confirmation.length > 0 && destinationPassphrase !== confirmation ? (
            <p className="text-xs text-destructive">The two copy passphrases do not match.</p>
          ) : null}
          <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
            <Checkbox
              checked={overwrite}
              disabled={busy}
              onCheckedChange={(checked) => {
                setOverwrite(checked === true)
                if (checked !== true) setConfirmOverwrite(false)
              }}
            />
            <span>Allow replacing an existing destination file.</span>
          </label>
          {overwrite ? (
            <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
              <Checkbox
                checked={confirmOverwrite}
                disabled={busy}
                onCheckedChange={(checked) => setConfirmOverwrite(checked === true)}
              />
              <span>I understand replacement destroys the prior destination file after verification.</span>
            </label>
          ) : null}
          <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
            <Checkbox
              checked={confirmAuthority}
              disabled={busy}
              onCheckedChange={(checked) => setConfirmAuthority(checked === true)}
            />
            <span>I understand the copy carries the same whole-database authority.</span>
          </label>
          <ContextFields idPrefix="copy-key" value={context} onChange={setContext} disabled={busy} onPickKeyFile={onPickKeyFile} />
          <OperationError message={error} />
          <ReceiptNotice receipt={receipt} />
        </DialogScroll>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={() => close(false)}>Close</Button>
          <Button
            type="button"
            disabled={
              busy ||
              !confirmAuthority ||
              (overwrite && !confirmOverwrite) ||
              !currentPassphrase ||
              !destination ||
              !destinationPassphrase ||
              destinationPassphrase !== confirmation
            }
            onClick={() => void submit()}
          >
            {busy ? "Creating copy…" : "Create protected copy"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function CreateShareKeyDialog({
  open,
  service,
  onOpenChange,
  onPickKeyFile,
}: {
  open: boolean
  service: SecurityService
  onOpenChange: (open: boolean) => void
  onPickKeyFile?: (defaultPath?: string, mode?: "open" | "save") => Promise<string | null>
}) {
  const [currentPassphrase, setCurrentPassphrase] = useState("")
  const [destination, setDestination] = useState("")
  const [sharePassphrase, setSharePassphrase] = useState("")
  const [confirmation, setConfirmation] = useState("")
  const [confirmed, setConfirmed] = useState(false)
  const [context, setContext] = useState<ContextState>(emptyContext)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [receipt, setReceipt] = useState<KeyOperationReceipt | null>(null)
  const clearSecrets = () => {
    setCurrentPassphrase("")
    setSharePassphrase("")
    setConfirmation("")
    setContext((current) => ({ ...current, mongoUri: "" }))
  }
  const close = (next: boolean) => {
    if (!next) {
      clearSecrets()
      setError(null)
      setReceipt(null)
    }
    onOpenChange(next)
  }

  async function submit() {
    setBusy(true)
    setError(null)
    setReceipt(null)
    try {
      setReceipt(
        await service.createShare({
          context: transportContext(context),
          currentPassphrase,
          destination,
          sharePassphrase,
          sharePassphraseConfirmation: confirmation,
          confirmWholeDatabaseAccess: confirmed,
        }),
      )
    } catch (cause) {
      setError(normalizeSecurityError(cause).message)
    } finally {
      clearSecrets()
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="2xl" framed>
        <DialogHeader>
          <DialogTitle>Create whole-database share key</DialogTitle>
          <DialogDescription>Creates a one-time bootstrap key protected by a recipient passphrase.</DialogDescription>
        </DialogHeader>
        <DialogScroll className="grid gap-4">
          <Alert variant="destructive">
            <AlertTitle>Broad access warning</AlertTitle>
            <AlertDescription>
              This is whole-database access, not a scoped grant. It is not fine-grained, not per-credential
              revocable, and cannot be selectively rotated in this feature.
            </AlertDescription>
          </Alert>
          <SecretInput
            id="share-current-passphrase"
            label="Owner key passphrase"
            value={currentPassphrase}
            disabled={busy}
            onChange={setCurrentPassphrase}
            autoComplete="current-password"
          />
          <div className="grid gap-2">
            <Label htmlFor="share-destination">Share-key destination</Label>
            <PathInput
              id="share-destination"
              value={destination}
              disabled={busy}
              placeholder="/path/to/share.key"
              browseLabel="Choose destination…"
              onBrowse={onPickKeyFile ? () => onPickKeyFile(destination || undefined, "save") : undefined}
              onChange={setDestination}
            />
          </div>
          <SecretInput
            id="share-passphrase"
            label="Share-key passphrase"
            value={sharePassphrase}
            disabled={busy}
            onChange={setSharePassphrase}
          />
          <SecretInput
            id="share-confirm-passphrase"
            label="Confirm share-key passphrase"
            value={confirmation}
            disabled={busy}
            onChange={setConfirmation}
          />
          {confirmation.length > 0 && sharePassphrase !== confirmation ? (
            <p className="text-xs text-destructive">The two share-key passphrases do not match.</p>
          ) : null}
          <label className="flex items-start gap-2 text-sm [&_[data-slot=checkbox]]:mt-px">
            <Checkbox
              checked={confirmed}
              disabled={busy}
              onCheckedChange={(checked) => setConfirmed(checked === true)}
            />
            <span>I understand this share key grants access to the whole database and is not individually revocable.</span>
          </label>
          <ContextFields idPrefix="share-key" value={context} onChange={setContext} disabled={busy} onPickKeyFile={onPickKeyFile} />
          <OperationError message={error} />
          <ReceiptNotice receipt={receipt} />
        </DialogScroll>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={() => close(false)}>Close</Button>
          <Button
            type="button"
            disabled={
              busy ||
              !confirmed ||
              !currentPassphrase ||
              !destination ||
              !sharePassphrase ||
              sharePassphrase !== confirmation
            }
            onClick={() => void submit()}
          >
            {busy ? "Creating share key…" : "Create share key"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
