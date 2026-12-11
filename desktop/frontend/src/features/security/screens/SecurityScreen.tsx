import { useCallback, useEffect, useState } from "react"
import {
  CheckIcon,
  ChevronDownIcon,
  CircleAlertIcon,
  ClockIcon,
  CopyIcon,
  DatabaseIcon,
  FileKey2Icon,
  KeyRoundIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Page, PageBody, PageHeader } from "@/components/layout/page"
import { DetailItem, DetailList, Section } from "@/components/layout/section"
import { HealthMatrix, type HealthCell } from "@/components/matrix/matrix"
import { SecurityStatus, type SecurityStatusKind } from "@/components/security-status"
import { cn } from "@/lib/utils"
import type {
  CryptoInformation,
  KeyStatus,
  SecurityInspection,
  SecurityService,
  SecurityVerification,
} from "../contracts"
import { normalizeSecurityError } from "../service"
import {
  ChangePassphraseDialog,
  CopyProtectedKeyDialog,
  CreateShareKeyDialog,
  VerifySecurityDialog,
} from "../components/SecurityDialogs"

type ActiveDialog = "verify" | "change" | "copy" | "share" | null

type CheckTone = "ok" | "warn" | "bad" | "idle"

interface ProtectionCheck {
  id: string
  label: string
  cell: HealthCell
  status: SecurityStatusKind
  word: string
  explanation: string
}

function cellStatus(cell: HealthCell): SecurityStatusKind {
  if (cell === "ok") return "allowed"
  if (cell === "warn") return "warning"
  if (cell === "bad") return "error"
  return "locked"
}

function fileProtectionWord(key: KeyStatus): string {
  return key.fileProtected ? "Protected" : key.fileExists ? "Unprotected" : "Missing"
}

function armorWord(key: KeyStatus): string {
  return key.armorValid ? "Valid" : key.fileExists ? "Invalid" : "Unavailable"
}

function bindingWord(key: KeyStatus): string {
  return key.databaseBindingMatchesProfile === true
    ? "Matches this profile"
    : key.databaseBindingMatchesProfile === false
      ? "Does not match"
      : "Unknown"
}

function formatKdf(key: KeyStatus): string {
  if (key.kdfMemoryKib === null || key.kdfPasses === null || key.kdfParallelism === null) {
    return "Unreadable"
  }
  return `${key.kdfMemoryKib.toLocaleString()} KiB · ${key.kdfPasses} pass${
    key.kdfPasses === 1 ? "" : "es"
  } · parallelism ${key.kdfParallelism}`
}

function kdfWord(key: KeyStatus): string {
  return key.kdfMemoryKib === null ? "Unreadable" : key.kdfParametersSupported ? "Supported" : "Unsupported"
}

function anchorExplanation(key: KeyStatus): string {
  if (!key.anchorExists) return "Revision anchor file is missing."
  if (!key.anchorProtected) return "Revision anchor is present but not owner-protected."
  return "Revision anchor is present and owner-protected."
}

function protectionChecks(key: KeyStatus): ProtectionCheck[] {
  const rows: {
    id: string
    label: string
    cell: HealthCell
    word: string
    explanation: string
  }[] = [
    {
      id: "file-protection",
      label: "Key file protection",
      cell: key.fileProtected ? "ok" : key.fileExists ? "bad" : "idle",
      word: key.fileProtected ? "Protected" : key.fileExists ? "Unprotected" : "Missing",
      explanation: key.fileProtected
        ? "Owner-only filesystem protection was detected."
        : key.fileExists
          ? "Owner-only filesystem protection failed."
          : "The owner key file was not found.",
    },
    {
      id: "armor",
      label: "Armor validation",
      cell: key.armorValid ? "ok" : "bad",
      word: armorWord(key),
      explanation: key.armorValid
        ? "Armor grammar parses; contents are not decrypted here."
        : key.fileExists
          ? "Armor grammar is malformed or unsupported."
          : "Armor is unavailable because the key file is missing.",
    },
    {
      id: "binding",
      label: "Database binding",
      cell:
        key.databaseBindingMatchesProfile === true
          ? "ok"
          : key.databaseBindingMatchesProfile === false
            ? "bad"
            : "idle",
      word: bindingWord(key),
      explanation:
        key.databaseBindingMatchesProfile === true
          ? "Header matches profile; unauthenticated until verified."
          : key.databaseBindingMatchesProfile === false
            ? "Header does not match this profile."
            : "Binding is unknown from structural inspection.",
    },
    {
      id: "anchor",
      label: "Revision anchor",
      cell: key.anchorExists ? (key.anchorProtected ? "ok" : "warn") : "bad",
      word: !key.anchorExists ? "Missing" : key.anchorProtected ? "Present and protected" : "Present, unprotected",
      explanation: anchorExplanation(key),
    },
    {
      id: "kdf",
      label: "KDF parameters",
      cell: key.kdfMemoryKib === null ? "idle" : key.kdfParametersSupported ? "ok" : "warn",
      word: kdfWord(key),
      explanation:
        key.kdfMemoryKib === null
          ? "KDF parameters could not be read structurally."
          : key.kdfParametersSupported
            ? "Parameters are within supported admission bounds."
            : "Parameters are outside supported admission bounds.",
    },
  ]
  return rows.map((row) => ({ ...row, status: cellStatus(row.cell) }))
}

function CopyValue({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = setTimeout(() => setCopied(false), 2000)
    return () => clearTimeout(timer)
  }, [copied])
  return (
    <span className="flex min-w-0 items-start gap-1">
      <span className="min-w-0 font-mono text-xs break-all">{value}</span>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        aria-label={copied ? `${label} copied` : `Copy ${label}`}
        className="mt-px shrink-0"
        onClick={() => {
          void navigator.clipboard
            .writeText(value)
            .then(() => setCopied(true))
            .catch(() => undefined)
        }}
      >
        {copied ? (
          <CheckIcon aria-hidden="true" />
        ) : (
          <CopyIcon aria-hidden="true" />
        )}
      </Button>
      <span aria-live="polite" className="sr-only">
        {copied ? `${label} copied` : ""}
      </span>
    </span>
  )
}

function OverviewMetric({
  icon: Icon,
  label,
  value,
  hint,
  tone,
  status,
  statusLabel,
  index,
}: {
  icon: typeof ShieldCheckIcon
  label: string
  value: string
  hint: string
  tone: CheckTone
  status: SecurityStatusKind
  statusLabel: string
  /** Position in the wrapping overview grid; drives hairline dividers that
   * follow the column count (2 below 52rem, 3 below 75rem, 5 above) instead
   * of a blanket divide-x, which borders wrapped row starts. */
  index: number
}) {
  return (
    <div
      className={cn(
        "grid min-w-0 content-start gap-1 border-border px-3 py-2.5",
        index % 2 === 1 && "border-l",
        index > 0 && "border-t",
        index >= 2 && "@min-[52rem]:border-t",
        index % 3 !== 0 && "@min-[52rem]:border-l",
        index % 3 === 0 && index > 0 && "@min-[52rem]:border-l-0",
        index >= 5 && "@min-[75rem]:border-t-0",
        index % 5 !== 0 && "@min-[75rem]:border-l",
        index % 5 === 0 && index > 0 && "@min-[75rem]:border-l-0",
      )}
    >
      <dt className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
        <Icon
          className={cn(
            "size-3.5 shrink-0",
            tone === "ok" && "text-status-allowed",
            tone === "warn" && "text-status-warning",
            tone === "bad" && "text-status-error",
          )}
          aria-hidden="true"
        />
        <span className="min-w-0 truncate">{label}</span>
      </dt>
      <dd className="min-w-0">
        <span className="block text-sm leading-5 font-medium text-balance" title={value}>
          {value}
        </span>
        <span className="mt-0.5 block text-xs leading-4 text-muted-foreground" title={hint}>
          {hint}
        </span>
        <span className="mt-1 block">
          <SecurityStatus status={status} label={statusLabel} />
        </span>
      </dd>
    </div>
  )
}

function ActionRow({
  icon: Icon,
  title,
  description,
  buttonLabel,
  primary = false,
  disabled = false,
  onAction,
}: {
  icon: typeof ShieldCheckIcon
  title: string
  description: string
  buttonLabel: string
  primary?: boolean
  disabled?: boolean
  onAction: () => void
}) {
  return (
    <li className="flex flex-wrap items-center gap-3 px-3 py-2.5">
      <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      <div className="min-w-0 flex-1 basis-52">
        <p className="truncate text-sm leading-5 font-medium" title={title}>
          {title}
        </p>
        <p className="text-sm leading-5 text-muted-foreground">{description}</p>
      </div>
      <Button
        type="button"
        size={primary ? "default" : "sm"}
        variant={primary ? "default" : "outline"}
        disabled={disabled}
        onClick={onAction}
      >
        {buttonLabel}
      </Button>
    </li>
  )
}

const CHAIN: { title: string; detail: string }[] = [
  { title: "Master passphrase", detail: "Secret input for verification and rewrap operations." },
  { title: "Argon2id key derivation", detail: "Derives a key-encryption key; parameters are stored in the key file." },
  { title: "Owner key protection", detail: "XChaCha20-Poly1305 seal bound to database, slot, and format metadata." },
  { title: "Database root key", detail: "Random root, wrapped by the owner slot with HKDF-SHA256." },
  { title: "Purpose-specific separation", detail: "Catalog and vault keys stay separated by authenticated metadata." },
  { title: "Vault root keys", detail: "Each vault payload is sealed under its own vault root." },
]

function HierarchyChain() {
  return (
    <ol className="grid min-w-0 gap-0">
      {CHAIN.map((step, index) => (
        <li key={step.title} className="grid min-w-0 grid-cols-[1.5rem_minmax(0,1fr)] gap-2">
          <span className="flex flex-col items-center" aria-hidden="true">
            <span className="flex size-6 shrink-0 items-center justify-center rounded-full border text-xs leading-none font-medium tabular-nums">
              {index + 1}
            </span>
            {index < CHAIN.length - 1 ? (
              <span className="mt-0.5 min-h-3 w-px flex-1 bg-border" />
            ) : null}
          </span>
          <span className={cn("min-w-0", index < CHAIN.length - 1 && "pb-3")}>
            <span className="block truncate text-sm leading-5 font-medium" title={step.title}>
              {step.title}
            </span>
            <span className="block text-sm leading-5 text-muted-foreground">{step.detail}</span>
          </span>
        </li>
      ))}
    </ol>
  )
}

export function SecurityScreen({
  service,
  onPickKeyFile,
}: {
  service: SecurityService
  onPickKeyFile?: (defaultPath?: string, mode?: "open" | "save") => Promise<string | null>
}) {
  const [inspection, setInspection] = useState<SecurityInspection | null>(null)
  const [crypto, setCrypto] = useState<CryptoInformation | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [techOpen, setTechOpen] = useState(false)
  const [dialog, setDialog] = useState<ActiveDialog>(null)
  const [verifiedAt, setVerifiedAt] = useState<Date | null>(null)
  const [verification, setVerification] = useState<SecurityVerification | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    const [inspectionResult, cryptoResult] = await Promise.allSettled([
      service.inspect({}),
      service.cryptoInformation(),
    ])
    if (cryptoResult.status === "fulfilled") setCrypto(cryptoResult.value)
    if (inspectionResult.status === "fulfilled") {
      setInspection(inspectionResult.value)
    } else {
      setInspection(null)
      setError(normalizeSecurityError(inspectionResult.reason).message)
    }
    if (cryptoResult.status === "rejected" && inspectionResult.status === "rejected") {
      setError(normalizeSecurityError(cryptoResult.reason).message)
    }
    setLoading(false)
  }, [service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const status = inspection?.status ?? null
  const key = status?.key ?? null
  const unavailableReason =
    !loading && inspection
      ? !status
        ? "The inspection response did not include a security status."
        : !key
          ? "The inspection response did not include owner-key status."
          : null
      : null

  const checks = key ? protectionChecks(key) : []
  const passing = checks.filter((check) => check.cell === "ok").length
  const warnings = key && status ? Array.from(new Set([...status.warnings, ...key.warnings])) : []

  const verificationStatus =
    !key || loading
      ? { tone: "idle" as CheckTone, status: "locked" as SecurityStatusKind, label: "Unknown", value: "Unknown", hint: "Inspection has not completed." }
      : verification && verifiedAt
        ? {
            tone:
              verification.result === "verified" &&
              verification.catalogVerified &&
              verification.vaultsVerified &&
              verification.revisionAnchorVerified
                ? ("ok" as CheckTone)
                : ("bad" as CheckTone),
            status:
              verification.result === "verified" &&
              verification.catalogVerified &&
              verification.vaultsVerified &&
              verification.revisionAnchorVerified
                ? ("allowed" as SecurityStatusKind)
                : ("error" as SecurityStatusKind),
            label:
              verification.result === "verified" &&
              verification.catalogVerified &&
              verification.vaultsVerified &&
              verification.revisionAnchorVerified
                ? "Verified this session"
                : "Verification failed",
            value:
              verification.result === "verified" &&
              verification.catalogVerified &&
              verification.vaultsVerified &&
              verification.revisionAnchorVerified
                ? "Verified"
                : "Verification failed",
            hint: `Authenticated check at ${verifiedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.`,
          }
        : {
            tone: "idle" as CheckTone,
            status: "locked" as SecurityStatusKind,
            label: "Not verified",
            value: "Not yet verified",
            hint: "Run Verify integrity with the owner passphrase.",
          }

  const ownerTone: CheckTone = !key
    ? "idle"
    : key.fileProtected && key.armorValid
      ? "ok"
      : key.fileExists
        ? "bad"
        : "idle"
  const bindingTone: CheckTone =
    key?.databaseBindingMatchesProfile === true
      ? "ok"
      : key?.databaseBindingMatchesProfile === false
        ? "bad"
        : "idle"
  const anchorTone: CheckTone = !key
    ? "idle"
    : key.anchorExists
      ? key.anchorProtected
        ? "ok"
        : "warn"
      : "bad"
  const revisionTone: CheckTone = !key ? "idle" : key.anchorExists ? "ok" : "bad"

  return (
    <Page>
      <PageHeader
        title={
          <span className="flex items-center gap-2">
            <ShieldCheckIcon className="size-5" aria-hidden="true" /> Security Control Center
          </span>
        }
        description="Owner-key protection, database binding, and revision integrity. Structural inspection is unauthenticated and is not proof of verification; authenticated verification requires the owner passphrase."
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void refresh()}
            disabled={loading}
          >
            <RefreshCwIcon /> Refresh
          </Button>
        }
      />
      <PageBody>
        {error ? (
          <Alert variant="destructive">
            <AlertTitle>Security status unavailable</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {loading && !status ? (
          <Alert>
            <AlertTitle>Loading security state</AlertTitle>
            <AlertDescription>Reading protected key and database metadata.</AlertDescription>
          </Alert>
        ) : null}
        {unavailableReason ? (
          <Alert>
            <AlertTitle>Owner-key status unavailable</AlertTitle>
            <AlertDescription>
              <span className="flex flex-wrap items-center justify-between gap-2">
                <span>{unavailableReason}</span>
                <Button type="button" variant="outline" size="sm" onClick={() => void refresh()}>
                  Retry
                </Button>
              </span>
            </AlertDescription>
          </Alert>
        ) : null}

        {status && key ? (
          <>
            <Section id="overview" title="Overview" description="Structural state from the latest inspection. This is not authenticated verification.">
              <dl className="grid min-w-0 grid-cols-2 overflow-hidden rounded-lg border bg-card @min-[52rem]:grid-cols-3 @min-[75rem]:grid-cols-5">
                <OverviewMetric
                  index={0}
                  icon={FileKey2Icon}
                  label="Owner-key protection"
                  value={fileProtectionWord(key)}
                  hint={`${armorWord(key)} armor · format ${key.formatVersion ?? "unreadable"}`}
                  tone={ownerTone}
                  status={ownerTone === "ok" ? "allowed" : ownerTone === "bad" ? "error" : "locked"}
                  statusLabel={
                    ownerTone === "ok" ? "Protected" : ownerTone === "bad" ? "Unprotected" : "Unknown"
                  }
                />
                <OverviewMetric
                  index={1}
                  icon={DatabaseIcon}
                  label="Database binding"
                  value={bindingWord(key)}
                  hint="Header value; unauthenticated until verified."
                  tone={bindingTone}
                  status={bindingTone === "ok" ? "allowed" : bindingTone === "bad" ? "error" : "locked"}
                  statusLabel={bindingTone === "ok" ? "Matches" : bindingTone === "bad" ? "Mismatch" : "Unknown"}
                />
                <OverviewMetric
                  index={2}
                  icon={ShieldCheckIcon}
                  label="Integrity verification"
                  value={verificationStatus.value}
                  hint={verificationStatus.hint}
                  tone={verificationStatus.tone}
                  status={verificationStatus.status}
                  statusLabel={verificationStatus.label}
                />
                <OverviewMetric
                  index={3}
                  icon={ClockIcon}
                  label="Revision anchor"
                  value={
                    !key.anchorExists
                      ? "Missing"
                      : key.anchorProtected
                        ? "Present and protected"
                        : "Present, unprotected"
                  }
                  hint="Filesystem presence only; contents are verified during authentication."
                  tone={anchorTone}
                  status={anchorTone === "ok" ? "allowed" : anchorTone === "warn" ? "warning" : "error"}
                  statusLabel={anchorTone === "ok" ? "Present" : anchorTone === "warn" ? "Warning" : "Missing"}
                />
                <OverviewMetric
                  index={4}
                  icon={KeyRoundIcon}
                  label="Last successful verification"
                  value={verification && verifiedAt ? verifiedAt.toLocaleString() : "Not available"}
                  hint={
                    verification && verifiedAt
                      ? "Session record from authenticated verification."
                      : "Verify integrity to record a session result."
                  }
                  tone={verificationStatus.tone === "ok" ? "ok" : "idle"}
                  status={verificationStatus.tone === "ok" ? "allowed" : "locked"}
                  statusLabel={verificationStatus.tone === "ok" ? "Verified" : "Unavailable"}
                />
              </dl>
            </Section>

            <div className="grid min-w-0 gap-4 @min-[62rem]:grid-cols-2">
              <Section
                id="protection-matrix"
                title="Protection matrix"
                description="Unauthenticated structural checks. Armor and header values are not cryptographic proof."
              >
                <div className="grid min-w-0 gap-3 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                    <span className="text-xs font-medium text-muted-foreground">Structural inspection</span>
                    <span className="font-technical text-micro text-muted-foreground tabular-nums">
                      {passing} of {checks.length} checks pass
                    </span>
                  </div>
                  <HealthMatrix cells={checks.map((check) => check.cell)} columns={checks.length} />
                  <ul className="grid min-w-0 gap-2">
                    {checks.map((check) => (
                      <li key={check.id} className="grid min-w-0 gap-0.5 border-t pt-2 first:border-t-0 first:pt-0">
                        <span className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                          <span className="min-w-0 truncate text-sm leading-5 font-medium">{check.label}</span>
                          <SecurityStatus status={check.status} label={check.word} />
                        </span>
                        <span className="text-sm leading-5 text-muted-foreground">{check.explanation}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </Section>

              <Section
                id="actions"
                title="Actions"
                description="Authenticated operations ask for the owner passphrase inside each flow."
              >
                <ul className="divide-y rounded-lg border">
                  <ActionRow
                    icon={ShieldCheckIcon}
                    title="Verify integrity"
                    description="Authenticated end-to-end check of key, catalog, vaults, and revision anchor."
                    buttonLabel="Verify integrity"
                    primary
                    disabled={loading}
                    onAction={() => setDialog("verify")}
                  />
                  <ActionRow
                    icon={KeyRoundIcon}
                    title="Change passphrase"
                    description="Rewrap the existing owner key under a new passphrase. The key itself does not rotate."
                    buttonLabel="Change passphrase"
                    disabled={loading}
                    onAction={() => setDialog("change")}
                  />
                  <ActionRow
                    icon={CopyIcon}
                    title="Create protected copy"
                    description="Create another owner-protected copy for the same database authority."
                    buttonLabel="Create protected copy"
                    disabled={loading}
                    onAction={() => setDialog("copy")}
                  />
                  <ActionRow
                    icon={ShieldAlertIcon}
                    title="Create share key"
                    description="One-time whole-database bootstrap for a recipient. Not scoped or per-credential revocable."
                    buttonLabel="Create share key"
                    disabled={loading}
                    onAction={() => setDialog("share")}
                  />
                </ul>
              </Section>
            </div>

            <div className="grid min-w-0 gap-4 @min-[62rem]:grid-cols-2">
              <Section id="owner-key" title="Owner key" description="Protection and identity metadata for the current profile.">
                <DetailList columns={2}>
                  <DetailItem label="File protection" value={fileProtectionWord(key)} />
                  <DetailItem label="Armor" value={armorWord(key)} />
                  <DetailItem label="Authentication" value="Not run in structural inspection" />
                  <DetailItem label="Integrity verification" value={status.integrityVerification} />
                  <DetailItem label="Format version" value={key.formatVersion ?? "Unreadable"} />
                  <DetailItem label="Profile" value={key.profileId} mono className="min-w-0" />
                  <DetailItem label="Key file" value={<CopyValue value={key.keyFile} label="Key file path" />} />
                  <DetailItem
                    label="Key slot"
                    value={key.keySlotId ? <CopyValue value={key.keySlotId} label="Key slot" /> : "Unreadable"}
                  />
                </DetailList>
              </Section>

              <Section id="database-protection" title="Database protection" description="Binding and revision-anchor state for this profile.">
                <DetailList columns={2}>
                  <DetailItem
                    label="Database identifier"
                    value={
                      key.databaseId ? <CopyValue value={key.databaseId} label="Database identifier" /> : "Unreadable"
                    }
                  />
                  <DetailItem label="Database binding" value={bindingWord(key)} />
                  <DetailItem label="Revision anchor" value={<CopyValue value={key.anchorFile} label="Revision anchor path" />} />
                  <DetailItem
                    label="Anchor protection"
                    value={
                      !key.anchorExists
                        ? "Missing"
                        : key.anchorProtected
                          ? "Present and protected"
                          : "Present but unprotected"
                    }
                  />
                  <DetailItem label="Database revision" value="Authenticated check only" />
                  <DetailItem label="Revision anchor verification" value={revisionTone === "ok" ? "Present" : "Review required"} />
                </DetailList>
              </Section>
            </div>

            <Section
              id="kdf"
              title="KDF configuration"
              description="Current key-file parameters and whether the engine admits them. New files use the engine defaults."
            >
              <DetailList columns={4}>
                <DetailItem label="Algorithm" value="Argon2id" />
                <DetailItem label="Memory" value={key.kdfMemoryKib === null ? "Unreadable" : `${key.kdfMemoryKib.toLocaleString()} KiB`} />
                <DetailItem label="Iterations" value={key.kdfPasses === null ? "Unreadable" : key.kdfPasses} />
                <DetailItem label="Parallelism" value={key.kdfParallelism === null ? "Unreadable" : key.kdfParallelism} />
                <DetailItem label="Compatibility" value={kdfWord(key)} />
                <DetailItem label="Current parameters" value={formatKdf(key)} />
              </DetailList>
            </Section>

            <Section
              id="verification-results"
              title="Verification results"
              description="Authenticated results from this session only. The engine does not persist a verification timestamp."
            >
              {verification && verifiedAt ? (
                <div className="grid min-w-0 gap-3 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0 truncate text-sm font-medium">
                      {verificationStatus.tone === "ok" ? "Authenticated verification completed" : "Authenticated verification incomplete"}
                    </span>
                    <SecurityStatus
                      status={verificationStatus.tone === "ok" ? "allowed" : "error"}
                      label={verificationStatus.tone === "ok" ? "Verified" : "Failed"}
                    />
                  </div>
                  <DetailList columns={3}>
                    <DetailItem label="Completed" value={verifiedAt.toLocaleString()} />
                    <DetailItem label="Vaults" value={verification.key.vaultCount} />
                    <DetailItem label="Database revision" value={verification.key.databaseRevision} />
                    <DetailItem label="Catalog" value={verification.catalogVerified ? "Verified" : "Not verified"} />
                    <DetailItem label="Vault payloads" value={verification.vaultsVerified ? "Verified" : "Not verified"} />
                    <DetailItem label="Revision anchor" value={verification.revisionAnchorVerified ? "Verified" : "Not verified"} />
                  </DetailList>
                </div>
              ) : (
                <Alert>
                  <ClockIcon aria-hidden="true" />
                  <AlertTitle>Not yet verified this session</AlertTitle>
                  <AlertDescription>
                    No authenticated result is available yet. Structural inspection above is not verification. Use Verify integrity to authenticate the owner key, catalog, vaults, and revision anchor.
                  </AlertDescription>
                </Alert>
              )}
            </Section>

            {warnings.length > 0 ? (
              <Section id="warnings" title="Warnings" description="Actionable warnings returned by the security engine.">
                <Alert>
                  <TriangleAlertIcon aria-hidden="true" />
                  <AlertTitle>Security warnings</AlertTitle>
                  <AlertDescription>
                    <ul className="grid list-none gap-1 pl-0">
                      {warnings.map((warning) => (
                        <li key={warning} className="flex min-w-0 items-start gap-2">
                          <CircleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                          <span className="min-w-0 break-words">{warning}</span>
                        </li>
                      ))}
                    </ul>
                  </AlertDescription>
                </Alert>
              </Section>
            ) : null}
          </>
        ) : null}

        <Section
          id="cryptographic-architecture"
          title="Cryptographic architecture"
          description="The actual key hierarchy used by the Rust engine. No keys or secrets are shown."
        >
          <div className="grid min-w-0 gap-4 @min-[62rem]:grid-cols-2">
            <HierarchyChain />
            <div className="min-w-0">
              <p className="text-sm leading-5 text-muted-foreground">
                The passphrase derives a wrapping key only. Independent random roots are then wrapped by slot or purpose so a copy of the database alone cannot open vault contents.
              </p>
              {crypto ? (
                <div className="mt-3">
                  <DetailList columns={2}>
                    <DetailItem label="Authenticated encryption" value={crypto.authenticatedEncryption} mono />
                    <DetailItem label="Key derivation" value={crypto.keyDerivation} mono />
                    <DetailItem label="Purpose derivation" value={crypto.purposeDerivation} mono />
                    <DetailItem label="Revision authentication" value={crypto.revisionAuthentication} mono />
                  </DetailList>
                </div>
              ) : (
                <p className="mt-3 text-sm leading-5 text-muted-foreground">
                  Static cryptographic suite unavailable. The hierarchy above still describes the engine design.
                </p>
              )}
            </div>
          </div>
        </Section>

        {crypto ? (
          <Section id="technical-details" title="Technical details" description="Supported suites, sizes, and admission ranges disclosed on request.">
            <Collapsible open={techOpen} onOpenChange={setTechOpen}>
              <div className="flex items-center justify-between gap-3 px-1">
                <span className="min-w-0 truncate text-sm font-medium">Cryptographic information</span>
                <CollapsibleTrigger
                  variant="icon"
                  render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Toggle cryptographic information" />}
                >
                  <ChevronDownIcon className={techOpen ? "rotate-180" : undefined} aria-hidden="true" />
                </CollapsibleTrigger>
              </div>
              <CollapsibleContent>
                <div className="pt-3">
                  <DetailList columns={3}>
                    <DetailItem label="Authenticated encryption" value={crypto.authenticatedEncryption} mono />
                    <DetailItem label="Key derivation" value={crypto.keyDerivation} mono />
                    <DetailItem label="Purpose derivation" value={crypto.purposeDerivation} mono />
                    <DetailItem label="Revision authentication" value={crypto.revisionAuthentication} mono />
                    <DetailItem label="Integrity digest" value={crypto.integrityDigest} mono />
                    <DetailItem label="Randomness" value={crypto.randomness} mono />
                    <DetailItem label="Key / nonce / tag bytes" value={`${crypto.keyBytes} / ${crypto.nonceBytes} / ${crypto.authenticationTagBytes}`} />
                    <DetailItem label="Argon2id salt" value={`${crypto.argon2idSaltBytes} bytes`} />
                    <DetailItem label="HKDF salt" value={`${crypto.hkdfSaltBytes} bytes`} />
                    <DetailItem
                      label="Argon2id memory range"
                      value={`${crypto.argon2idMemoryKibRange.minimum.toLocaleString()}–${crypto.argon2idMemoryKibRange.maximum.toLocaleString()} KiB`}
                    />
                    <DetailItem
                      label="Argon2id passes range"
                      value={`${crypto.argon2idPassesRange.minimum}–${crypto.argon2idPassesRange.maximum}`}
                    />
                    <DetailItem
                      label="Argon2id parallelism range"
                      value={`${crypto.argon2idParallelismRange.minimum}–${crypto.argon2idParallelismRange.maximum}`}
                    />
                    <DetailItem label="Maximum envelope" value={`${crypto.maximumEnvelopeCiphertextBytes.toLocaleString()} bytes`} />
                    <DetailItem label="Envelope format" value={crypto.databaseEnvelopeFormat} mono />
                    <DetailItem label="Owner key versions" value={crypto.ownerKeyFileVersions.join(", ")} />
                    <DetailItem label="Revision anchor format" value={`v${crypto.revisionAnchorFormatVersion}`} />
                  </DetailList>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </Section>
        ) : null}

        {inspection ? (
          <Section
            id="inspection-model"
            title="Inspection model"
            description="What structural inspection can and cannot prove."
          >
            <DetailList columns={3}>
              <DetailItem label="Authenticated inspection" value={inspection.inspectionAuthenticated ? "Yes" : "No"} />
              <DetailItem label="Vault isolation" value={inspection.vaultIsolation} />
              <DetailItem label="Key hierarchy" value={inspection.keyHierarchy} />
            </DetailList>
          </Section>
        ) : null}

        <VerifySecurityDialog
          open={dialog === "verify"}
          service={service}
          onOpenChange={(open) => setDialog(open ? "verify" : null)}
          onChanged={() => void refresh()}
          onVerified={(result) => {
            setVerification(result)
            setVerifiedAt(new Date())
          }}
        />
        <ChangePassphraseDialog
          open={dialog === "change"}
          service={service}
          onOpenChange={(open) => setDialog(open ? "change" : null)}
          onChanged={() => void refresh()}
        />
        <CopyProtectedKeyDialog
          open={dialog === "copy"}
          service={service}
          onOpenChange={(open) => setDialog(open ? "copy" : null)}
          onPickKeyFile={onPickKeyFile}
        />
        <CreateShareKeyDialog
          open={dialog === "share"}
          service={service}
          onOpenChange={(open) => setDialog(open ? "share" : null)}
          onPickKeyFile={onPickKeyFile}
        />
      </PageBody>
    </Page>
  )
}
