import { useCallback, useEffect, useState } from "react"
import { ChevronDownIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Page, PageBody, PageHeader } from "@/components/layout/page"
import { MetadataList, MetadataRow } from "@/components/layout/metadata"
import { HealthMatrix, type HealthCell } from "@/components/matrix/matrix"
import { SecurityStatus, type SecurityStatusKind } from "@/components/security-status"
import type { CryptoInformation, SecurityInspection, SecurityService } from "../contracts"
import { normalizeSecurityError } from "../service"
import {
  ChangePassphraseDialog,
  CopyProtectedKeyDialog,
  CreateShareKeyDialog,
  VerifySecurityDialog,
} from "../components/SecurityDialogs"

function WarningList({ warnings }: { warnings: string[] }) {
  if (warnings.length === 0) return null
  return (
    <Alert>
      <AlertTitle>Security warnings</AlertTitle>
      <AlertDescription>
        <ul className="list-disc pl-4">
          {warnings.map((warning) => <li key={warning}>{warning}</li>)}
        </ul>
      </AlertDescription>
    </Alert>
  )
}

type ActiveDialog = "verify" | "change" | "copy" | "share" | null

function cellStatus(cell: HealthCell): SecurityStatusKind {
  if (cell === "ok") return "allowed"
  if (cell === "warn") return "warning"
  if (cell === "bad") return "error"
  return "locked"
}

export function SecurityScreen({ service }: { service: SecurityService }) {
  const [inspection, setInspection] = useState<SecurityInspection | null>(null)
  const [crypto, setCrypto] = useState<CryptoInformation | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cryptoOpen, setCryptoOpen] = useState(false)
  const [dialog, setDialog] = useState<ActiveDialog>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    const [inspectionResult, cryptoResult] = await Promise.allSettled([service.inspect({}), service.cryptoInformation()])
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

  useEffect(() => { void refresh() }, [refresh])

  const status = inspection?.status ?? null
  const key = status?.key ?? null
  // Succeeds-but-incomplete inspections must say what is missing instead of rendering nothing.
  const unavailableReason =
    !loading && inspection
      ? !status
        ? "The inspection response did not include a security status."
        : !key
          ? "The inspection response did not include owner-key status."
          : null
      : null
  // Each cell is a real inspection field: protected, invalid, or unknown.
  const protectionChecks: { label: string; cell: HealthCell }[] = key
    ? [
        {
          label: "Key file protection",
          cell: key.fileProtected === true ? "ok" : key.fileProtected === false ? "bad" : "idle",
        },
        {
          label: "Armor",
          cell: key.armorValid === true ? "ok" : key.armorValid === false ? "bad" : "idle",
        },
        {
          label: "Database binding",
          cell:
            key.databaseBindingMatchesProfile === true
              ? "ok"
              : key.databaseBindingMatchesProfile === false
                ? "bad"
                : "idle",
        },
        {
          label: "Revision anchor",
          cell: key.anchorExists ? (key.anchorProtected ? "ok" : "warn") : "bad",
        },
        {
          label: "KDF parameters",
          cell: key.kdfParametersSupported ? "ok" : "warn",
        },
      ]
    : []
  const passingChecks = protectionChecks.filter((check) => check.cell === "ok").length

  return (
    <Page>
      <PageHeader
        title={
          <span className="flex items-center gap-2">
            <ShieldCheckIcon className="size-5" aria-hidden="true" /> Security
          </span>
        }
        description="Inspect owner-key protection, encrypted database binding, and revision integrity. Read-only inspection is unauthenticated and is not proof of verification."
        actions={
          <Button type="button" variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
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
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{unavailableReason}</span>
            <Button type="button" variant="outline" size="sm" onClick={() => void refresh()}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      {status && key ? (
        <>
          <section aria-labelledby="owner-key-heading" className="grid gap-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h2 id="owner-key-heading" className="text-section-title font-semibold">Owner key status</h2>
                <p className="text-sm leading-5 text-muted-foreground">Secret-free structural metadata for the current profile.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="button" size="sm" onClick={() => setDialog("verify")}>Verify integrity</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("change")}>Change passphrase</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("copy")}>Create protected copy</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("share")}>Create share key</Button>
              </div>
            </div>
            <MetadataList>
              <MetadataRow
                label="File protection"
                value={
                  key.fileProtected
                    ? "Protected"
                    : key.fileProtected === false
                      ? "Unprotected"
                      : "Unknown"
                }
              />
              <MetadataRow
                label="Armor"
                value={
                  key.armorValid
                    ? "Valid"
                    : key.armorValid === false
                      ? "Invalid"
                      : "Unknown"
                }
              />
              <MetadataRow label="Authentication" value={key.authentication} />
              <MetadataRow label="Integrity verification" value={status.integrityVerification} />
              <MetadataRow
                label="Database binding"
                value={
                  key.databaseBindingMatchesProfile
                    ? "Matches this profile"
                    : key.databaseBindingMatchesProfile === false
                      ? "Does not match this profile"
                      : "Unknown"
                }
              />
              <MetadataRow label="Database id" value={key.databaseId ?? "unreadable"} mono />
              <MetadataRow label="Key file" value={key.keyFile} mono />
              <MetadataRow label="Format version" value={key.formatVersion ?? "unreadable"} />
              <MetadataRow label="Key slot" value={key.keySlotId ?? "unreadable"} mono />
              <MetadataRow
                label="KDF parameters"
                value={
                  key.kdfMemoryKib === null
                    ? "unreadable"
                    : `Argon2id ${key.kdfMemoryKib} KiB, ${key.kdfPasses} passes, parallelism ${key.kdfParallelism}`
                }
              />
              <MetadataRow label="KDF parameter support" value={key.kdfParametersSupported ? "supported" : "unsupported"} />
              <MetadataRow label="Revision anchor" value={key.anchorFile} mono />
              <MetadataRow
                label="Anchor state"
                value={key.anchorExists ? (key.anchorProtected ? "present and protected" : "present but unprotected") : "missing"}
              />
            </MetadataList>
            {protectionChecks.length > 0 ? (
              <div className="grid gap-2 border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-medium text-muted-foreground">
                    Protection matrix
                  </h3>
                  <span className="font-technical text-micro text-muted-foreground">
                    {passingChecks} of {protectionChecks.length} checks pass
                  </span>
                </div>
                <HealthMatrix
                  cells={protectionChecks.map((check) => check.cell)}
                  columns={protectionChecks.length}
                />
                <ul className="flex flex-wrap gap-x-3 gap-y-1">
                  {protectionChecks.map((check) => (
                    <li key={check.label}>
                      <SecurityStatus status={cellStatus(check.cell)} label={check.label} />
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            <WarningList warnings={[...status.warnings, ...key.warnings]} />
          </section>

          <section aria-labelledby="inspection-heading" className="grid gap-2">
            <h2 id="inspection-heading" className="text-section-title font-semibold">Inspection model</h2>
            <p className="text-sm leading-5 text-muted-foreground">What the current interface can and cannot prove.</p>
            <MetadataList>
              <MetadataRow label="Vault isolation" value={inspection?.vaultIsolation ?? "unavailable"} />
              <MetadataRow label="Key hierarchy" value={inspection?.keyHierarchy ?? "unavailable"} />
              <MetadataRow label="Authenticated inspection" value={inspection?.inspectionAuthenticated ? "yes" : "no"} />
            </MetadataList>
          </section>
        </>
      ) : null}

      {crypto ? (
        <section aria-labelledby="crypto-heading" className="grid gap-2">
          <Collapsible open={cryptoOpen} onOpenChange={setCryptoOpen}>
            <div className="flex items-start justify-between gap-3 px-1">
              <div className="min-w-0">
                <h2 id="crypto-heading" className="text-section-title font-semibold">Cryptographic information</h2>
                <p className="text-sm leading-5 text-muted-foreground">
                  Static suite and format metadata. No keys or secrets are shown.
                </p>
              </div>
              <CollapsibleTrigger
                variant="icon"
                render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Toggle cryptographic information" />}
              >
                <ChevronDownIcon className={cryptoOpen ? "rotate-180" : undefined} aria-hidden="true" />
              </CollapsibleTrigger>
            </div>
            <CollapsibleContent>
              <MetadataList>
                <MetadataRow label="Authenticated encryption" value={crypto.authenticatedEncryption} />
                <MetadataRow label="Key derivation" value={crypto.keyDerivation} />
                <MetadataRow label="Purpose derivation" value={crypto.purposeDerivation} />
                <MetadataRow label="Revision authentication" value={crypto.revisionAuthentication} />
                <MetadataRow label="Integrity digest" value={crypto.integrityDigest} />
                <MetadataRow label="Randomness" value={crypto.randomness} />
                <MetadataRow label="Key/nonce/tag bytes" value={`${crypto.keyBytes}/${crypto.nonceBytes}/${crypto.authenticationTagBytes}`} />
                <MetadataRow
                  label="Argon2id memory range"
                  value={`${crypto.argon2idMemoryKibRange.minimum}–${crypto.argon2idMemoryKibRange.maximum} KiB`}
                />
                <MetadataRow label="Envelope format" value={crypto.databaseEnvelopeFormat} />
                <MetadataRow label="Owner key versions" value={crypto.ownerKeyFileVersions.join(", ")} />
              </MetadataList>
            </CollapsibleContent>
          </Collapsible>
        </section>
      ) : null}

      <VerifySecurityDialog
        open={dialog === "verify"}
        service={service}
        onOpenChange={(open) => setDialog(open ? "verify" : null)}
        onChanged={() => void refresh()}
      />
      <ChangePassphraseDialog
        open={dialog === "change"}
        service={service}
        onOpenChange={(open) => setDialog(open ? "change" : null)}
        onChanged={() => void refresh()}
      />
      <CopyProtectedKeyDialog open={dialog === "copy"} service={service} onOpenChange={(open) => setDialog(open ? "copy" : null)} />
      <CreateShareKeyDialog open={dialog === "share"} service={service} onOpenChange={(open) => setDialog(open ? "share" : null)} />
      </PageBody>
    </Page>
  )
}
