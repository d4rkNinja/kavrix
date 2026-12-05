import { useCallback, useEffect, useState } from "react"
import { ChevronDownIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import type { CryptoInformation, SecurityInspection, SecurityService } from "../contracts"
import { normalizeSecurityError } from "../service"
import {
  ChangePassphraseDialog,
  CopyProtectedKeyDialog,
  CreateShareKeyDialog,
  VerifySecurityDialog,
} from "../components/SecurityDialogs"

function truthBadge(value: boolean | null, yes = "Verified", no = "Attention", unknown = "Unknown") {
  if (value === null) return <Badge variant="outline">{unknown}</Badge>
  return value ? <Badge variant="secondary">{yes}</Badge> : <Badge variant="destructive">{no}</Badge>
}

function MetadataRow({ label, value, mono = false }: { label: string; value: string | number; mono?: boolean }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[13rem_1fr] sm:gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={mono ? "min-w-0 font-mono text-xs break-all" : "min-w-0 break-words"}>{value}</dd>
    </div>
  )
}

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

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-6 overflow-y-auto p-4 lg:p-6" aria-labelledby="security-heading">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 id="security-heading" className="flex items-center gap-2 text-xl font-semibold">
            <ShieldCheckIcon className="size-5" aria-hidden="true" /> Security
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
            Inspect owner-key protection, encrypted database binding, and revision integrity. Read-only
            inspection is unauthenticated and is not proof of verification.
          </p>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
          <RefreshCwIcon /> Refresh
        </Button>
      </header>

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
          <div className="grid gap-px overflow-hidden rounded-lg border bg-border md:grid-cols-3">
            <div className="bg-background p-4">
              <h2 className="text-sm font-medium">Protection</h2>
              <p className="text-xs text-muted-foreground">Owner key file structure</p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {truthBadge(key.fileProtected, "Protected", "Unprotected")}
                {truthBadge(key.armorValid, "Armor valid", "Armor invalid")}
              </div>
              <p className="mt-2 text-sm text-muted-foreground">Authentication: {key.authentication}</p>
            </div>
            <div className="bg-background p-4">
              <h2 className="text-sm font-medium">Integrity verification</h2>
              <p className="text-xs text-muted-foreground">Active verification state</p>
              <div className="mt-2">
                <Badge variant="outline">{status.integrityVerification}</Badge>
              </div>
              <p className="mt-2 text-sm text-muted-foreground">
                Run verification to authenticate the key and compare exact revision anchors.
              </p>
            </div>
            <div className="bg-background p-4">
              <h2 className="text-sm font-medium">Database binding</h2>
              <p className="text-xs text-muted-foreground">Key-to-profile authority binding</p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {truthBadge(key.databaseBindingMatchesProfile, "Binding matches", "Binding mismatch")}
              </div>
              <p className="mt-2 text-sm text-muted-foreground">Database: {key.databaseId ?? "unreadable"}</p>
            </div>
          </div>

          <section aria-labelledby="owner-key-heading" className="grid gap-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h2 id="owner-key-heading" className="text-base font-semibold">Owner key status</h2>
                <p className="text-xs text-muted-foreground">Secret-free structural metadata for the current profile.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="button" size="sm" onClick={() => setDialog("verify")}>Verify integrity</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("change")}>Change passphrase</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("copy")}>Create protected copy</Button>
                <Button type="button" size="sm" variant="outline" onClick={() => setDialog("share")}>Create share key</Button>
              </div>
            </div>
            <dl className="grid gap-2 rounded-lg border p-4 text-sm">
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
            </dl>
            <WarningList warnings={[...status.warnings, ...key.warnings]} />
          </section>

          <section aria-labelledby="inspection-heading" className="grid gap-2">
            <h2 id="inspection-heading" className="text-base font-semibold">Inspection model</h2>
            <p className="text-xs text-muted-foreground">What the current interface can and cannot prove.</p>
            <dl className="grid gap-2 rounded-lg border p-4 text-sm">
              <MetadataRow label="Vault isolation" value={inspection?.vaultIsolation ?? "unavailable"} />
              <MetadataRow label="Key hierarchy" value={inspection?.keyHierarchy ?? "unavailable"} />
              <MetadataRow label="Authenticated inspection" value={inspection?.inspectionAuthenticated ? "yes" : "no"} />
            </dl>
            <p className="text-sm text-muted-foreground">
              This inspection does not decrypt or expose keys. Only an authenticated verification proves
              integrity.
            </p>
          </section>
        </>
      ) : null}

      {crypto ? (
        <section aria-labelledby="crypto-heading" className="grid gap-2">
          <Collapsible open={cryptoOpen} onOpenChange={setCryptoOpen}>
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 id="crypto-heading" className="text-base font-semibold">Cryptographic information</h2>
                <p className="text-xs text-muted-foreground">
                  Static suite and format metadata. No keys or secrets are shown.
                </p>
              </div>
              <CollapsibleTrigger
                render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Toggle cryptographic information" />}
              >
                <ChevronDownIcon className={cryptoOpen ? "rotate-180" : undefined} aria-hidden="true" />
              </CollapsibleTrigger>
            </div>
            <CollapsibleContent>
              <dl className="mt-2 grid gap-2 rounded-lg border p-4 text-sm">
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
              </dl>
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
    </section>
  )
}
