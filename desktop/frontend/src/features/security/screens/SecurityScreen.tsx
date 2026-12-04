import { useCallback, useEffect, useState } from "react"
import { ChevronDownIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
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
  return value ? <Badge>{yes}</Badge> : <Badge variant="destructive">{no}</Badge>
}

function MetadataRow({ label, value, mono = false }: { label: string; value: string | number; mono?: boolean }) {
  return <div className="grid gap-1 sm:grid-cols-[13rem_1fr]"><dt className="text-muted-foreground">{label}</dt><dd className={mono ? "min-w-0 break-all font-mono text-xs" : "min-w-0 break-words"}>{value}</dd></div>
}

function WarningList({ warnings }: { warnings: string[] }) {
  if (warnings.length === 0) return null
  return <Alert><AlertTitle>Security warnings</AlertTitle><AlertDescription><ul className="list-disc pl-4">{warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></AlertDescription></Alert>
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
    setLoading(true); setError(null)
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

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4" aria-labelledby="security-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 id="security-heading" className="flex items-center gap-2 text-2xl font-semibold"><ShieldCheckIcon aria-hidden="true" /> Security</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">Inspect owner-key protection, encrypted database binding, and revision integrity. Read-only inspection is unauthenticated and is not proof of verification.</p>
        </div>
        <Button type="button" variant="outline" onClick={() => void refresh()} disabled={loading}><RefreshCwIcon aria-hidden="true" /> Refresh</Button>
      </div>

      {error ? <Alert variant="destructive"><AlertTitle>Security status unavailable</AlertTitle><AlertDescription>{error}</AlertDescription></Alert> : null}
      {loading && !status ? <Alert><AlertTitle>Loading security state</AlertTitle><AlertDescription>Reading protected key and database metadata.</AlertDescription></Alert> : null}

      {status && key ? (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card><CardHeader><CardTitle>Protection</CardTitle><CardDescription>Owner key file structure</CardDescription></CardHeader><CardContent className="grid gap-2">{truthBadge(key.fileProtected, "Protected", "Unprotected")}{truthBadge(key.armorValid, "Armor valid", "Armor invalid")}<p className="text-sm text-muted-foreground">Authentication: {key.authentication}</p></CardContent></Card>
            <Card><CardHeader><CardTitle>Integrity verification</CardTitle><CardDescription>Active verification state</CardDescription></CardHeader><CardContent className="grid gap-2"><Badge variant="outline">{status.integrityVerification}</Badge><p className="text-sm text-muted-foreground">Run verification to authenticate the key and compare exact revision anchors.</p></CardContent></Card>
            <Card><CardHeader><CardTitle>Database binding</CardTitle><CardDescription>Key-to-profile authority binding</CardDescription></CardHeader><CardContent className="grid gap-2">{truthBadge(key.databaseBindingMatchesProfile, "Binding matches", "Binding mismatch")}<p className="text-sm text-muted-foreground">Database: {key.databaseId ?? "unreadable"}</p></CardContent></Card>
          </div>

          <Card>
            <CardHeader><CardTitle>Owner key status</CardTitle><CardDescription>Secret-free structural metadata for the current profile.</CardDescription></CardHeader>
            <CardContent className="grid gap-4">
              <dl className="grid gap-3 text-sm">
                <MetadataRow label="Key file" value={key.keyFile} mono />
                <MetadataRow label="Format version" value={key.formatVersion ?? "unreadable"} />
                <MetadataRow label="Key slot" value={key.keySlotId ?? "unreadable"} mono />
                <MetadataRow label="KDF parameters" value={key.kdfMemoryKib === null ? "unreadable" : `Argon2id ${key.kdfMemoryKib} KiB, ${key.kdfPasses} passes, parallelism ${key.kdfParallelism}`} />
                <MetadataRow label="KDF parameter support" value={key.kdfParametersSupported ? "supported" : "unsupported"} />
                <MetadataRow label="Revision anchor" value={key.anchorFile} mono />
                <MetadataRow label="Anchor state" value={key.anchorExists ? (key.anchorProtected ? "present and protected" : "present but unprotected") : "missing"} />
              </dl>
              <WarningList warnings={[...status.warnings, ...key.warnings]} />
              <div className="flex flex-wrap gap-2">
                <Button type="button" onClick={() => setDialog("verify")}>Verify integrity</Button>
                <Button type="button" variant="outline" onClick={() => setDialog("change")}>Change passphrase</Button>
                <Button type="button" variant="outline" onClick={() => setDialog("copy")}>Create protected copy</Button>
                <Button type="button" variant="outline" onClick={() => setDialog("share")}>Create share key</Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle>Inspection model</CardTitle><CardDescription>What the current interface can and cannot prove.</CardDescription></CardHeader>
            <CardContent className="grid gap-3 text-sm">
              <p><span className="font-medium">Vault isolation:</span> {inspection?.vaultIsolation}</p>
              <p><span className="font-medium">Key hierarchy:</span> {inspection?.keyHierarchy}</p>
              <p className="text-muted-foreground">This inspection is unauthenticated: {inspection?.inspectionAuthenticated ? "yes" : "no"}. It does not decrypt or expose keys.</p>
            </CardContent>
          </Card>
        </>
      ) : null}

      {crypto ? (
        <Collapsible open={cryptoOpen} onOpenChange={setCryptoOpen}>
          <Card>
            <CardHeader>
              <CollapsibleTrigger type="button" className="flex w-full items-center justify-between gap-3 text-left">
                <span><CardTitle>Cryptographic information</CardTitle><CardDescription>Static suite and format metadata. No keys or secrets are shown.</CardDescription></span>
                <ChevronDownIcon className={cryptoOpen ? "rotate-180" : undefined} aria-hidden="true" />
              </CollapsibleTrigger>
            </CardHeader>
            <CollapsibleContent>
              <CardContent>
                <dl className="grid gap-3 text-sm">
                  <MetadataRow label="Authenticated encryption" value={crypto.authenticatedEncryption} />
                  <MetadataRow label="Key derivation" value={crypto.keyDerivation} />
                  <MetadataRow label="Purpose derivation" value={crypto.purposeDerivation} />
                  <MetadataRow label="Revision authentication" value={crypto.revisionAuthentication} />
                  <MetadataRow label="Integrity digest" value={crypto.integrityDigest} />
                  <MetadataRow label="Randomness" value={crypto.randomness} />
                  <MetadataRow label="Key/nonce/tag bytes" value={`${crypto.keyBytes}/${crypto.nonceBytes}/${crypto.authenticationTagBytes}`} />
                  <MetadataRow label="Argon2id memory range" value={`${crypto.argon2idMemoryKibRange.minimum}–${crypto.argon2idMemoryKibRange.maximum} KiB`} />
                  <MetadataRow label="Envelope format" value={crypto.databaseEnvelopeFormat} />
                  <MetadataRow label="Owner key versions" value={crypto.ownerKeyFileVersions.join(", ")} />
                </dl>
              </CardContent>
            </CollapsibleContent>
          </Card>
        </Collapsible>
      ) : null}

      <VerifySecurityDialog open={dialog === "verify"} service={service} onOpenChange={(open) => setDialog(open ? "verify" : null)} />
      <ChangePassphraseDialog open={dialog === "change"} service={service} onOpenChange={(open) => setDialog(open ? "change" : null)} onChanged={() => void refresh()} />
      <CopyProtectedKeyDialog open={dialog === "copy"} service={service} onOpenChange={(open) => setDialog(open ? "copy" : null)} />
      <CreateShareKeyDialog open={dialog === "share"} service={service} onOpenChange={(open) => setDialog(open ? "share" : null)} />
    </section>
  )
}
