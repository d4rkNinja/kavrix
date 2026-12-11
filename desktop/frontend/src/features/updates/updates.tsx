import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react"
import { invoke as tauriInvoke, isTauri } from "@tauri-apps/api/core"
import { listen } from "@tauri-apps/api/event"
import { ArrowUpRight, CheckCircle2, Copy, Download, RefreshCw, RotateCw, ShieldCheck } from "lucide-react"

import { KavrixMark } from "@/components/kavrix-mark"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Progress, ProgressLabel, ProgressValue } from "@/components/ui/progress"
import { Switch } from "@/components/ui/switch"

export type UpdateMetadata = {
  version: string
  currentVersion: string
  date: string | null
  notes: string | null
  target: string
  downloadUrl: string
  downloadSize: number | null
}

export type UpdaterStatus = {
  currentVersion: string
  applicationName: string
  identifier: string
  releaseChannel: string
  buildProfile: string
  targetOs: string
  targetArch: string
  configured: boolean
  phase: "idle" | "checking" | "available" | "downloading" | "downloaded" | "installing" | "restart-required" | "error"
  lastCheckedAt: string | null
  lastError: string | null
  update: UpdateMetadata | null
  downloaded: boolean
  downloadedBytes: number
  totalBytes: number | null
  activeExecutions: number
  installerRestartBehavior: "automatic" | "manual"
  restartRequired: boolean
}

type ProgressEvent = {
  phase?: string
  state?: string
  downloadedBytes?: number
  totalBytes?: number | null
  error?: string
}

export type UpdatePreferences = {
  automaticallyCheck: boolean
  automaticallyDownload: boolean
  showReleaseNotes: boolean
  dismissedVersion: string | null
  acknowledgedWhatsNewVersion: string | null
  pendingWhatsNew: { version: string; notes: string | null; date: string | null } | null
}

const PREFERENCES_KEY = "kavrix.updates.v1"
const DEFAULT_PREFERENCES: UpdatePreferences = {
  automaticallyCheck: true,
  automaticallyDownload: false,
  showReleaseNotes: true,
  dismissedVersion: null,
  acknowledgedWhatsNewVersion: null,
  pendingWhatsNew: null,
}

export function loadUpdatePreferences(): UpdatePreferences {
  try {
    const raw = window.localStorage.getItem(PREFERENCES_KEY)
    if (!raw) return DEFAULT_PREFERENCES
    const parsed = JSON.parse(raw) as Partial<UpdatePreferences>
    return {
      automaticallyCheck: typeof parsed.automaticallyCheck === "boolean" ? parsed.automaticallyCheck : true,
      automaticallyDownload: typeof parsed.automaticallyDownload === "boolean" ? parsed.automaticallyDownload : false,
      showReleaseNotes: typeof parsed.showReleaseNotes === "boolean" ? parsed.showReleaseNotes : true,
      dismissedVersion: typeof parsed.dismissedVersion === "string" ? parsed.dismissedVersion : null,
      acknowledgedWhatsNewVersion: typeof parsed.acknowledgedWhatsNewVersion === "string" ? parsed.acknowledgedWhatsNewVersion : null,
      pendingWhatsNew:
        parsed.pendingWhatsNew && typeof parsed.pendingWhatsNew.version === "string"
          ? {
              version: parsed.pendingWhatsNew.version,
              notes: typeof parsed.pendingWhatsNew.notes === "string" ? parsed.pendingWhatsNew.notes : null,
              date: typeof parsed.pendingWhatsNew.date === "string" ? parsed.pendingWhatsNew.date : null,
            }
          : null,
    }
  } catch {
    return DEFAULT_PREFERENCES
  }
}

export function saveUpdatePreferences(preferences: UpdatePreferences) {
  window.localStorage.setItem(PREFERENCES_KEY, JSON.stringify(preferences))
}

async function invoke<T>(command: string): Promise<T> {
  if (!isTauri()) throw new Error("The Kavrix backend is not connected to this window.")
  return (await tauriInvoke(command)) as T
}

export const updaterService = {
  status: () => invoke<UpdaterStatus>("updater_status"),
  check: () => invoke<UpdaterStatus>("updater_check"),
  download: () => invoke<UpdaterStatus>("updater_download"),
  install: () => invoke<UpdaterStatus>("updater_install"),
  restart: () => invoke<void>("updater_restart"),
}

function formatBytes(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "Unknown size"
  if (value < 1024) return `${value} B`
  const units = ["KB", "MB", "GB"]
  let size = value
  let unit = "B"
  for (const next of units) {
    if (size < 1024) break
    size /= 1024
    unit = next
  }
  return `${size >= 10 ? size.toFixed(0) : size.toFixed(1)} ${unit}`
}

function formatDate(value: string | null, emptyLabel = "Not checked yet"): string {
  if (!value) return emptyLabel
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function errorMessage(error: unknown): string {
  if (typeof error === "object" && error !== null && "message" in error) return String((error as { message: unknown }).message)
  return error instanceof Error ? error.message : String(error)
}

type UpdatesContextValue = {
  status: UpdaterStatus | null
  preferences: UpdatePreferences
  progress: ProgressEvent | null
  error: string | null
  check: (manual?: boolean) => Promise<void>
  download: () => Promise<void>
  install: () => Promise<void>
  restart: () => Promise<void>
  openUpdateDialog: () => void
  updatePreferences: (patch: Partial<UpdatePreferences>) => void
}

const UpdatesContext = createContext<UpdatesContextValue | null>(null)

export function useUpdates(): UpdatesContextValue {
  const value = useContext(UpdatesContext)
  if (!value) throw new Error("useUpdates must be used inside UpdatesProvider")
  return value
}

export function UpdatesProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<UpdaterStatus | null>(null)
  const [preferences, setPreferences] = useState<UpdatePreferences>(() => loadUpdatePreferences())
  const [progress, setProgress] = useState<ProgressEvent | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [updateOpen, setUpdateOpen] = useState(false)
  const [whatsNewOpen, setWhatsNewOpen] = useState(false)
  const checking = useRef(false)

  const updatePreferences = useCallback((patch: Partial<UpdatePreferences>) => {
    setPreferences((current) => {
      const next = { ...current, ...patch }
      saveUpdatePreferences(next)
      return next
    })
  }, [])

  const check = useCallback(async (manual = false) => {
    if (checking.current) return
    checking.current = true
    setError(null)
    try {
      const next = await updaterService.check()
      setStatus(next)
      if (next.update) {
        if (manual || next.update.version !== preferences.dismissedVersion) setUpdateOpen(true)
        if (preferences.automaticallyDownload && !next.downloaded) {
          try {
            setStatus(await updaterService.download())
          } catch (downloadError) {
            setError(errorMessage(downloadError))
          }
        }
      }
    } catch (checkError) {
      setError(errorMessage(checkError))
      void updaterService.status().then(setStatus).catch(() => undefined)
    } finally {
      checking.current = false
    }
  }, [preferences.automaticallyDownload, preferences.dismissedVersion])

  const download = useCallback(async () => {
    setError(null)
    try {
      setStatus(await updaterService.download())
    } catch (downloadError) {
      setError(errorMessage(downloadError))
      throw downloadError
    }
  }, [])

  const install = useCallback(async () => {
    setError(null)
    try {
      let next = status
      if (!next?.downloaded) next = await updaterService.download()
      if (next?.update) {
        updatePreferences({
          pendingWhatsNew: {
            version: next.update.version,
            notes: next.update.notes,
            date: next.update.date,
          },
        })
      }
      next = await updaterService.install()
      setStatus(next)
    } catch (installError) {
      setError(errorMessage(installError))
      void updaterService.status().then(setStatus).catch(() => undefined)
    }
  }, [status, updatePreferences])

  const restart = useCallback(async () => {
    setError(null)
    try {
      await updaterService.restart()
    } catch (restartError) {
      setError(errorMessage(restartError))
    }
  }, [])

  useEffect(() => {
    void updaterService.status().then((next) => {
      setStatus(next)
      const pending = preferences.pendingWhatsNew
      if (
        preferences.showReleaseNotes &&
        pending &&
        pending.version === next.currentVersion &&
        preferences.acknowledgedWhatsNewVersion !== pending.version
      ) {
        setWhatsNewOpen(true)
      }
    }).catch((statusError) => setError(errorMessage(statusError)))
    // Initial status and What’s New reconciliation run once at application start.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    // Startup and periodic checks run in the background without blocking
    // onboarding, unlock, or workspace initialization. Changing the persisted
    // preference immediately starts or stops future checks.
    if (!preferences.automaticallyCheck) return undefined
    const startup = window.setTimeout(() => void check(false), 2500)
    const interval = window.setInterval(() => void check(false), 6 * 60 * 60 * 1000)
    return () => {
      window.clearTimeout(startup)
      window.clearInterval(interval)
    }
  }, [check, preferences.automaticallyCheck])

  useEffect(() => {
    if (!isTauri()) return undefined
    let dispose: (() => void) | undefined
    void listen<ProgressEvent>("kavrix://updater-progress", (event) => {
      setProgress(event.payload)
      if (event.payload.state === "error") setError(event.payload.error ?? "The update operation failed.")
    }).then((unlisten) => {
      dispose = unlisten
    }).catch(() => undefined)
    return () => dispose?.()
  }, [])

  const value = useMemo<UpdatesContextValue>(() => ({
    status,
    preferences,
    progress,
    error,
    check,
    download,
    install,
    restart,
    openUpdateDialog: () => setUpdateOpen(true),
    updatePreferences,
  }), [status, preferences, progress, error, check, download, install, restart, updatePreferences])

  const update = status?.update ?? null
  const totalBytes = progress?.totalBytes ?? status?.totalBytes ?? update?.downloadSize ?? null
  const downloadedBytes = progress?.downloadedBytes ?? status?.downloadedBytes ?? 0
  const percent = totalBytes ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : null
  const busy = status?.phase === "checking" || status?.phase === "downloading" || status?.phase === "installing"
  const automaticInstallerRestart = status?.installerRestartBehavior === "automatic"
  const manualRestartRequired = status?.restartRequired === true && !automaticInstallerRestart

  return (
    <UpdatesContext.Provider value={value}>
      {children}
      <Dialog open={updateOpen} onOpenChange={setUpdateOpen}>
        <DialogContent size="lg" framed>
          <DialogHeader>
            <DialogTitle>{manualRestartRequired ? "Restart Kavrix" : "Update available"}</DialogTitle>
            <DialogDescription>
              Signed updates are verified by Kavrix before installation.
            </DialogDescription>
          </DialogHeader>
          {update ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 text-sm">
                <div><div className="text-muted-foreground">Current</div><div className="font-medium">{status?.currentVersion}</div></div>
                <div><div className="text-muted-foreground">Available</div><div className="font-medium">{update.version}</div></div>
                <div><div className="text-muted-foreground">Release date</div><div>{formatDate(update.date, "Unavailable")}</div></div>
                <div><div className="text-muted-foreground">Download size</div><div>{formatBytes(update.downloadSize ?? totalBytes)}</div></div>
              </div>
              {automaticInstallerRestart && !status?.restartRequired ? (
                <div className="rounded-md bg-muted p-3 text-sm">
                  Kavrix will close when installation starts and reopen automatically when the verified installer finishes.
                </div>
              ) : null}
              {busy || status?.downloaded ? (
                <div className="space-y-2">
                  <Progress value={percent ?? 0}>
                    <ProgressLabel>{status?.phase === "installing" ? "Installing" : status?.downloaded ? "Verified" : "Downloading"}</ProgressLabel>
                    <ProgressValue>{() => percent === null ? formatBytes(downloadedBytes) : `${percent}%`}</ProgressValue>
                  </Progress>
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                    {status?.downloaded ? "Signature verification passed" : "Signature is verified before installation"}
                  </div>
                </div>
              ) : null}
              {update.notes ? <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 text-xs">{update.notes}</pre> : null}
              {error ? <div className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">{error}</div> : null}
              {status && status.activeExecutions > 0 ? <div className="rounded-md bg-muted p-3 text-sm">Installation is paused because {status.activeExecutions} managed execution{status.activeExecutions === 1 ? " is" : "s are"} active.</div> : null}
            </div>
          ) : <div className="text-sm text-muted-foreground">No update metadata is available.</div>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => {
              if (update) updatePreferences({ dismissedVersion: update.version })
              setUpdateOpen(false)
            }}>Remind me later</Button>
            <Button type="button" variant="outline" render={<a href="https://github.com/d4rkNinja/kavrix/releases" target="_blank" rel="noreferrer" />}>
              Full changelog <ArrowUpRight aria-hidden="true" />
            </Button>
            {manualRestartRequired ? (
              <Button type="button" onClick={() => void restart()} disabled={(status?.activeExecutions ?? 0) > 0}>
                <RotateCw aria-hidden="true" /> Restart Kavrix
              </Button>
            ) : (
              <Button type="button" onClick={() => void install()} disabled={!update || busy || (status?.activeExecutions ?? 0) > 0}>
                <Download aria-hidden="true" /> {status?.downloaded ? "Install update" : "Download and install"}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={whatsNewOpen} onOpenChange={(open) => {
        setWhatsNewOpen(open)
        if (!open && preferences.pendingWhatsNew) updatePreferences({ acknowledgedWhatsNewVersion: preferences.pendingWhatsNew.version, pendingWhatsNew: null })
      }}>
        <DialogContent size="lg" framed>
          <DialogHeader>
            <DialogTitle>What’s new in Kavrix {preferences.pendingWhatsNew?.version ?? status?.currentVersion}</DialogTitle>
            <DialogDescription>This notice is shown once for this installed version.</DialogDescription>
          </DialogHeader>
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 text-sm">{preferences.pendingWhatsNew?.notes ?? "Release notes are available in the full changelog."}</pre>
          <DialogFooter>
            <Button type="button" variant="outline" render={<a href="https://github.com/d4rkNinja/kavrix/releases" target="_blank" rel="noreferrer" />}>Complete changelog <ArrowUpRight aria-hidden="true" /></Button>
            <Button type="button" onClick={() => {
              if (preferences.pendingWhatsNew) updatePreferences({ acknowledgedWhatsNewVersion: preferences.pendingWhatsNew.version, pendingWhatsNew: null })
              setWhatsNewOpen(false)
            }}>Continue</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </UpdatesContext.Provider>
  )
}

export function UpdatesSettingsSection() {
  const { status, preferences, error, check, openUpdateDialog, updatePreferences } = useUpdates()
  const busy = status?.phase === "checking"
  return (
    <div className="space-y-5">
      <section className="space-y-3">
        <h3 className="text-sm font-medium">Updates</h3>
        {[
          ["automaticallyCheck", "Automatically check for updates", "Check in the background after startup and periodically while Kavrix is open."],
          ["automaticallyDownload", "Automatically download updates", "Download and verify signed updates in the background; installation still requires your confirmation."],
          ["showReleaseNotes", "Show release notes after updates", "Show the one-time What’s New dialog after an update is installed."],
        ].map(([key, label, description]) => (
          <label key={key} className="flex items-start justify-between gap-4 rounded-md border border-border px-3 py-2">
            <span><span className="block text-sm font-medium">{label}</span><span className="block text-xs text-muted-foreground">{description}</span></span>
            <Switch checked={preferences[key as keyof UpdatePreferences] === true} onCheckedChange={(checked) => updatePreferences({ [key]: checked })} aria-label={label} />
          </label>
        ))}
      </section>
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <div className="text-sm font-medium">Installed version</div>
            <div className="text-xs text-muted-foreground">{status?.currentVersion ?? "Unavailable"} · Last checked {formatDate(status?.lastCheckedAt ?? null)}</div>
          </div>
          <Button type="button" variant="outline" size="sm" disabled={busy || !status?.configured} onClick={() => void check(true)}>
            <RefreshCw aria-hidden="true" /> Check for updates
          </Button>
        </div>
        {status?.update ? (
          <button type="button" className="flex w-full items-center gap-2 rounded-md border border-border px-3 py-2 text-left text-sm hover:bg-hover" onClick={openUpdateDialog}>
            <CheckCircle2 className="size-4 text-primary" aria-hidden="true" /> Kavrix {status.update.version} is available
          </button>
        ) : <div className="text-sm text-muted-foreground">{status?.configured ? "No update is currently available." : "Signed update endpoints are not configured in this build."}</div>}
        {error ? <div className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">{error}</div> : null}
      </section>
    </div>
  )
}

export function AboutKavrixScreen() {
  const { status, error, check, openUpdateDialog } = useUpdates()
  const [copied, setCopied] = useState(false)
  const links: Array<[string, string]> = [
    ["Website", "https://kavrix.infynon.com/"],
    ["GitHub", "https://github.com/d4rkNinja/kavrix"],
    ["Documentation", "https://github.com/d4rkNinja/kavrix/tree/main-rust/docs"],
    ["Changelog", "https://github.com/d4rkNinja/kavrix/releases"],
    ["Report an issue", "https://github.com/d4rkNinja/kavrix/issues"],
    ["Security disclosure", "https://github.com/d4rkNinja/kavrix/security"],
  ]
  const copySystemInformation = async () => {
    const lines = [
      `Application: Kavrix ${status?.currentVersion ?? "unknown"}`,
      `Channel: ${status?.releaseChannel ?? "unknown"} (${status?.buildProfile ?? "unknown"})`,
      `Platform: ${status?.targetOs ?? "unknown"} ${status?.targetArch ?? "unknown"}`,
      `Updater configured: ${status?.configured ? "yes" : "no"}`,
      `Update phase: ${status?.phase ?? "unknown"}`,
      `Active managed executions: ${status?.activeExecutions ?? 0}`,
      `User agent: ${navigator.userAgent}`,
    ]
    await navigator.clipboard.writeText(lines.join("\n"))
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1600)
  }
  return (
    <div className="space-y-6">
      <section className="flex items-start gap-4">
        <div className="flex size-12 items-center justify-center rounded-xl bg-primary text-primary-foreground"><KavrixMark className="size-6" /></div>
        <div className="min-w-0 flex-1">
          <h3 className="text-base font-semibold">Kavrix</h3>
          <p className="mt-1 max-w-2xl text-sm text-muted-foreground">A local-first secrets firewall and credential management system designed for developers, applications, and AI agents.</p>
        </div>
      </section>
      <section className="grid gap-3 rounded-lg border border-border p-4 text-sm @min-[44rem]:grid-cols-2">
        <div><div className="text-muted-foreground">Version</div><div className="font-medium">{status?.currentVersion ?? "Unavailable"}</div></div>
        <div><div className="text-muted-foreground">Build</div><div>{status?.buildProfile ?? "unknown"} · {status?.targetOs ?? "unknown"} {status?.targetArch ?? ""}</div></div>
        <div><div className="text-muted-foreground">Release channel</div><div>{status?.releaseChannel ?? "unknown"}</div></div>
        <div><div className="text-muted-foreground">Update status</div><div>{status?.update ? `Version ${status.update.version} available` : status?.configured ? "No update available" : "Updater not configured"}</div></div>
        <div className="flex flex-wrap gap-2 @min-[44rem]:col-span-2">
          <Button type="button" variant="outline" size="sm" disabled={!status?.configured || status?.phase === "checking"} onClick={() => void check(true)}><RefreshCw aria-hidden="true" /> Check for updates</Button>
          {status?.update ? <Button type="button" size="sm" onClick={openUpdateDialog}><Download aria-hidden="true" /> View update</Button> : null}
          <Button type="button" variant="outline" size="sm" onClick={() => void copySystemInformation()}><Copy aria-hidden="true" /> {copied ? "Copied" : "Copy system information"}</Button>
        </div>
      </section>
      {error ? <div className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">{error}</div> : null}
      <section>
        <h4 className="text-sm font-medium">Resources</h4>
        <div className="mt-2 grid gap-1 @min-[44rem]:grid-cols-2">
          {links.map(([label, href]) => <a key={href} className="flex items-center justify-between rounded-md px-2 py-2 text-sm hover:bg-hover" href={href} target="_blank" rel="noreferrer"><span>{label}</span><ArrowUpRight className="size-4 text-muted-foreground" aria-hidden="true" /></a>)}
        </div>
      </section>
      <section className="space-y-2 text-sm">
        <h4 className="font-medium">Developer</h4>
        <p className="text-muted-foreground">
          Developed and maintained by <a className="text-foreground underline underline-offset-2" href="https://github.com/d4rkNinja" target="_blank" rel="noreferrer">d4rkNinja</a> and the Kavrix contributors.
        </p>
        <p className="text-muted-foreground">
          Public maintainer bio: building security-first AI dev tools.
        </p>
        <h4 className="pt-2 font-medium">License and acknowledgements</h4>
        <p className="text-muted-foreground">Kavrix is distributed under the MIT license. It is built with Rust, Tauri, React, Ratatui, Base UI, shadcn/ui, Lucide, and other open-source components. Complete dependency inventories are recorded in Cargo.lock and desktop/frontend/package-lock.json; review those lockfiles and the upstream projects for authoritative license texts.</p>
      </section>
    </div>
  )
}
