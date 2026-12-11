import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { invoke } from "@tauri-apps/api/core"

import { AboutKavrixScreen, UpdatesProvider, loadUpdatePreferences, useUpdates, type UpdateMetadata, type UpdaterStatus } from "./updates"

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => true),
}))

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}))

const invokeMock = invoke as unknown as ReturnType<typeof vi.fn>

function updateMetadata(overrides: Partial<UpdateMetadata> = {}): UpdateMetadata {
  return {
    version: "0.2.0",
    currentVersion: "0.1.0",
    date: "2026-12-11T00:00:00Z",
    notes: "Security and reliability improvements.",
    target: "windows-x86_64",
    downloadUrl: "https://github.com/d4rkNinja/kavrix/releases/download/v0.2.0/Kavrix_0.2.0_x64-setup.exe",
    downloadSize: 10_000_000,
    ...overrides,
  }
}

function updaterStatus(overrides: Partial<UpdaterStatus> = {}): UpdaterStatus {
  return {
    currentVersion: "0.1.0",
    applicationName: "Kavrix",
    identifier: "app.kavrix.desktop",
    releaseChannel: "stable",
    buildProfile: "release",
    targetOs: "windows",
    targetArch: "x86_64",
    configured: true,
    phase: "idle",
    lastCheckedAt: "2026-12-11T00:00:00Z",
    lastError: null,
    update: null,
    downloaded: false,
    downloadedBytes: 0,
    totalBytes: null,
    activeExecutions: 0,
    installerRestartBehavior: "manual",
    restartRequired: false,
    ...overrides,
  }
}

function mockUpdaterIpc(status: UpdaterStatus) {
  invokeMock.mockImplementation(async (command: string) => {
    if (command === "updater_status") return status
    if (command === "updater_restart") return undefined
    throw new Error(`unexpected IPC command in updater test: ${command}`)
  })
}

function OpenUpdateControl() {
  const { openUpdateDialog } = useUpdates()
  return <button type="button" onClick={openUpdateDialog}>Open update</button>
}

function ManualCheckControl() {
  const { check } = useUpdates()
  return <button type="button" onClick={() => void check(true)}>Check now</button>
}

async function renderOpenedUpdateDialog(status: UpdaterStatus) {
  window.localStorage.setItem("kavrix.updates.v1", JSON.stringify({ automaticallyCheck: false }))
  mockUpdaterIpc(status)
  const user = userEvent.setup()
  render(
    <UpdatesProvider>
      <OpenUpdateControl />
    </UpdatesProvider>,
  )
  await waitFor(() => expect(invokeMock).toHaveBeenCalledWith("updater_status"))
  await user.click(screen.getByRole("button", { name: "Open update" }))
  return user
}

beforeEach(() => {
  invokeMock.mockReset()
  window.localStorage.clear()
})

describe("UpdatesProvider installer restart behavior", () => {
  it("explains automatic Windows installer restart instead of offering a dead restart action", async () => {
    await renderOpenedUpdateDialog(updaterStatus({
      targetOs: "windows",
      installerRestartBehavior: "automatic",
      phase: "downloaded",
      downloaded: true,
      downloadedBytes: 10_000_000,
      totalBytes: 10_000_000,
      update: updateMetadata(),
    }))

    expect(await screen.findByText(/close when installation starts and reopen automatically/i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /install update/i })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /restart kavrix/i })).not.toBeInTheDocument()
  })

  it("keeps an explicit restart action on platforms whose install operation returns", async () => {
    const user = await renderOpenedUpdateDialog(updaterStatus({
      targetOs: "linux",
      installerRestartBehavior: "manual",
      phase: "restart-required",
      restartRequired: true,
      update: updateMetadata({ target: "linux-x86_64" }),
    }))

    const restart = await screen.findByRole("button", { name: /restart kavrix/i })
    await user.click(restart)
    expect(invokeMock).toHaveBeenCalledWith("updater_restart")
  })
})

describe("UpdatesProvider update presentation", () => {
  it("opens release metadata after a manual check without exposing transport details", async () => {
    window.localStorage.setItem("kavrix.updates.v1", JSON.stringify({ automaticallyCheck: false }))
    const available = updaterStatus({
      phase: "available",
      update: updateMetadata(),
    })
    invokeMock.mockImplementation(async (command: string) => {
      if (command === "updater_status") return updaterStatus()
      if (command === "updater_check") return available
      throw new Error(`unexpected IPC command in manual-check test: ${command}`)
    })

    const user = userEvent.setup()
    render(<UpdatesProvider><ManualCheckControl /></UpdatesProvider>)
    await user.click(await screen.findByRole("button", { name: "Check now" }))

    expect(await screen.findByText("Update available")).toBeInTheDocument()
    expect(screen.getByText("0.1.0")).toBeInTheDocument()
    expect(screen.getByText("0.2.0")).toBeInTheDocument()
    expect(screen.getByText(/9\.5 MB/)).toBeInTheDocument()
    expect(screen.getByText(/Security and reliability improvements/)).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /full changelog/i })).toHaveAttribute("href", "https://github.com/d4rkNinja/kavrix/releases")
  })

  it("disables installation while desktop-managed executions are active", async () => {
    await renderOpenedUpdateDialog(updaterStatus({
      phase: "available",
      update: updateMetadata(),
      activeExecutions: 2,
    }))

    expect(await screen.findByText(/2 managed executions are active/i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /download and install/i })).toBeDisabled()
  })

  it("shows pending What's New once and persists acknowledgement", async () => {
    window.localStorage.setItem("kavrix.updates.v1", JSON.stringify({
      automaticallyCheck: false,
      showReleaseNotes: true,
      pendingWhatsNew: {
        version: "0.2.0",
        notes: "Signed updater improvements.",
        date: "2026-12-11T00:00:00Z",
      },
    }))
    mockUpdaterIpc(updaterStatus({ currentVersion: "0.2.0" }))

    const user = userEvent.setup()
    render(<UpdatesProvider><div /></UpdatesProvider>)

    expect(await screen.findByText(/What’s new in Kavrix 0\.2\.0/)).toBeInTheDocument()
    expect(screen.getByText(/Signed updater improvements/)).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Continue" }))

    await waitFor(() => {
      const stored = JSON.parse(window.localStorage.getItem("kavrix.updates.v1") ?? "{}") as {
        acknowledgedWhatsNewVersion?: string
        pendingWhatsNew?: unknown
      }
      expect(stored.acknowledgedWhatsNewVersion).toBe("0.2.0")
      expect(stored.pendingWhatsNew).toBeNull()
    })
  })

  it("renders About while the initial updater status request is still pending", async () => {
    window.localStorage.setItem("kavrix.updates.v1", JSON.stringify({ automaticallyCheck: false }))
    let resolveStatus: (status: UpdaterStatus) => void = () => {}
    const pendingStatus = new Promise<UpdaterStatus>((resolve) => { resolveStatus = resolve })
    invokeMock.mockImplementation((command: string) => {
      if (command === "updater_status") return pendingStatus
      throw new Error(`unexpected IPC command in pending About test: ${command}`)
    })

    render(<UpdatesProvider><AboutKavrixScreen /></UpdatesProvider>)
    expect(screen.getByText("Kavrix")).toBeInTheDocument()
    expect(screen.getByText(/Cargo\.lock and desktop\/frontend\/package-lock\.json/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /check for updates/i })).toBeDisabled()

    resolveStatus(updaterStatus())
    await waitFor(() => expect(screen.getByRole("button", { name: /check for updates/i })).toBeEnabled())
  })

  it("recovers missing or malformed persisted preference fields to secure defaults", () => {
    window.localStorage.setItem("kavrix.updates.v1", JSON.stringify({
      automaticallyCheck: "yes",
      automaticallyDownload: true,
      showReleaseNotes: 1,
      pendingWhatsNew: { version: 42 },
    }))

    expect(loadUpdatePreferences()).toEqual({
      automaticallyCheck: true,
      automaticallyDownload: true,
      showReleaseNotes: true,
      dismissedVersion: null,
      acknowledgedWhatsNewVersion: null,
      pendingWhatsNew: null,
    })
  })

  it("checks automatically after startup without blocking initial rendering", async () => {
    vi.useFakeTimers()
    try {
      invokeMock.mockImplementation(async (command: string) => {
        if (command === "updater_status") return updaterStatus()
        if (command === "updater_check") return updaterStatus({ lastCheckedAt: "2026-12-11T01:00:00Z" })
        throw new Error(`unexpected IPC command in startup-check test: ${command}`)
      })

      render(<UpdatesProvider><div>Workspace ready</div></UpdatesProvider>)
      expect(screen.getByText("Workspace ready")).toBeInTheDocument()
      expect(invokeMock).not.toHaveBeenCalledWith("updater_check")

      await vi.advanceTimersByTimeAsync(2_500)
      expect(invokeMock).toHaveBeenCalledWith("updater_check")
    } finally {
      vi.useRealTimers()
    }
  })
})
