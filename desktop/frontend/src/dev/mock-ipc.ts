/*
 * Development-only Tauri IPC mock.
 *
 * The desktop UI talks to the Rust engine through `window.__TAURI_INTERNALS__`.
 * This module installs an in-memory implementation of that bridge so the real
 * React app can run in a normal browser for UI work. It is imported only by
 * `preview.html` and is never part of the production bundle.
 *
 * It is deliberately not a security boundary and not a second engine: values
 * are static fixtures and mutations only echo receipts.
 */

import {
  credentialsDashboard,
  projectsDashboard,
} from "../features/dashboard/__fixtures__/dashboard"

type Args = Record<string, unknown> | undefined
type Request = Record<string, unknown>
type Handler = (args: Args) => unknown

const VAULT = "vault_ui_preview"
const PROFILE_ID = "local-preview"
const DATABASE = "db_ui_preview"
const NOW = "2026-12-06T09:00:00Z"

/** Preview-only locked state so the unlock screen can be exercised in the
 * browser: `?locked=1` starts locked, `?unlock=fail` makes unlock return a
 * typed authentication error. Never compiled into the production bundle. */
const PREVIEW_LOCKED =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("locked") === "1"
const PREVIEW_UNLOCK_FAIL =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("unlock") === "fail"
let previewUnlocked = !PREVIEW_LOCKED
let previewUnlockAttempts = 0

function request(args: Args): Request {
  const value = args?.request
  return typeof value === "object" && value !== null ? (value as Request) : {}
}
function text(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback
}
function receipt(extra: Request = {}): Request {
  return { vaultRevision: 42, ...extra }
}

function analyticsFixture(args: Args, fallback: typeof credentialsDashboard.range, counts: number[]) {
  const req = request(args)
  const since = text(req.since, fallback.since)
  const until = text(req.until, fallback.until)
  const startMs = Date.parse(since)
  const endMs = Date.parse(until)
  const cells: { date: string; count: number }[] = []
  if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && endMs >= startMs) {
    const dayMs = 24 * 60 * 60 * 1000
    const start = startMs - (startMs % dayMs)
    const end = endMs - (endMs % dayMs)
    for (let day = start, index = 0; day <= end && index < 400; day += dayMs, index += 1) {
      cells.push({
        date: new Date(day).toISOString().slice(0, 10),
        count: counts[index] ?? 0,
      })
    }
  }
  return {
    range: { since, until, bucket: text(req.bucket, fallback.bucket) },
    heatmap: { cells, max: Math.max(0, ...cells.map((cell) => cell.count)) },
  }
}


function credentialSeries(cells: { date: string; count: number }[]) {
  const buckets = cells.map((cell, index) => {
    const references = Math.floor(cell.count * 0.4)
    const events = cell.count - references
    const reveals = Math.floor(events / 2)
    const copies = Math.floor((events - reveals) / 2)
    const denied = index === 3 && cell.count > 2 ? 1 : 0
    return {
      start: `${cell.date}T00:00:00.000Z`,
      label: cell.date.slice(5),
      events,
      executions: Math.max(denied, Math.ceil(references / 2)),
      deliveries: references,
      denied,
      durationMs: references * 1500,
      references,
      reveals,
      copies,
    }
  })
  const total = (key: "events" | "executions" | "deliveries" | "denied" | "durationMs" | "references") =>
    buckets.reduce((sum, bucket) => sum + bucket[key], 0)
  const peakBucket = buckets.reduce<(typeof buckets)[number] | null>(
    (peak, bucket) => (bucket.references > (peak?.references ?? 0) ? bucket : peak),
    null,
  )
  return {
    buckets,
    totals: {
      events: total("events"),
      executions: total("executions"),
      deliveries: total("deliveries"),
      denied: total("denied"),
      durationMs: total("durationMs"),
      references: total("references"),
    },
    previous: null,
    average: buckets.length === 0 ? 0 : total("references") / buckets.length,
    peak: peakBucket?.references ?? 0,
    peakStart: peakBucket?.start ?? null,
  }
}

function projectSeries(cells: { date: string; count: number }[]) {
  const buckets = cells.map((cell, index) => ({
    start: `${cell.date}T00:00:00.000Z`,
    label: cell.date.slice(5),
    events: 0,
    executions: cell.count,
    deliveries: Math.max(0, cell.count - (index % 3 === 0 && cell.count > 0 ? 1 : 0)),
    denied: index === 3 && cell.count > 0 ? 1 : 0,
    durationMs: cell.count * 1500,
    references: cell.count,
    reveals: 0,
    copies: 0,
  }))
  const total = (key: "events" | "executions" | "deliveries" | "denied" | "durationMs" | "references") =>
    buckets.reduce((sum, bucket) => sum + bucket[key], 0)
  const peakBucket = buckets.reduce<(typeof buckets)[number] | null>(
    (peak, bucket) => (bucket.executions > (peak?.executions ?? 0) ? bucket : peak),
    null,
  )
  return {
    buckets,
    totals: {
      events: 0,
      executions: total("executions"),
      deliveries: total("deliveries"),
      denied: total("denied"),
      durationMs: total("durationMs"),
      references: total("references"),
    },
    previous: null,
    average: buckets.length === 0 ? 0 : total("executions") / buckets.length,
    peak: peakBucket?.executions ?? 0,
    peakStart: peakBucket?.start ?? null,
  }
}


/* ------------------------------------------------------------------ */
/* Credentials                                                        */
/* ------------------------------------------------------------------ */

const CREDENTIALS: Request[] = [
  {
    id: "cred_router_admin",
    vaultId: VAULT,
    name: "Router admin",
    description: "Home router administration account.",
    templateId: "login",
    tags: ["home", "network"],
    tagIds: ["tag_home", "tag_network"],
    folderId: "folder_home",
    createdAt: "2026-11-01T10:00:00Z",
    updatedAt: "2026-11-28T18:20:00Z",
    revision: 3,
    favorite: true,
    productionSensitive: false,
  },
  {
    id: "cred_prod_db",
    vaultId: VAULT,
    name: "Production database",
    description: "Primary Postgres connection for the API.",
    templateId: "database",
    tags: ["production", "database"],
    tagIds: ["tag_prod"],
    createdAt: "2026-10-12T08:30:00Z",
    updatedAt: "2026-12-02T11:05:00Z",
    revision: 7,
    favorite: false,
    productionSensitive: true,
  },
  {
    id: "cred_cloud_key",
    vaultId: VAULT,
    name: "Cloud deploy key",
    description: "Deployment access key for the cloud account.",
    templateId: "cloud-credentials",
    tags: ["cloud"],
    tagIds: ["tag_cloud"],
    createdAt: "2026-09-20T14:00:00Z",
    updatedAt: "2026-11-15T09:12:00Z",
    revision: 2,
    favorite: false,
    productionSensitive: false,
  },
]

function credentialSummary(item: Request): Request {
  return {
    id: item.id,
    vaultId: VAULT,
    name: item.name,
    description: item.description,
    templateId: item.templateId,
    tags: item.tags,
    folderId: item.folderId,
    tagIds: item.tagIds,
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
    revision: item.revision,
  }
}

function credentialField(
  id: string,
  key: string,
  label: string,
  sortOrder: number,
  sensitive: boolean,
  valueState: Request,
): Request {
  return {
    id,
    key,
    label,
    description: `${label} stored for this credential.`,
    fieldType: sensitive ? "secret" : "text",
    origin: "template",
    required: sortOrder === 0,
    sensitive,
    repeatable: false,
    copyable: true,
    searchableLocally: !sensitive,
    showInPreview: !sensitive,
    copyPolicy: sensitive ? "confirm" : "allowed",
    revealPolicy: sensitive ? "confirm" : "never",
    reauthenticationPolicy: "never",
    exportPolicy: sensitive ? "never" : "encrypted-only",
    sortOrder,
    validation: { allowedSchemes: [] },
    valueState,
  }
}

function credentialDetails(item: Request): Request {
  return {
    id: item.id,
    vaultId: VAULT,
    name: item.name,
    description: item.description,
    templateId: item.templateId,
    templateVersion: 1,
    fields: [
      credentialField(`${item.id}_user`, "username", "Username", 0, false, {
        kind: "present",
        redacted: false,
        elementCount: 1,
      }),
      credentialField(`${item.id}_secret`, "password", "Password", 1, true, {
        kind: "present",
        redacted: true,
        elementCount: 1,
      }),
      credentialField(`${item.id}_url`, "url", "URL", 2, false, {
        kind: "present",
        redacted: false,
        elementCount: 1,
      }),
    ],
    tags: item.tags,
    folderId: item.folderId,
    tagIds: item.tagIds,
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
    revision: item.revision,
    favorite: item.favorite,
    productionSensitive: item.productionSensitive,
  }
}

/* ------------------------------------------------------------------ */
/* Organization                                                       */
/* ------------------------------------------------------------------ */

function folder(id: string, name: string, parentId: string | null, sortOrder: number): Request {
  return {
    id,
    parentId,
    name,
    path: parentId ? `/${name}` : `/${name}`,
    description: `${name} credentials`,
    sortOrder,
    credentialCount: id === "folder_home" ? 1 : 1,
    childCount: 0,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
  }
}

const FOLDERS = [folder("folder_home", "Home", null, 0), folder("folder_work", "Work", null, 1)]

const TAGS: Request[] = [
  { id: "tag_home", name: "home", normalizedName: "home", usageCount: 1, noteUsageCount: 0 },
  { id: "tag_network", name: "network", normalizedName: "network", usageCount: 1, noteUsageCount: 0, color: "#22c55e" },
  { id: "tag_prod", name: "production", normalizedName: "production", usageCount: 1, noteUsageCount: 0 },
  { id: "tag_cloud", name: "cloud", normalizedName: "cloud", usageCount: 1, noteUsageCount: 0 },
].map((tag) => ({ ...tag, revision: 1, createdAt: NOW, updatedAt: NOW }))

let previewTagSeq = 0
function previewNormalize(name: string): string {
  return name.normalize("NFKC").trim().toLowerCase()
}
function previewFindTag(reference: string): Request | undefined {
  const normalized = previewNormalize(reference)
  return TAGS.find((tag) => tag.id === reference || tag.name === reference || tag.normalizedName === normalized)
}
function previewTagReceipt(extra: Request = {}): Request {
  return { vaultRevision: 43, ...extra }
}

/* ------------------------------------------------------------------ */
/* Notes                                                              */
/* ------------------------------------------------------------------ */

const NOTES: Request[] = [
  {
    id: "note_recovery",
    title: "Recovery instructions",
    format: "markdown",
    sensitivity: "sensitive",
    tags: ["home"],
    tagIds: ["tag_home"],
    folderId: "folder_home",
    pinned: true,
    revision: 2,
    createdAt: NOW,
    updatedAt: "2026-12-04T16:00:00Z",
  },
  {
    id: "note_runbook",
    title: "Deploy runbook",
    format: "markdown",
    sensitivity: "sensitive",
    tags: ["production"],
    tagIds: ["tag_prod"],
    pinned: false,
    revision: 5,
    createdAt: NOW,
    updatedAt: "2026-12-01T09:00:00Z",
  },
  {
    id: "note_plain",
    title: "Office Wi-Fi details",
    format: "plain",
    sensitivity: "standard",
    tags: [],
    tagIds: [],
    pinned: false,
    revision: 1,
    createdAt: NOW,
    updatedAt: "2026-11-20T13:00:00Z",
  },
  {
    id: "note_attached",
    title: "Router maintenance",
    format: "plain",
    sensitivity: "standard",
    credentialId: "cred_router_admin",
    tags: [],
    tagIds: [],
    pinned: false,
    revision: 1,
    createdAt: NOW,
    updatedAt: "2026-11-18T10:00:00Z",
  },
]

/*
 * Preview-only note store: mutable copies so create/duplicate/pin/remove/
 * restore flows behave coherently in the browser preview. This is not a
 * security boundary and never ships in the production bundle.
 */
const previewNotes: Request[] = NOTES.map((note) => ({ ...note, tags: [...(note.tags as string[])], tagIds: [...(note.tagIds as string[])] }))
const previewArchived = new Set<string>()
const previewHistory: Record<string, Request[]> = {
  note_recovery: [
    {
      versionId: "history_note_1",
      sourceRevision: 1,
      createdAt: "2026-12-03T12:00:00Z",
      changeCategory: "content",
      changeSummary: "Edited note content",
      changedFields: ["content"],
      restoredFromVersion: null,
      sensitivity: "sensitive",
      archivedAt: null,
    },
  ],
  note_runbook: [
    {
      versionId: "history_note_2",
      sourceRevision: 4,
      createdAt: "2026-11-30T08:00:00Z",
      changeCategory: "organization",
      changeSummary: "Updated organization",
      changedFields: ["tags"],
      restoredFromVersion: null,
      sensitivity: "sensitive",
      archivedAt: null,
    },
  ],
}

function noteReferenceId(req: Request): string {
  const reference = req.reference
  if (typeof reference === "string") return reference
  if (typeof reference === "object" && reference !== null) {
    const record = reference as Request
    if (typeof record.id === "string") return record.id
    if (typeof record.title === "string") {
      return previewNotes.find((note) => note.title === record.title)?.id as string | undefined ?? ""
    }
  }
  return ""
}

function noteReceipt(note: Request, noteRevision: number): Request {
  return { noteId: String(note.id), noteRevision, vaultRevision: 43 }
}

function noteListFilter(req: Request): Request[] {
  const query = text(req.query).toLowerCase()
  const folderId = text(req.folderId)
  const tagId = text(req.tagId)
  const pinnedOnly = req.pinnedOnly === true
  return previewNotes.filter((note) => {
    if (previewArchived.has(String(note.id))) return false
    if (query && !String(note.title).toLowerCase().includes(query)) return false
    if (folderId && note.folderId !== folderId) return false
    if (tagId && !(note.tagIds as string[]).includes(tagId)) return false
    if (pinnedOnly && note.pinned !== true) return false
    return true
  })
}

/* ------------------------------------------------------------------ */
/* Projects / usage                                                   */
/* ------------------------------------------------------------------ */

const PROJECT = {
  id: "project_api",
  vaultId: VAULT,
  name: "API service",
  description: "Backend service environments.",
  workingDirectory: "apps/api",
  defaultEnvironmentId: "env_prod",
  environmentCount: 2,
  variableCount: 5,
  revision: 4,
  createdAt: NOW,
  updatedAt: NOW,
}

const ENVIRONMENTS = [
  {
    id: "env_dev",
    projectId: "project_api",
    vaultId: VAULT,
    name: "development",
    description: "Local development",
    variableCount: 2,
    sensitiveCount: 1,
    revision: 2,
    createdAt: NOW,
    updatedAt: NOW,
    isDefault: false,
  },
  {
    id: "env_prod",
    projectId: "project_api",
    vaultId: VAULT,
    name: "production",
    description: "Live deployment",
    workingDirectory: "apps/api",
    variableCount: 3,
    sensitiveCount: 2,
    revision: 5,
    createdAt: NOW,
    updatedAt: NOW,
    isDefault: true,
  },
]

const SECOND_PROJECT = {
  id: "project_web",
  vaultId: VAULT,
  name: "Web console",
  description: "Console environments.",
  defaultEnvironmentId: "env_staging",
  environmentCount: 2,
  variableCount: 3,
  revision: 3,
  createdAt: NOW,
  updatedAt: NOW,
}

const SECOND_ENVIRONMENTS = [
  {
    id: "env_staging",
    projectId: "project_web",
    vaultId: VAULT,
    name: "staging",
    description: "Staging deployment",
    variableCount: 2,
    sensitiveCount: 1,
    revision: 3,
    createdAt: NOW,
    updatedAt: NOW,
    isDefault: true,
  },
  {
    id: "env_preview",
    projectId: "project_web",
    vaultId: VAULT,
    name: "preview",
    description: "Preview deploys",
    variableCount: 1,
    sensitiveCount: 0,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    isDefault: false,
  },
]

// Mirrors the real environment_get variable shape (src/infrastructure/ipc/
// project.rs): sourceKind is "direct" or "credentialReference" only.
const VARIABLES = [
  {
    id: "var_db_url",
    name: "DATABASE_URL",
    sourceKind: "direct",
    sensitive: true,
    description: "Primary database connection",
    required: true,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    empty: false,
  },
  {
    id: "var_api_key",
    name: "API_KEY",
    sourceKind: "credentialReference",
    credentialId: "cred_prod_db",
    fieldKey: "url",
    sensitive: true,
    required: true,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    empty: false,
  },
  {
    id: "var_region",
    name: "REGION",
    sourceKind: "direct",
    sensitive: false,
    description: "Deployment region",
    required: false,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    empty: false,
  },
]

const EXECUTIONS = [
  {
    id: "exec_1",
    projectId: "project_api",
    projectName: "API service",
    environmentNames: ["production"],
    executable: "npm",
    status: "succeeded",
    requestedAt: "2026-12-05T10:15:00Z",
    completedAt: "2026-12-05T10:15:04Z",
    durationMs: 4120,
    exitCode: 0,
    startedAt: "2026-12-05T10:15:00Z",
    requestSource: "desktop",
    runConfigurationId: "runconfig_preview_1",
    runConfigurationName: "Preview build",
    conflictStrategy: "reject",
    overriddenVariableCount: 0,
    authorizedVariableCount: 3,
    deliveredVariableCount: 3,
    credentialReferenceCount: 1,
  },
  {
    id: "exec_2",
    projectId: "project_api",
    projectName: "API service",
    environmentNames: ["development"],
    executable: "cargo",
    status: "failed",
    requestedAt: "2026-12-04T08:40:00Z",
    completedAt: "2026-12-04T08:40:09Z",
    durationMs: 9210,
    exitCode: 101,
    failureClassification: "child-exit",
    authorizedVariableCount: 2,
    deliveredVariableCount: 2,
    credentialReferenceCount: 0,
  },
]

const USAGE_EVENTS = EXECUTIONS.map((execution, index) => ({
  id: `event_${index + 1}`,
  executionId: execution.id,
  sequence: index + 1,
  eventType: index === 0 ? "process-started" : "process-exited",
  resourceType: "execution",
  resourceId: execution.id,
  projectId: execution.projectId,
  environmentId: ENVIRONMENTS[index].id,
  vaultId: VAULT,
  profileId: PROFILE_ID,
  status: execution.status,
  timestamp: execution.requestedAt,
}))

/*
 * Preview-only run-configuration store and machine-local root. These mimic
 * the engine contracts (stable ids, revisions, one default per project)
 * so the redesigned run panel can be exercised in the browser. They are
 * never part of the production bundle.
 */
const PREVIEW_RUN_CONFIGURATIONS: Request[] = [
  {
    id: "runconfig_preview_1",
    projectId: "project_api",
    vaultId: VAULT,
    name: "API production server",
    description: "Start the production API server.",
    executable: "npm",
    arguments: ["run", "start"],
    workingDirectory: "apps/api",
    environments: ["production"],
    isDefault: true,
    revision: 2,
    createdAt: NOW,
    updatedAt: NOW,
  },
]
let previewProjectRoot: string | null = "/Users/preview/projects/api"
let previewRunConfigurationSeq = 1

function previewRunConfigurationReceipt(row: Request): Request {
  return {
    projectId: String(row.projectId),
    runConfigurationId: String(row.id),
    runConfigurationRevision: Number(row.revision ?? 0),
    vaultRevision: 43,
  }
}

function previewFindRunConfiguration(reference: string): Request | undefined {
  return PREVIEW_RUN_CONFIGURATIONS.find(
    (row) => row.id === reference || String(row.name).toLowerCase() === reference.toLowerCase(),
  )
}

function previewRunConfigurationFromRequest(req: Request, existing?: Request): Request {
  const row: Request = existing ?? {
    id: `runconfig_preview_${++previewRunConfigurationSeq}`,
    projectId: "project_api",
    vaultId: VAULT,
    revision: 0,
    createdAt: NOW,
    updatedAt: NOW,
  }
  if (typeof req.name === "string" && req.name.trim()) row.name = req.name.trim()
  if (typeof req.description === "string" || req.description === null) {
    row.description = req.description ?? undefined
  }
  if (typeof req.executable === "string" && req.executable.trim()) row.executable = req.executable
  if (Array.isArray(req.arguments)) row.arguments = [...req.arguments]
  if (req.clearWorkingDirectory === true) delete row.workingDirectory
  else if (typeof req.workingDirectory === "string") row.workingDirectory = req.workingDirectory
  if (Array.isArray(req.environments)) row.environments = [...req.environments]
  if (req.clearTimeoutMs === true) delete row.timeoutMs
  else if (typeof req.timeoutMs === "number") row.timeoutMs = req.timeoutMs
  if (req.clearConflictStrategy === true) delete row.conflictStrategy
  else if (typeof req.conflictStrategy === "string") row.conflictStrategy = req.conflictStrategy
  if (typeof req.isDefault === "boolean") row.isDefault = req.isDefault
  row.updatedAt = NOW
  return row
}

/* ------------------------------------------------------------------ */
/* Storage / security                                                 */
/* ------------------------------------------------------------------ */

const PROFILE_SUMMARY = {
  id: PROFILE_ID,
  current: true,
  keyFile: "/Users/preview/.kavrix/keys/owner.key",
  storage: { kind: "local", dataFile: "/Users/preview/.kavrix/kavrix.db" },
  databaseId: DATABASE,
  defaultVaultId: VAULT,
  keyFilePresent: true,
  storagePresent: true,
}

const DATABASE_STATUS = {
  profileId: PROFILE_ID,
  backend: "local",
  databaseId: DATABASE,
  defaultVaultId: VAULT,
  storageLocation: "/Users/preview/.kavrix/kavrix.db",
  storagePresent: true,
  databasePresent: true,
  databaseRevision: 12,
  vaultCount: 1,
  malformed: false,
  detail: "Local encrypted datastore is available.",
}

const VAULT_METADATA = [
  {
    id: VAULT,
    databaseId: DATABASE,
    name: "Personal",
    active: true,
    default: true,
    createdAt: NOW,
    updatedAt: NOW,
    vaultRevision: 42,
    databaseRevision: 12,
    credentialCount: CREDENTIALS.length,
    folderCount: FOLDERS.length,
    tagCount: TAGS.length,
    noteCount: NOTES.length,
    historyCount: 3,
  },
]

const CRYPTO = {
  authenticatedEncryption: "XChaCha20-Poly1305",
  keyDerivation: "Argon2id + HKDF-SHA256",
  purposeDerivation: "HKDF-SHA256",
  revisionAuthentication: "BLAKE3 keyed digest",
  integrityDigest: "BLAKE3",
  randomness: "Operating system CSPRNG",
  keyBytes: 32,
  nonceBytes: 24,
  authenticationTagBytes: 16,
  argon2idSaltBytes: 16,
  hkdfSaltBytes: 32,
  argon2idMemoryKibRange: { minimum: 8192, maximum: 1048576 },
  argon2idPassesRange: { minimum: 1, maximum: 16 },
  argon2idParallelismRange: { minimum: 1, maximum: 8 },
  maximumEnvelopeCiphertextBytes: 67108864,
  databaseEnvelopeFormat: "kavrix-envelope-v1",
  ownerKeyFileVersions: [1, 2],
  revisionAnchorFormatVersion: 1,
}

const KEY_STATUS = {
  profileId: PROFILE_ID,
  keyFile: "/Users/preview/.kavrix/keys/owner.key",
  fileExists: true,
  fileProtected: true,
  formatVersion: 2,
  databaseId: DATABASE,
  keySlotId: "slot_preview",
  databaseBindingMatchesProfile: true,
  kdfMemoryKib: 65536,
  kdfPasses: 3,
  kdfParallelism: 4,
  kdfParametersSupported: true,
  armorValid: true,
  anchorFile: "/Users/preview/.kavrix/keys/owner.anchor",
  anchorExists: true,
  anchorProtected: true,
  authentication: "authenticated",
  warnings: [],
}

const SECURITY_STATUS = {
  crypto: CRYPTO,
  key: KEY_STATUS,
  integrityVerification: "verified",
  warnings: [],
}

/* ------------------------------------------------------------------ */
/* Handlers                                                           */
/* ------------------------------------------------------------------ */

const handlers: Record<string, Handler> = {
  updater_status: () => ({
    currentVersion: "0.1.0", applicationName: "Kavrix", identifier: "app.kavrix.desktop",
    releaseChannel: "development", buildProfile: "debug", targetOs: "windows", targetArch: "x86_64",
    configured: false, phase: "idle", lastCheckedAt: null, lastError: null, update: null,
    downloaded: false, downloadedBytes: 0, totalBytes: null, activeExecutions: 0,
    installerRestartBehavior: "automatic", restartRequired: false,
  }),
  updater_check: (args) => handlers.updater_status(args),
  updater_download: () => { throw { category: "configuration", message: "Signed updater support is not configured in the browser preview." } },
  updater_install: () => { throw { category: "configuration", message: "Signed updater support is not configured in the browser preview." } },
  updater_restart: () => undefined,
  onboarding_status: () => ({ state: "configured", canInitialize: false, profileId: PROFILE_ID }),
  onboarding_defaults: () => ({
    profileId: "default",
    storage: { type: "local", dataFile: "/Users/preview/.kavrix/container.kvx" },
    keyFile: "/Users/preview/.kavrix/owner.key",
    recoveryFile: "/Users/preview/.kavrix/recovery.kvx",
    vault: { name: "Personal" },
  }),
  onboarding_validate_storage: () => ({ valid: true, issues: [] }),
  onboarding_validate_passphrase: () => ({
    valid: true,
    issues: [],
    strength: { score: 3, label: "strong", feedback: [] },
  }),
  onboarding_validate_vault: () => ({ valid: true, issues: [] }),
  onboarding_validate_recovery: () => ({
    valid: true,
    issues: [],
    strength: { score: 3, label: "strong", feedback: [] },
  }),
  onboarding_preview: () => ({
    valid: true,
    issues: [],
    plan: {
      profileId: "default",
      storageType: "local",
      storageLocation: "/Users/preview/.kavrix/container.kvx",
      keyFile: "/Users/preview/.kavrix/owner.key",
      recoveryFile: "/Users/preview/.kavrix/recovery.kvx",
      vaultName: "Personal",
    },
  }),
  onboarding_initialize: () => ({
    status: "completed",
    outcome: "created",
    profileId: "default",
    databaseId: DATABASE,
    vaultId: VAULT,
    storageType: "local",
    storageLocation: "/Users/preview/.kavrix/container.kvx",
    keyFile: "/Users/preview/.kavrix/owner.key",
    recoveryFile: "/Users/preview/.kavrix/recovery.kvx",
    recoveryReady: true,
    verification: {
      keyFileAuthenticated: true,
      datastoreReadbackAuthenticated: true,
      recoveryKitAuthenticated: true,
      profileSelected: true,
    },
  }),
  profile_register: (args) => {
    const req = request(args)
    return {
      id: text(req.profileId, "default"),
      current: true,
      keyFile: text(req.keyFile, "/Users/preview/.kavrix/owner.key"),
      storage: {
        kind: req.kind === "mongodb" ? "mongodb" : "local",
        location:
          req.kind === "mongodb"
            ? text(req.database, "kavrix")
            : text(req.dataFile, "/Users/preview/.kavrix/container.kvx"),
      },
      databaseId: DATABASE,
      defaultVaultId: VAULT,
      keyFilePresent: true,
      storagePresent: true,
      databasePresent: true,
    }
  },

  credential_status: () =>
    previewUnlocked
      ? { locked: false, profileId: PROFILE_ID, databaseId: DATABASE, vaultId: VAULT, storageKind: "local", storageLocation: "/Users/preview/.kavrix/kavrix.db", storageFilePresent: true, keyFilePresent: true }
      : { locked: true, profileId: PROFILE_ID, storageKind: "local", storageLocation: "/Users/preview/.kavrix/kavrix.db", storageFilePresent: true, keyFilePresent: true },
  credential_lock: () => {
    previewUnlocked = false
    return null
  },
  credential_unlock: async () => {
    await new Promise((resolve) => setTimeout(resolve, 350))
    previewUnlockAttempts += 1
    if (PREVIEW_UNLOCK_FAIL && previewUnlockAttempts < 2) {
      throw {
        category: "authentication",
        code: "AUTHENTICATION",
        message: "credential unlock authentication failed",
      }
    }
    previewUnlocked = true
    return { locked: false, profileId: PROFILE_ID, databaseId: DATABASE, vaultId: VAULT, storageKind: "local", storageLocation: "/Users/preview/.kavrix/kavrix.db", storageFilePresent: true, keyFilePresent: true }
  },
  credential_vaults: () => ({ vaults: [{ id: VAULT, databaseId: DATABASE, createdAt: NOW }] }),
  credential_list: () => ({
    items: CREDENTIALS.map(credentialSummary),
    total: CREDENTIALS.length,
    offset: 0,
    limit: 100,
  }),
  credential_get: (args) => {
    const req = request(args)
    const reference = (req.reference ?? {}) as Request
    const id = text(reference.id) || text(req.credentialId) || CREDENTIALS[0].id
    const item = CREDENTIALS.find((credential) => credential.id === id) ?? CREDENTIALS[0]
    return credentialDetails(item)
  },
  credential_metadata: (args) => {
    const req = request(args)
    const reference = (req.reference ?? {}) as Request
    const item = CREDENTIALS.find((credential) => credential.id === reference.id) ?? CREDENTIALS[0]
    return credentialSummary(item)
  },
  credential_duplicate_check: () => ({ matches: [] }),
  credential_create: () => receipt({ credentialId: "cred_new", credentialRevision: 1 }),
  credential_update: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 4 }),
  credential_rename: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 4 }),
  credential_remove: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),
  credential_duplicate: () => receipt({ credentialId: "cred_copy", credentialRevision: 1 }),
  credential_reveal_field: () => ({ kind: "secret", value: "sk-preview-not-a-real-secret" }),
  credential_copy_field: () => null,
  credential_field_add: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),
  credential_field_update: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),
  credential_field_update_label: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),
  credential_field_remove: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),
  credential_field_reorder: () => receipt({ credentialId: "cred_router_admin", credentialRevision: 5 }),

  credential_validate_draft: () => ({ valid: true, issues: [] }),

  folder_tree: () => ({ items: FOLDERS.map((item) => ({ folder: item, children: [] })) }),
  folder_list: () => ({ items: FOLDERS }),
  folder_get: () => FOLDERS[0],
  folder_create: () => ({ folderId: "folder_new", folderRevision: 1, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 0, affectedNotes: 0 }),
  folder_update: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 0, affectedNotes: 0 }),
  folder_move: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 1, affectedNotes: 0 }),
  folder_remove: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 1, affectedNotes: 0 }),
  tag_list: (args) => {
    const query = text(request(args).query).trim().toLowerCase()
    const items = query
      ? TAGS.filter((tag) => String(tag.name).toLowerCase().includes(query) || String(tag.normalizedName).includes(query))
      : TAGS
    return { items: [...items].sort((a, b) => String(a.normalizedName).localeCompare(String(b.normalizedName))) }
  },
  tag_get: (args) => {
    const req = request(args)
    const reference = typeof req.reference === "string" ? req.reference : text((req.reference ?? {}) as Request, "tag_home")
    return previewFindTag(reference) ?? TAGS[0]
  },
  tag_create: (args) => {
    const req = request(args)
    const name = text(req.name).trim()
    previewTagSeq += 1
    const tag: Request = {
      id: `tag_preview_${previewTagSeq}`,
      name,
      normalizedName: previewNormalize(name),
      usageCount: 0,
      noteUsageCount: 0,
      revision: 0,
      createdAt: NOW,
      updatedAt: NOW,
    }
    if (typeof req.color === "string" && req.color) tag.color = req.color
    TAGS.push(tag)
    return previewTagReceipt({ tagId: tag.id, tagRevision: 0, affectedCredentials: 0, affectedNotes: 0 })
  },
  tag_update: (args) => {
    const req = request(args)
    const reference = typeof req.reference === "string" ? req.reference : text((req.reference ?? {}) as Request, "tag_home")
    const tag = previewFindTag(reference) ?? TAGS[0]
    if (!tag) return previewTagReceipt({ tagId: "tag_home", tagRevision: 1, affectedCredentials: 0, affectedNotes: 0 })
    if (typeof req.color === "string") Object.assign(tag, { color: req.color })
    if (req.clearColor === true) delete (tag as Request).color
    if (typeof req.name === "string" && req.name.trim()) {
      tag.name = req.name.trim()
      tag.normalizedName = previewNormalize(req.name)
    }
    tag.revision = Number(tag.revision ?? 0) + 1
    tag.updatedAt = NOW
    return previewTagReceipt({ tagId: tag.id, tagRevision: tag.revision, affectedCredentials: 0, affectedNotes: 0 })
  },
  tag_assign: () => previewTagReceipt({ tagId: "tag_home", tagRevision: 2, affectedCredentials: 1, affectedNotes: 0 }),
  tag_unassign: () => previewTagReceipt({ tagId: "tag_home", tagRevision: 2, affectedCredentials: 1, affectedNotes: 0 }),
  tag_merge: (args) => {
    const req = request(args)
    const source = previewFindTag(text(req.source))
    const target = previewFindTag(text(req.target))
    if (!source || !target || source.id === target.id) {
      return previewTagReceipt({ tagId: target?.id ?? "tag_home", tagRevision: Number(target?.revision ?? 1), affectedCredentials: 0, affectedNotes: 0 })
    }
    target.usageCount = Number(target.usageCount ?? 0) + Number(source.usageCount ?? 0)
    target.noteUsageCount = Number(target.noteUsageCount ?? 0) + Number(source.noteUsageCount ?? 0)
    target.revision = Number(target.revision ?? 0) + 1
    target.updatedAt = NOW
    const at = TAGS.indexOf(source)
    if (at >= 0) TAGS.splice(at, 1)
    return previewTagReceipt({ tagId: target.id, tagRevision: target.revision, affectedCredentials: Number(source.usageCount ?? 0), affectedNotes: Number(source.noteUsageCount ?? 0) })
  },
  tag_remove: (args) => {
    const req = request(args)
    const reference = typeof req.reference === "string" ? req.reference : text(req.reference, "tag_home")
    const tag = previewFindTag(reference)
    if (!tag) return previewTagReceipt({ tagId: "tag_home", tagRevision: 1, affectedCredentials: 0, affectedNotes: 0 })
    const at = TAGS.indexOf(tag)
    if (at >= 0) TAGS.splice(at, 1)
    return previewTagReceipt({ tagId: tag.id, tagRevision: tag.revision, affectedCredentials: Number(tag.usageCount ?? 0), affectedNotes: Number(tag.noteUsageCount ?? 0) })
  },
  credential_move: () => ({ credentialIds: ["cred_router_admin"], vaultRevision: 43 }),
  credential_bulk_move: () => ({ credentialIds: ["cred_router_admin"], vaultRevision: 43 }),

  note_list: (args) => ({ items: noteListFilter(request(args)) }),
  note_list_archived: () =>
    ({ items: previewNotes.filter((note) => previewArchived.has(String(note.id))) }),
  note_list_for_credential: (args) => {
    const req = request(args)
    const credential = (req.credential ?? {}) as Request
    const credentialId = typeof credential.id === "string" ? credential.id : "cred_router_admin"
    return { items: previewNotes.filter((note) => note.credentialId === credentialId && !previewArchived.has(String(note.id))) }
  },
  note_get_metadata: (args) => {
    const req = request(args)
    const id = noteReferenceId(req)
    return previewNotes.find((note) => note.id === id) ?? previewNotes[0]
  },
  note_create: (args) => {
    const req = request(args)
    const note: Request = {
      id: `note_preview_${previewNotes.length + 1}`,
      title: text(req.title, "Untitled note"),
      format: text(req.format, "plain"),
      sensitivity: text(req.sensitivity, "standard"),
      credentialId: typeof req.credentialId === "string" ? req.credentialId : undefined,
      folderId: typeof req.folderId === "string" ? req.folderId : undefined,
      tags: Array.isArray(req.tags) ? [...(req.tags as string[])] : [],
      tagIds: Array.isArray(req.tagIds) ? [...(req.tagIds as string[])] : [],
      pinned: req.pinned === true,
      revision: 0,
      createdAt: NOW,
      updatedAt: NOW,
    }
    previewNotes.unshift(note)
    return noteReceipt(note, 0)
  },
  note_update: (args) => {
    const req = request(args)
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(req))
    if (!note) return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
    if (typeof req.title === "string") note.title = req.title
    if (typeof req.format === "string") note.format = req.format
    if (typeof req.sensitivity === "string") note.sensitivity = req.sensitivity
    if (req.folderId !== undefined) note.folderId = req.folderId
    if (Array.isArray(req.tags)) note.tags = [...(req.tags as string[])]
    if (Array.isArray(req.tagIds)) note.tagIds = [...(req.tagIds as string[])]
    if (typeof req.pinned === "boolean") note.pinned = req.pinned
    note.revision = Number(note.revision ?? 0) + 1
    note.updatedAt = NOW
    return noteReceipt(note, Number(note.revision))
  },
  note_reveal_content: () => ({
    content:
      "# Recovery instructions\n\n1. Keep the recovery kit in the safe.\n2. Contact the owner before rotating keys.\n\n```sh\nkavrix key recovery-reset\n```\n",
  }),
  note_copy_content: () => ({ copied: true }),
  note_pin: (args) => {
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(request(args)))
    if (note) {
      note.pinned = true
      note.revision = Number(note.revision ?? 0) + 1
      return noteReceipt(note, Number(note.revision))
    }
    return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
  },
  note_unpin: (args) => {
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(request(args)))
    if (note) {
      note.pinned = false
      note.revision = Number(note.revision ?? 0) + 1
      return noteReceipt(note, Number(note.revision))
    }
    return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
  },
  note_remove: (args) => {
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(request(args)))
    if (note) {
      previewArchived.add(String(note.id))
      note.revision = Number(note.revision ?? 0) + 1
      return noteReceipt(note, Number(note.revision))
    }
    return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
  },
  note_duplicate: (args) => {
    const req = request(args)
    const source = previewNotes.find((candidate) => candidate.id === noteReferenceId(req))
    if (!source) return { noteId: "note_copy", noteRevision: 0, vaultRevision: 43 }
    const copy: Request = {
      ...source,
      id: `note_preview_copy_${previewNotes.length + 1}`,
      title: text(req.title, `${String(source.title)} (copy)`),
      tags: [...(source.tags as string[])],
      tagIds: [...(source.tagIds as string[])],
      revision: 0,
      createdAt: NOW,
      updatedAt: NOW,
    }
    previewNotes.unshift(copy)
    return noteReceipt(copy, 0)
  },
  note_history_list: (args) => {
    const id = noteReferenceId(request(args))
    return { items: previewHistory[id] ?? [] }
  },
  note_history_reveal: () => ({
    content: "# Recovery instructions\n\nEarlier draft kept for preview history only.\n",
  }),
  note_history_restore: (args) => {
    const req = request(args)
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(req))
    if (!note) return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
    previewArchived.delete(String(note.id))
    note.revision = Number(note.revision ?? 0) + 1
    note.updatedAt = NOW
    return noteReceipt(note, Number(note.revision))
  },
  note_restore_archived: (args) => {
    const req = request(args)
    const note = previewNotes.find((candidate) => candidate.id === noteReferenceId(req))
    if (!note) return { noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }
    previewArchived.delete(String(note.id))
    note.revision = Number(note.revision ?? 0) + 1
    note.updatedAt = NOW
    return noteReceipt(note, Number(note.revision))
  },

  project_list: () => ({ items: [PROJECT, SECOND_PROJECT] }),
  project_get: (args) =>
    text(request(args).project) === SECOND_PROJECT.name
      ? { project: SECOND_PROJECT, environments: SECOND_ENVIRONMENTS }
      : { project: PROJECT, environments: ENVIRONMENTS },
  project_create: () => receipt({ projectId: "project_new", projectRevision: 1 }),
  project_update: () => receipt({ projectId: "project_api", projectRevision: 5 }),
  project_remove: () => ({ removed: true, projectId: "project_api", vaultRevision: 43 }),
  project_duplicate: () => receipt({ projectId: "project_copy", projectRevision: 1 }),
  project_set_default_environment: () => receipt({ projectId: "project_api", projectRevision: 5 }),
  environment_list: (args) => ({
    items: text(request(args).project) === SECOND_PROJECT.name ? SECOND_ENVIRONMENTS : ENVIRONMENTS,
  }),
  environment_get: () => ({ environment: ENVIRONMENTS[1], variables: VARIABLES, revisionHistory: [] }),
  environment_create: () => receipt({ environmentId: "env_new", environmentRevision: 1 }),
  environment_update: () => receipt({ environmentId: "env_prod", environmentRevision: 6 }),
  environment_remove: () => ({ removed: true, environmentId: "env_dev", vaultRevision: 43 }),
  environment_clone: () => receipt({ environmentId: "env_clone", environmentRevision: 1 }),
  environment_import_preview: () => ({
    valid: true,
    errors: [],
    variables: [
      { name: "DATABASE_URL", action: "update", conflict: true, sensitive: true, empty: false },
      { name: "NEW_SETTING", action: "create", conflict: false, sensitive: false, empty: false },
      { name: "EXTRA_FLAG", action: "create", conflict: false, sensitive: false, empty: false },
    ],
    total: 3,
    newCount: 2,
    existingCount: 1,
    conflictCount: 1,
  }),
  environment_import: () => ({ ...receipt(), added: 1, updated: 1, skipped: 0 }),
  environment_import_selected: (args) => {
    const selected = request(args).selected
    const names = Array.isArray(selected) ? selected : []
    const conflict = names.some((name) => name === "DATABASE_URL")
    if (conflict && request(args).conflictStrategy !== "skip" && request(args).conflictStrategy !== "replace") {
      throw { category: "conflict", code: "CONFLICT", message: "A selected variable already exists in this environment." }
    }
    const updated = names.includes("DATABASE_URL") && request(args).conflictStrategy === "replace" ? 1 : 0
    const skipped = names.includes("DATABASE_URL") ? 1 - updated : 0
    const added = names.filter((name) => name !== "DATABASE_URL").length
    return { ...receipt(), added, updated, skipped }
  },
  environment_variable_add_batch: (args) => {
    const rows = request(args).variables
    const list = Array.isArray(rows) ? rows : []
    const seen = new Set<string>()
    for (const row of list) {
      const name = typeof row?.variable === "string" ? row.variable.toLowerCase() : ""
      if (!name || seen.has(name)) {
        throw { category: "validation", code: "VALIDATION", message: "Environment variable names must be unique (case-insensitive)." }
      }
      seen.add(name)
    }
    if (list.length === 0 || list.length > 200) {
      throw { category: "validation", code: "VALIDATION", message: "Batch must contain between 1 and 200 variables." }
    }
    return { ...receipt(), added: list.length }
  },
  environment_compare: () => ({
    leftEnvironmentId: "env_prod",
    rightEnvironmentId: "env_dev",
    differences: 2,
    generatedAt: NOW,
    entries: [
      { variableName: "API_KEY", state: "changed", valueChanged: true, sensitivityChanged: false },
      { variableName: "REGION", state: "left-only", valueChanged: false, sensitivityChanged: false },
    ],
  }),
  environment_validate: () => ({
    environmentId: "env_prod",
    valid: true,
    issues: [{ variableName: "API_KEY", code: "credential-missing", message: "Referenced credential field is unavailable.", severity: "warning" }],
  }),
  environment_variable_add: () => receipt(),
  environment_variable_update: () => receipt(),
  environment_variable_remove: () => receipt(),
  analytics_credentials_dashboard: (args) => {
    const fixture = analyticsFixture(args, credentialsDashboard.range, [1, 4, 2, 7, 3, 5])
    const series = credentialSeries(fixture.heatmap.cells)
    return {
    ...credentialsDashboard,
    ...fixture,
    overview: {
      ...credentialsDashboard.overview,
      totalCredentials: 8,
      recordedReferences: series.totals.references,
      credentialsReferenced: series.totals.references > 0 ? 3 : 0,
      deniedExecutions: series.totals.denied,
      projectReferenced: series.totals.references > 0 ? 3 : 0,
      totalSecureNotes: 2,
      noRecordedUsage: 5,
      expiringSoon: 1,
      rotationOverdue: 1,
      recordedDeniedAttempts: series.totals.denied,
    },
    distribution: [
      { id: "injection", label: "Injection", count: series.totals.references },
      { id: "reveal", label: "Reveal", count: series.buckets.reduce((sum, bucket) => sum + bucket.reveals, 0) },
      { id: "copy", label: "Copy", count: series.buckets.reduce((sum, bucket) => sum + bucket.copies, 0) },
      {
        id: "reference-resolution",
        label: "Reference resolution",
        count: Math.max(
          0,
          series.totals.events -
            series.buckets.reduce((sum, bucket) => sum + bucket.reveals + bucket.copies, 0),
        ),
      },
      { id: "denied", label: "Denied", count: series.totals.denied },
    ].filter((row) => row.count > 0),
    series,
    ranking: (() => {
      const activeDays = fixture.heatmap.cells.filter((cell) => cell.count > 0)
      const lastAt = `${activeDays.at(-1)?.date ?? fixture.range.since.slice(0, 10)}T12:00:00.000Z`
      const total = series.totals.references
      const rows = [
        ["cred_router_admin", "Router admin", Math.ceil(total / 2), 2],
        ["cred_prod_db", "Production database", Math.floor(total / 3), 1],
        ["cred_cloud_key", "Cloud deploy key", Math.max(0, total - Math.ceil(total / 2) - Math.floor(total / 3)), 1],
      ] as const
      return rows
        .filter((row) => row[2] > 0)
        .map(([credentialId, name, references, projects]) => ({
          credentialId,
          name,
          templateId: credentialId === "cred_prod_db" ? "database" : "api-key",
          references,
          projects,
          lastRecordedAt: lastAt,
        }))
    })(),
    recent: (() => {
      const activeDays = fixture.heatmap.cells.filter((cell) => cell.count > 0)
      const day = activeDays.at(-1)?.date ?? fixture.range.since.slice(0, 10)
      return [
        {
          timestamp: `${day}T12:04:00.000Z`,
          credentialId: "cred_router_admin",
          credentialName: "Router admin",
          operation: "copy",
          source: "dashboard",
          result: "recorded",
        },
        {
          timestamp: `${day}T12:02:00.000Z`,
          credentialId: "cred_prod_db",
          credentialName: "Production database",
          operation: "injection",
          source: "API service / production",
          result: "delivered",
        },
        {
          timestamp: `${day}T11:58:00.000Z`,
          credentialId: "cred_cloud_key",
          credentialName: "Cloud deploy key",
          operation: "reference-resolution",
          source: "API service / production",
          result: "resolved",
        },
      ]
    })(),
    health: [
      { credentialId: "cred_router_admin", name: "Router admin", kind: "expired", detail: "Expired 2026-12-01." },
      { credentialId: "cred_prod_db", name: "Production database", kind: "rotation-due", detail: "Rotation due." },
      { credentialId: "cred_cloud_key", name: "Cloud deploy key", kind: "never-referenced", detail: "Never referenced." },
    ],
    }
  },
  analytics_projects_dashboard: (args) => {
    const fixture = analyticsFixture(args, projectsDashboard.range, [1, 0, 1, 1, 0, 1])
    const series = projectSeries(fixture.heatmap.cells)
    return {
      ...projectsDashboard,
      ...fixture,
      series,
      overview: {
        ...projectsDashboard.overview,
        executions: series.totals.executions,
        deliveries: series.totals.deliveries,
        denied: series.totals.denied,
        references: series.totals.references,
        successfulExecutions: Math.max(0, series.totals.executions - 1),
        failedExecutions: series.totals.executions > 0 ? 1 : 0,
        finishedExecutions: series.totals.executions,
        linkedCredentials: 3,
        recordedAgentIdentities: 0,
        unattributedExecutions: series.totals.executions,
      },
    }
  },

  usage_list: (args) => {
    const req = request(args)
    if (req.executions === true) return { items: EXECUTIONS }
    return { items: USAGE_EVENTS }
  },
  usage_stats: () => ({
    totalEvents: 2,
    totalExecutions: 2,
    byProject: [["API service", 2]],
    byEnvironment: [["production", 1], ["development", 1]],
    byCredential: [],
    byStatus: [["succeeded", 1], ["failed", 1]],
    firstEventAt: "2026-12-04T08:40:00Z",
    lastEventAt: "2026-12-05T10:15:00Z",
  }),
  usage_get_execution: (args) => executionDetails(text(request(args).executionId, "exec_1")),
  usage_trace: (args) => executionDetails(text(request(args).executionId, "exec_1")),
  execution_run: () => ({
    executionId: "exec_new",
    status: "succeeded",
    exitCode: 0,
    durationMs: 1200,
    stdout: "Preview execution completed.\n",
    stderr: "",
  }),
  execution_preview: (args) => {
    const req = request(args)
    const saved = typeof req.runConfigurationId === "string"
      ? previewFindRunConfiguration(req.runConfigurationId)
      : undefined
    const environments = Array.isArray(req.environments) && req.environments.length > 0
      ? req.environments.map(String)
      : saved && Array.isArray(saved.environments) ? saved.environments.map(String) : ["production"]
    const workingDirectory = typeof req.workingDirectory === "string" && req.workingDirectory
      ? req.workingDirectory
      : "apps/api"
    return {
      vaultId: VAULT,
      projectId: "project_api",
      projectName: "API service",
      environmentIds: environments.map((name) => (name === "production" ? "env_prod" : "env_dev")),
      environmentNames: environments,
      environmentRevisions: environments.map(() => 5),
      executable: text(req.executable, "npm"),
      resolvedExecutable: "/Users/preview/.local/bin/npm",
      arguments: Array.isArray(req.arguments) ? req.arguments.map(String) : [],
      workingDirectory: workingDirectory.startsWith("/") || /^[A-Za-z]:[\\/]/.test(workingDirectory)
        ? workingDirectory
        : `/Users/preview/projects/api/${workingDirectory.replace(/^\/+/, "")}`,
      workingDirectorySource: typeof req.workingDirectory === "string" && req.workingDirectory
        ? "oneTime"
        : saved ? "runConfiguration" : "project",
      authorizedVariableCount: 3,
      deliveredVariableCount: 0,
      overriddenVariableCount: 0,
      conflictStrategy: text(req.conflictStrategy, "reject"),
      runConfigurationId: saved ? String(saved.id) : null,
      runConfigurationName: saved ? String(saved.name) : null,
      sourceKinds: [["direct", 2], ["credentialReference", 1]],
      sensitiveVariableCount: 2,
      credentialReferenceCount: 1,
    }
  },
  run_configuration_list: () => ({
    items: PREVIEW_RUN_CONFIGURATIONS,
    total: PREVIEW_RUN_CONFIGURATIONS.length,
  }),
  run_configuration_create: (args) => {
    const req = request(args)
    const row = previewRunConfigurationFromRequest(req)
    if (row.isDefault === true) {
      for (const other of PREVIEW_RUN_CONFIGURATIONS) other.isDefault = false
    }
    PREVIEW_RUN_CONFIGURATIONS.push(row)
    return previewRunConfigurationReceipt(row)
  },
  run_configuration_update: (args) => {
    const req = request(args)
    const row = previewFindRunConfiguration(text(req.runConfiguration)) ?? PREVIEW_RUN_CONFIGURATIONS[0]
    previewRunConfigurationFromRequest(req, row)
    row.revision = Number(row.revision ?? 0) + 1
    if (row.isDefault === true) {
      for (const other of PREVIEW_RUN_CONFIGURATIONS) {
        if (other !== row) other.isDefault = false
      }
    }
    return previewRunConfigurationReceipt(row)
  },
  run_configuration_duplicate: (args) => {
    const req = request(args)
    const source = previewFindRunConfiguration(text(req.runConfiguration)) ?? PREVIEW_RUN_CONFIGURATIONS[0]
    const row = previewRunConfigurationFromRequest(
      { ...source, name: text(req.name, "Copy"), isDefault: false },
    )
    PREVIEW_RUN_CONFIGURATIONS.push(row)
    return previewRunConfigurationReceipt(row)
  },
  run_configuration_remove: (args) => {
    const req = request(args)
    const row = previewFindRunConfiguration(text(req.runConfiguration)) ?? PREVIEW_RUN_CONFIGURATIONS[0]
    const index = PREVIEW_RUN_CONFIGURATIONS.indexOf(row)
    if (index >= 0) PREVIEW_RUN_CONFIGURATIONS.splice(index, 1)
    if (row.isDefault === true && PREVIEW_RUN_CONFIGURATIONS[0]) {
      PREVIEW_RUN_CONFIGURATIONS[0].isDefault = true
      PREVIEW_RUN_CONFIGURATIONS[0].revision = Number(PREVIEW_RUN_CONFIGURATIONS[0].revision ?? 0) + 1
    }
    return previewRunConfigurationReceipt(row)
  },
  project_root_get: () => ({ projectId: "project_api", path: previewProjectRoot }),
  project_root_set: (args) => {
    previewProjectRoot = text(request(args).path) || previewProjectRoot
    return { projectId: "project_api", path: previewProjectRoot }
  },
  project_root_clear: () => {
    previewProjectRoot = null
    return { projectId: "project_api", path: null }
  },
  project_pick_directory: () => ({ path: "/Users/preview/projects/api" }),

  profile_list: () => [PROFILE_SUMMARY],
  database_status: () => DATABASE_STATUS,
  database_ping: () => ({ ok: true, transactionCapable: true, detail: "Preview datastore reachable." }),
  profile_use: () => PROFILE_SUMMARY,
  profile_remove: () => null,
  vault_admin_list: () => VAULT_METADATA,
  vault_admin_create: () => null,
  vault_admin_use: () => null,
  vault_admin_rename: () => null,
  vault_admin_remove: () => null,

  security_status: () => SECURITY_STATUS,
  security_inspect: () => ({
    status: SECURITY_STATUS,
    vaultIsolation: "Each vault is encrypted with independent keys.",
    keyHierarchy: "Owner key → vault key → group key → item key.",
    inspectionAuthenticated: true,
  }),
  security_verify: () => ({
    key: {
      profileId: PROFILE_ID,
      databaseId: DATABASE,
      keySlotId: "slot_preview",
      formatVersion: 2,
      fileValidated: true,
      passphraseAuthenticated: true,
      bindingVerified: true,
      databaseAccessVerified: true,
      catalogVerified: true,
      vaultCount: 1,
      vaultsVerified: true,
      anchorVerified: true,
      databaseRevision: 12,
    },
    revisionAnchorVerified: true,
    catalogVerified: true,
    vaultsVerified: true,
    result: "verified",
  }),
  security_crypto_information: () => CRYPTO,
  security_integrity_status: () => ({
    integrityVerification: "verified",
    keyFile: KEY_STATUS.keyFile,
    armorValid: true,
    databaseBindingMatchesProfile: true,
    anchorFile: KEY_STATUS.anchorFile,
    anchorExists: true,
    anchorProtected: true,
    warnings: [],
  }),
  key_status: () => KEY_STATUS,
  key_verify: () => ({
    profileId: PROFILE_ID,
    databaseId: DATABASE,
    keySlotId: "slot_preview",
    formatVersion: 2,
    fileValidated: true,
    passphraseAuthenticated: true,
    bindingVerified: true,
    databaseAccessVerified: true,
    catalogVerified: true,
    vaultCount: 1,
    vaultsVerified: true,
    anchorVerified: true,
    databaseRevision: 12,
  }),
  key_change_passphrase: () => ({
    profileId: PROFILE_ID,
    databaseId: DATABASE,
    keySlotId: "slot_preview",
    keyFile: KEY_STATUS.keyFile,
    formatVersion: 2,
    verified: true,
    semantics: "passphrase-rotated",
  }),
  key_copy_protected: () => ({
    profileId: PROFILE_ID,
    databaseId: DATABASE,
    keySlotId: "slot_preview",
    keyFile: KEY_STATUS.keyFile,
    formatVersion: 2,
    verified: true,
    semantics: "protected-copy",
  }),
  key_create_share: () => ({
    profileId: PROFILE_ID,
    databaseId: DATABASE,
    keySlotId: "slot_preview",
    keyFile: KEY_STATUS.keyFile,
    formatVersion: 2,
    verified: true,
    semantics: "share-created",
  }),
  key_recovery_reset: () => ({
    profileId: PROFILE_ID,
    databaseId: DATABASE,
    keySlotId: "slot_preview",
    keyFile: KEY_STATUS.keyFile,
    formatVersion: 2,
    verified: true,
    semantics: "recovery-reset",
  }),
}

function executionDetails(executionId: string): Request {
  const summary = EXECUTIONS.find((item) => item.id === executionId) ?? EXECUTIONS[0]
  return {
    execution: {
      ...summary,
      correlationId: "corr_preview_1",
      startedAt: summary.requestedAt,
      profileId: PROFILE_ID,
      requestSource: "desktop",
      arguments: ["run", "build"],
      workingDirectory: "/Users/preview/projects/api",
      environmentIds: ["env_prod"],
      environmentRevisions: [5],
      credentialReferences: [{ credentialId: "cred_prod_db", credentialRevision: 7, fieldKey: "url" }],
      authorizedVariableCount: 3,
      deliveredVariableCount: 3,
      cleanupOutcome: "clean",
      processId: 4242,
      runnerProcessId: 4241,
    },
    timeline: USAGE_EVENTS.filter((event) => event.executionId === summary.id),
    output: { stdout: "Preview output\n", stderr: "", truncated: false },
  }
}

/* ------------------------------------------------------------------ */
/* Install                                                            */
/* ------------------------------------------------------------------ */

export function installMockIpc(): void {
  const target = window as unknown as Record<string, unknown>
  target.isTauri = true
  target.__TAURI_INTERNALS__ = {
    invoke: async (command: string, args?: Args) => {
      const handler = handlers[command]
      if (!handler) {
        throw {
          category: "unsupported",
          code: "PREVIEW_UNIMPLEMENTED",
          message: `The web preview does not implement ${command} yet.`,
        }
      }
      // Simulate a short IPC round trip so loading states are visible.
      await new Promise((resolve) => setTimeout(resolve, 40))
      return handler(args)
    },
  }
}
