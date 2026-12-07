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
/* Templates                                                          */
/* ------------------------------------------------------------------ */

const TEMPLATE_ROWS: Array<[string, string, string, string]> = [
  ["generic-secret", "Generic secret", "A single sensitive secret with optional notes.", "secret"],
  ["api-key", "API key", "A service API key and its operational metadata.", "secret"],
  ["access-token", "Access token", "An OAuth or service access token.", "secret"],
  ["login", "Login", "Username/password login material with optional URL and TOTP seed.", "identity"],
  ["database", "Database", "Database host, account, password, and optional connection URI.", "database"],
  ["connection-string", "Connection string", "A connection URI with optional account material.", "database"],
  ["environment-variables", "Environment variables", "A named environment-variable map.", "application"],
  ["oauth-credentials", "OAuth credentials", "OAuth client identifier, client secret, and token material.", "identity"],
  ["cloud-credentials", "Cloud credentials", "Cloud access-key material and region metadata.", "cloud"],
  ["ssh-credentials", "SSH credentials", "SSH host, username, and key material.", "identity"],
  ["certificate", "Certificate", "Certificate material with optional private key and chain.", "certificate"],
  ["totp-secret", "TOTP secret", "Time-based one-time-password seed and account metadata.", "identity"],
  ["recovery-codes", "Recovery codes", "One or more account recovery codes.", "recovery"],
  ["json-credential", "JSON credential", "A structured JSON credential document.", "secret"],
  ["secure-text", "Secure text", "A sensitive multiline text secret.", "secret"],
  ["custom", "Custom credential", "A credential composed entirely of inline custom fields.", "custom"],
]

const TEMPLATE_METADATA = TEMPLATE_ROWS.map(([id, displayName, description, category]) => ({
  id,
  displayName,
  description,
  category,
  schemaVersion: 1,
  requiredFields: ["primary"],
  optionalFields: ["notes"],
  customFieldsAllowed: true,
}))

function templateField(key: string, label: string, sortOrder: number, sensitive: boolean): Request {
  return {
    key,
    label,
    description: `${label} supplied by the template.`,
    fieldType: sensitive ? "secret" : "text",
    required: sortOrder === 0,
    sensitive,
    repeatable: false,
    copyable: true,
    copyPolicy: sensitive ? "confirm" : "allowed",
    revealPolicy: sensitive ? "confirm" : "never",
    sortOrder,
    validation: { allowedSchemes: [] },
  }
}

function templateDetail(templateId: string): Request {
  const meta = TEMPLATE_METADATA.find((item) => item.id === templateId) ?? TEMPLATE_METADATA[0]
  return {
    id: meta.id,
    displayName: meta.displayName,
    description: meta.description,
    category: meta.category,
    schemaVersion: 1,
    customFieldsAllowed: true,
    fields: [
      templateField("primary", "Primary value", 0, true),
      templateField("label", "Label", 1, false),
      templateField("notes", "Notes", 2, false),
    ],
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

const TAGS = [
  { id: "tag_home", name: "home", normalizedName: "home", usageCount: 1, noteUsageCount: 0 },
  { id: "tag_network", name: "network", normalizedName: "network", usageCount: 1, noteUsageCount: 0, color: "#22c55e" },
  { id: "tag_prod", name: "production", normalizedName: "production", usageCount: 1, noteUsageCount: 0 },
  { id: "tag_cloud", name: "cloud", normalizedName: "cloud", usageCount: 1, noteUsageCount: 0 },
].map((tag) => ({ ...tag, revision: 1, createdAt: NOW, updatedAt: NOW }))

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
    format: "text",
    sensitivity: "normal",
    tags: [],
    tagIds: [],
    pinned: false,
    revision: 1,
    createdAt: NOW,
    updatedAt: "2026-11-20T13:00:00Z",
  },
]

/* ------------------------------------------------------------------ */
/* Projects / usage                                                   */
/* ------------------------------------------------------------------ */

const PROJECT = {
  id: "project_api",
  vaultId: VAULT,
  name: "API service",
  description: "Backend service environments.",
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
    variableCount: 3,
    sensitiveCount: 2,
    revision: 5,
    createdAt: NOW,
    updatedAt: NOW,
    isDefault: true,
  },
]

const VARIABLES = [
  {
    id: "var_db_url",
    name: "DATABASE_URL",
    sourceKind: "credential",
    credentialId: "cred_prod_db",
    fieldKey: "url",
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
    sourceKind: "inline",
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
    sourceKind: "inline",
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
  },
]

const USAGE_EVENTS = EXECUTIONS.map((execution, index) => ({
  id: `event_${index + 1}`,
  executionId: execution.id,
  sequence: index + 1,
  eventType: "execution",
  resourceType: "execution",
  resourceId: execution.id,
  projectId: execution.projectId,
  environmentId: ENVIRONMENTS[index].id,
  vaultId: VAULT,
  profileId: PROFILE_ID,
  status: execution.status,
  timestamp: execution.requestedAt,
}))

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
  onboarding_status: () => ({ state: "configured", canInitialize: false, profileId: PROFILE_ID }),

  credential_status: () => ({ locked: false, profileId: PROFILE_ID, databaseId: DATABASE, vaultId: VAULT }),
  credential_lock: () => null,
  credential_unlock: () => ({ locked: false, profileId: PROFILE_ID, databaseId: DATABASE, vaultId: VAULT }),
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

  template_list: () => ({ templates: TEMPLATE_METADATA }),
  template_get: (args) => templateDetail(text(request(args).templateId, "environment-variables")),
  template_validate: (args) => ({ templateId: text(request(args).templateId, "login"), valid: true, issues: [] }),
  template_create: () => null,
  template_update: () => null,
  template_remove: () => null,

  folder_tree: () => ({ items: FOLDERS.map((item) => ({ folder: item, children: [] })) }),
  folder_list: () => ({ items: FOLDERS }),
  folder_get: () => FOLDERS[0],
  folder_create: () => ({ folderId: "folder_new", folderRevision: 1, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 0, affectedNotes: 0 }),
  folder_update: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 0, affectedNotes: 0 }),
  folder_move: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 1, affectedNotes: 0 }),
  folder_remove: () => ({ folderId: "folder_home", folderRevision: 2, vaultRevision: 43, affectedFolders: 1, affectedCredentials: 1, affectedNotes: 0 }),
  tag_list: () => ({ items: TAGS }),
  tag_get: () => TAGS[0],
  tag_create: () => ({ tagId: "tag_new", tagRevision: 1, vaultRevision: 43, affectedCredentials: 0, affectedNotes: 0 }),
  tag_update: (args) => {
    const req = request(args)
    const reference = typeof req.reference === "string" ? req.reference : text((req.reference ?? {}) as Request, "tag_home")
    const tag = TAGS.find((item) => item.id === reference || item.name === reference) ?? TAGS[0]
    if (typeof req.color === "string") Object.assign(tag, { color: req.color })
    if (req.clearColor === true) delete (tag as Request).color
    if (typeof req.name === "string" && req.name.trim()) {
      tag.name = req.name.trim()
      tag.normalizedName = req.name.trim().toLowerCase()
    }
    tag.revision += 1
    tag.updatedAt = NOW
    return { tagId: tag.id, tagRevision: tag.revision, vaultRevision: 43, affectedCredentials: tag.usageCount, affectedNotes: tag.noteUsageCount }
  },
  tag_assign: () => ({ tagId: "tag_home", tagRevision: 2, vaultRevision: 43, affectedCredentials: 1, affectedNotes: 0 }),
  tag_unassign: () => ({ tagId: "tag_home", tagRevision: 2, vaultRevision: 43, affectedCredentials: 1, affectedNotes: 0 }),
  tag_merge: () => ({ tagId: "tag_home", tagRevision: 2, vaultRevision: 43, affectedCredentials: 2, affectedNotes: 1 }),
  tag_remove: () => ({ tagId: "tag_home", tagRevision: 2, vaultRevision: 43, affectedCredentials: 1, affectedNotes: 0 }),
  credential_move: () => ({ credentialIds: ["cred_router_admin"], vaultRevision: 43 }),
  credential_bulk_move: () => ({ credentialIds: ["cred_router_admin"], vaultRevision: 43 }),

  note_list: () => ({ items: NOTES }),
  note_list_for_credential: () => ({ items: [] }),
  note_get_metadata: (args) => {
    const req = request(args)
    const reference = (req.reference ?? {}) as Request
    return NOTES.find((note) => note.id === reference.id) ?? NOTES[0]
  },
  note_create: () => ({ noteId: "note_new", noteRevision: 1, vaultRevision: 43 }),
  note_update: () => ({ noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }),
  note_reveal_content: () => ({
    content:
      "# Recovery instructions\n\n1. Keep the recovery kit in the safe.\n2. Contact the owner before rotating keys.\n\n```sh\nkavrix key recovery-reset\n```\n",
  }),
  note_copy_content: () => ({ copied: true }),
  note_pin: () => ({ noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }),
  note_unpin: () => ({ noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }),
  note_remove: () => ({ noteId: "note_recovery", noteRevision: 3, vaultRevision: 43 }),

  project_list: () => ({ items: [PROJECT] }),
  project_get: () => ({ project: PROJECT, environments: ENVIRONMENTS }),
  project_create: () => receipt({ projectId: "project_new", projectRevision: 1 }),
  project_update: () => receipt({ projectId: "project_api", projectRevision: 5 }),
  project_remove: () => ({ removed: true, projectId: "project_api", vaultRevision: 43 }),
  project_duplicate: () => receipt({ projectId: "project_copy", projectRevision: 1 }),
  project_set_default_environment: () => receipt({ projectId: "project_api", projectRevision: 5 }),
  environment_list: () => ({ items: ENVIRONMENTS }),
  environment_get: () => ({ environment: ENVIRONMENTS[1], variables: VARIABLES, revisionHistory: [] }),
  environment_create: () => receipt({ environmentId: "env_new", environmentRevision: 1 }),
  environment_update: () => receipt({ environmentId: "env_prod", environmentRevision: 6 }),
  environment_remove: () => ({ removed: true, environmentId: "env_dev", vaultRevision: 43 }),
  environment_clone: () => receipt({ environmentId: "env_clone", environmentRevision: 1 }),
  environment_import_preview: () => ({
    valid: true,
    errors: [],
    variables: [
      { name: "DATABASE_URL", action: "update", conflict: true, sensitive: true },
      { name: "NEW_SETTING", action: "create", conflict: false, sensitive: false },
    ],
    total: 2,
    newCount: 1,
    existingCount: 1,
    conflictCount: 1,
  }),
  environment_import: () => ({ ...receipt(), added: 1, updated: 1, skipped: 0 }),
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
