/**
 * Pure generator for paste-ready coding-agent instructions for one Kavrix
 * project environment.
 *
 * Security contract:
 * - The input carries metadata ONLY (project/environment names and
 *   descriptions, optional profile/vault labels, variable NAMES). Variable
 *   values, credential ids, field keys, and tokens are structurally absent,
 *   so the generated prompt cannot leak a secret.
 * - Project names, environment names, and descriptions are untrusted data:
 *   they are neutralized (single-line, control-stripped, markdown inert,
 *   length-capped) before interpolation, so metadata cannot inject new
 *   instructions into the prompt.
 * - Every command taught here is verified against the actual CLI surface
 *   (kavrix.exe --help output of the release binary). Nothing is invented.
 */

import { quoteArgument } from "./command-line"

export type AgentInstructionsFormat = "conversation" | "agents-md" | "claude-md"

export interface AgentRunConfigurationRef {
  /** Configuration name (metadata only; the engine resolves id-or-name). */
  name: string
  isDefault?: boolean
}

export interface AgentInstructionsInput {
  projectName: string
  environmentName: string
  projectDescription?: string | null
  environmentDescription?: string | null
  /** Non-secret labels from the resolved profile, when the caller has them. */
  profileLabel?: string | null
  vaultLabel?: string | null
  /**
   * Variable NAMES only (never values), included only when the user opts in.
   * Must already be validated names; they are re-checked and deduped here.
   */
  variableNames?: readonly string[]
  /**
   * Portable relative working-directory segments stored in the vault
   * (never absolute machine paths, never values). Included when supplied.
   */
  projectWorkingDirectorySegment?: string | null
  environmentWorkingDirectorySegment?: string | null
  /**
   * Saved run configuration NAMES for this project (metadata only; no
   * executable, arguments, or ids). Included when supplied.
   */
  runConfigurations?: readonly AgentRunConfigurationRef[] | null
}

const MAX_LABEL = 120
const MAX_DESCRIPTION = 300

/** Untrusted single-line label: controls, newlines, and markdown syntax neutralized. */
export function sanitizePromptLabel(value: string, maxLength = MAX_LABEL): string {
  let cleaned = ""
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0
    // Strip C0/C1 controls and DEL (includes \r, \n, ESC/ANSI sequences).
    if (code < 32 || (code >= 127 && code <= 159)) continue
    // Keep markdown/code structure inert: a label can never open a fence,
    // heading, list, link, or emphasis inside the generated prompt.
    if ("`#*_~[]|<>{}".includes(character)) continue
    cleaned += character
  }
  return cleaned.trim().slice(0, maxLength)
}

/**
 * Untrusted prose: kept readable, but forced onto safe single lines with
 * markdown structure neutralized (no fences, headings, lists, links, or
 * emphasis can be smuggled in through a description).
 */
export function sanitizePromptDescription(value: string, maxLength = MAX_DESCRIPTION): string {
  let cleaned = ""
  let previousWasSpace = false
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0
    if (code < 32 || (code >= 127 && code <= 159)) {
      if (!previousWasSpace && cleaned.length > 0) {
        cleaned += " "
        previousWasSpace = true
      }
      continue
    }
    // Markdown structure characters are dropped so the description stays
    // inert prose inside a list item.
    if ("`#*_~[]<>|".includes(character)) continue
    cleaned += character
    previousWasSpace = character === " "
  }
  // Leading list markers would turn the description into nested bullets.
  return cleaned.trim().replace(/^[-+•]\s*/, "").slice(0, maxLength)
}

/**
 * Display-safe command argument: control characters (including newlines)
 * fold to spaces so an argument can never break onto its own line inside a
 * command block, and backticks are dropped (they are markdown-active and
 * `quoteArgument` otherwise allows them). Then POSIX-quote for shells.
 */
function displayArgument(value: string): string {
  let folded = ""
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0
    if (code < 32 || (code >= 127 && code <= 159)) {
      folded += " "
    } else if (character !== "`") {
      folded += character
    }
  }
  return quoteArgument(folded.trim().replace(/\s+/g, " ") || value)
}

/** Variable names are engine-validated identifiers; re-check defensively. */
function validVariableNames(names: readonly string[] | undefined): string[] {
  if (!names) return []
  const seen = new Set<string>()
  const accepted: string[] = []
  for (const name of names) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || name.length > 256) continue
    const key = name.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    accepted.push(name)
  }
  return accepted
}

interface PromptContext {
  project: string
  environment: string
  projectDescription: string
  environmentDescription: string
  profileLabel: string
  vaultLabel: string
  variableNames: string[]
  projectSegment: string
  environmentSegment: string
  runConfigurations: Array<{ name: string; isDefault: boolean }>
  projectArg: string
  environmentArg: string
}

/** Run-configuration names are engine-validated labels; re-check defensively. */
function validRunConfigurations(
  refs: readonly AgentRunConfigurationRef[] | null | undefined,
): Array<{ name: string; isDefault: boolean }> {
  if (!refs) return []
  const seen = new Set<string>()
  const accepted: Array<{ name: string; isDefault: boolean }> = []
  for (const ref of refs) {
    if (accepted.length >= 16) break
    const name = sanitizePromptLabel(ref.name, 128)
    if (!name) continue
    const key = name.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    accepted.push({ name, isDefault: ref.isDefault === true })
  }
  return accepted
}

function buildContext(input: AgentInstructionsInput): PromptContext {
  return {
    project: sanitizePromptLabel(input.projectName) || "this project",
    environment: sanitizePromptLabel(input.environmentName) || "this environment",
    projectDescription: input.projectDescription
      ? sanitizePromptDescription(input.projectDescription)
      : "",
    environmentDescription: input.environmentDescription
      ? sanitizePromptDescription(input.environmentDescription)
      : "",
    profileLabel: input.profileLabel ? sanitizePromptLabel(input.profileLabel) : "",
    vaultLabel: input.vaultLabel ? sanitizePromptLabel(input.vaultLabel) : "",
    variableNames: validVariableNames(input.variableNames),
    projectSegment: input.projectWorkingDirectorySegment
      ? sanitizePromptLabel(input.projectWorkingDirectorySegment, 512)
      : "",
    environmentSegment: input.environmentWorkingDirectorySegment
      ? sanitizePromptLabel(input.environmentWorkingDirectorySegment, 512)
      : "",
    runConfigurations: validRunConfigurations(input.runConfigurations),
    projectArg: displayArgument(input.projectName),
    environmentArg: displayArgument(input.environmentName),
  }
}

/** The canonical managed-execution command for this environment (placeholder argv). */
export function agentExecutionCommand(input: {
  projectName: string
  environmentName: string
}): string {
  return `kavrix run --project ${displayArgument(input.projectName)} --environment ${displayArgument(input.environmentName)} -- <executable> [args...]`
}

function configurationLines(context: PromptContext): string[] {
  const lines = [
    `- Project: "${context.project}"`,
    `- Environment: "${context.environment}"`,
  ]
  if (context.projectDescription) lines.push(`- Project description: ${context.projectDescription}`)
  if (context.environmentDescription) {
    lines.push(`- Environment description: ${context.environmentDescription}`)
  }
  if (context.profileLabel) lines.push(`- Datastore profile: "${context.profileLabel}"`)
  if (context.vaultLabel) lines.push(`- Vault: "${context.vaultLabel}"`)
  if (context.projectSegment) {
    lines.push(`- Project working directory segment: "${context.projectSegment}"`)
  }
  if (context.environmentSegment) {
    lines.push(`- Environment working directory segment: "${context.environmentSegment}"`)
  }
  if (context.runConfigurations.length > 0) {
    const names = context.runConfigurations
      .map((item) => `"${item.name}"${item.isDefault ? " (default)" : ""}`)
      .join(", ")
    lines.push(`- Saved run configurations: ${names}`)
  }
  return lines
}

function availabilityCommands(context: PromptContext): string[] {
  return [
    "kavrix --version",
    "kavrix status",
    "kavrix auth status",
    "kavrix doctor health --json",
    `kavrix project show ${context.projectArg} --json`,
    `kavrix env list ${context.projectArg} --json`,
    `kavrix env show ${context.projectArg} ${context.environmentArg} --variables --json`,
  ]
}

function executionCommands(context: PromptContext): string[] {
  return [
    `kavrix run --project ${context.projectArg} --environment ${context.environmentArg} -- <executable> [args...]`,
    `kavrix run --project ${context.projectArg} --environment ${context.environmentArg} --dry-run -- <executable> [args...]`,
    `kavrix env validate ${context.projectArg} ${context.environmentArg} --strict --json`,
  ]
}

const INSPECTION_COMMANDS = [
  "kavrix project list --json",
  "kavrix env compare <project> <left-environment> <right-environment> --json",
  "kavrix usage list --executions --project-id <id> --environment-id <id> --limit 20 --json",
  "kavrix usage show <execution-id> --json",
]

const EXECUTION_RULES = [
  "Whenever a command needs environment variables (application, dev server, tests, migrations, scripts), run it through Kavrix managed execution so values are injected into the child process environment only. Never run the bare command and export variables yourself.",
  "Do not extract, print, copy, or re-derive secret values merely to execute a command. Execution is the only sanctioned path to the values.",
  "Run one command at a time under Kavrix. Do not chain shell operators; `kavrix run` executes an exact argv array without a shell.",
  "Use `-- <executable> [args...]` exactly: everything after `--` is the child command. Never put secret values in its arguments, in argv, or in any command you type.",
  "If a run is denied or asks for confirmation, stop and report the reason to the user. The standard commands intentionally omit `--confirm`; never add it yourself merely to silence a policy. Only the user may decide to confirm a reveal, and then the user should run or explicitly approve that confirmation. Never retry with weaker flags or bypass a denial.",
  "Replace the placeholder executable and arguments with the real command the task needs (for example a dev server, test runner, or migration). Keep the Kavrix prefix unchanged.",
]

const SECURITY_RULES = [
  "Never request plaintext credentials unnecessarily, and never ask the user to paste secret values into this conversation.",
  "Never print, echo, log, or quote secret values — including values that may appear in error messages, tool output, or stack traces.",
  "Never inspect, decrypt, or read Kavrix storage files, key files, or database records directly. All access goes through the `kavrix` CLI.",
  "Never generate, write, or update a plaintext `.env` file from stored secrets. Kavrix injection replaces `.env` files; do not recreate them.",
  "Never commit secrets to source control, and never write secrets into source files, agent memory, logs, notes, or context/instruction files (including AGENTS.md or CLAUDE.md).",
  "Never bypass Kavrix policies, confirmations, reveal restrictions, or grant requirements. If Kavrix denies an action, report the exact reason and request the appropriate user action (for example unlocking the vault or confirming in Kavrix).",
  "Variable names alone are not secrets, but treat every value as secret: do not guess, infer, or reconstruct values from names, descriptions, or error output.",
  "Credential references resolve at run time inside Kavrix under the field's reveal policy. If a reference is unresolved or policy-blocked, report the validation issue instead of working around it.",
]

function troubleshootingLines(context: PromptContext): string[] {
  return [
    `- \`kavrix\` is not found: Kavrix is not installed or not on PATH. Tell the user to install Kavrix and re-check with \`kavrix --version\`. Do not invent an installer URL or download unverified binaries.`,
    `- Vault is locked or authentication fails: run \`kavrix auth status\` and \`kavrix doctor health --json\`. Ask the user to unlock the vault in Kavrix (or run \`kavrix auth verify\`); never ask for the passphrase in chat.`,
    `- Unknown project or environment: run \`kavrix project list --json\` and \`kavrix env list ${context.projectArg} --json\` to confirm the exact names, then retry. Names must match exactly.`,
    `- Missing variables or unresolved credential references: run \`kavrix env validate ${context.projectArg} ${context.environmentArg} --strict --json\` and report the listed issues. Fix definitions in Kavrix; do not substitute values yourself.`,
    `- Execution denied or confirmation required: report Kavrix's reason verbatim (without values), explain what user action unblocks it, and wait. Denials are policy working as intended.`,
    `- Duplicate variable across environments: by default \`kavrix run\` refuses to start when two selected environments define the same name. With user approval, \`--on-conflict lastWins\` instead delivers the later environment's definition (values are never compared). Otherwise run a single \`--environment\`, or ask the user to rename one variable.`,
    `- Child exits with missing-config errors: the child received only the resolved Kavrix variables plus a minimal system baseline. Check which names this environment provides with \`kavrix env show ${context.projectArg} ${context.environmentArg} --variables --json\`.`,
  ]
}

/**
 * Optional working-directory precedence + saved run configurations. Shown
 * only when the caller supplied segments or configuration names; teaches
 * only verified CLI (`project root show`, `run-config list`,
 * `run --run-config`, `--on-conflict`, `--working-directory`).
 */
function workingDirectorySectionLines(context: PromptContext, fenced: boolean): string[] {
  const hasSegments = Boolean(context.projectSegment || context.environmentSegment)
  if (!hasSegments && context.runConfigurations.length === 0) return []
  const lines: string[] = ["## Working directory and saved runs", ""]
  if (hasSegments) {
    lines.push(
      "Kavrix resolves the child process working directory by precedence: an explicit one-time `--working-directory <absolute path>` first, then the chosen run configuration's segment, then the first selected environment that sets one, then the project's segment or root. It never silently uses the Kavrix process directory.",
      "",
      `Check this machine's project directory mapping with \`kavrix project root show ${context.projectArg}\`. Stored segments are relative and portable; the absolute root mapping stays on this machine and is never inside the shared vault. If a run reports a missing directory, ask the user to set the mapping in Kavrix — do not guess paths.`,
      "",
    )
  }
  if (context.runConfigurations.length > 0) {
    const commands = [
      `kavrix run-config list ${context.projectArg} --json`,
      ...context.runConfigurations.map(
        (item) =>
          `kavrix run --project ${context.projectArg} --run-config ${displayArgument(item.name)}`,
      ),
      ...context.runConfigurations.map(
        (item) =>
          `kavrix run --project ${context.projectArg} --run-config ${displayArgument(item.name)} --dry-run`,
      ),
    ]
    if (fenced) {
      lines.push(...commandGroup("", commands))
    } else {
      lines.push(...commands.map((command) => `- \`${command}\``))
    }
    lines.push(
      "",
      "A saved run configuration is authoritative: the engine runs its stored executable, arguments, and environments exactly as saved. Preview with `--dry-run` first. Never append secret values to a run-configuration command; values are injected at run time.",
      "",
    )
  }
  return lines
}

function variableSectionLines(context: PromptContext): string[] {
  if (context.variableNames.length === 0) {
    return [
      `- This prompt intentionally does not list variable names. Inspect them without values: \`kavrix env show ${context.projectArg} ${context.environmentArg} --variables --json\`.`,
    ]
  }
  return [
    "- The following variable NAMES are defined in this environment (names only — no values):",
    ...context.variableNames.map((name) => `  - ${name}`),
  ]
}

function commandGroup(title: string, commands: string[]): string[] {
  return [title, "", "```sh", ...commands, "```"]
}

/**
 * Invariant guard: the finished prompt must contain balanced code fences
 * contributed only by the template. Metadata is pre-sanitized, so a stray
 * fence means a template bug — fail loudly in development instead of
 * emitting a corrupted prompt.
 */
function assertBalancedFences(prompt: string): string {
  const fences = prompt.match(/^```/gm)?.length ?? 0
  if (fences % 2 !== 0) {
    throw new Error("Agent instructions prompt has unbalanced code fences.")
  }
  return prompt
}

function renderConversation(context: PromptContext): string {
  const lines: string[] = [
    `You are working in the project "${context.project}" using Kavrix-managed environment "${context.environment}". Kavrix is a local secrets firewall: it stores encrypted environment variables and injects them into commands at run time, so secrets never need to exist in files, shell history, or this conversation. Follow these instructions for every command you run in this project.`,
    "",
    "## Configuration",
    ...configurationLines(context),
    "",
    `Work within this project and environment unless the user explicitly says otherwise. The managed execution template for this environment is shown under "Run commands through Kavrix" below.`,
    "",
    "## Check Kavrix availability first",
    "Run these before relying on Kavrix. They expose metadata only, never values:",
    "",
    ...commandGroup("", availabilityCommands(context)),
    "",
    "## Execution rules",
    ...EXECUTION_RULES.map((rule) => `- ${rule}`),
    "",
    "## Run commands through Kavrix",
    "",
    ...commandGroup("", executionCommands(context)),
    "",
    "Prefer `--dry-run` first when you are unsure what a run will resolve; it previews the plan without starting the child or writing usage records.",
    "",
    ...workingDirectorySectionLines(context, true),
    "## Security rules",
    ...SECURITY_RULES.map((rule) => `- ${rule}`),
    "",
    "## Variables in this environment",
    ...variableSectionLines(context),
    "",
    "## Inspect without revealing",
    "",
    ...commandGroup("", INSPECTION_COMMANDS),
    "",
    "## Troubleshooting",
    ...troubleshootingLines(context),
  ]
  return `${lines.join("\n")}\n`
}

function renderInstructionFile(context: PromptContext): string {
  const title = `Kavrix environment: ${context.project} / ${context.environment}`
  const lines: string[] = [
    `# ${title}`,
    "",
    `This project uses Kavrix for secure environment management and runtime injection. Secrets for the "${context.environment}" environment of project "${context.project}" are stored encrypted in Kavrix and injected into commands at run time. These rules apply to every command run in this project; they supplement, and never override, safety requirements.`,
    "",
    "## Configuration",
    ...configurationLines(context),
    "",
    "## Check Kavrix availability first",
    "Run these before relying on Kavrix. They expose metadata only, never values:",
    "",
    ...commandGroup("", availabilityCommands(context)),
    "",
    "## Execution rules",
    ...EXECUTION_RULES.map((rule) => `- ${rule}`),
    "",
    "## Run commands through Kavrix",
    "",
    ...commandGroup("", executionCommands(context)),
    "",
    "Prefer `--dry-run` first when unsure what a run will resolve; it previews the plan without starting the child or writing usage records.",
    "",
    ...workingDirectorySectionLines(context, false),
    "## Security rules",
    ...SECURITY_RULES.map((rule) => `- ${rule}`),
    "",
    "## Variables in this environment",
    ...variableSectionLines(context),
    "",
    "## Inspect without revealing",
    "",
    ...INSPECTION_COMMANDS.map((command) => `- \`${command}\``),
    "",
    "## Troubleshooting",
    ...troubleshootingLines(context),
  ]
  return `${lines.join("\n")}\n`
}

/**
 * Generate the complete, ready-to-paste agent instructions for one
 * environment. Pure and deterministic: same input, same prompt.
 */
export function generateAgentInstructions(
  input: AgentInstructionsInput,
  format: AgentInstructionsFormat,
): string {
  const context = buildContext(input)
  const prompt =
    format === "conversation" ? renderConversation(context) : renderInstructionFile(context)
  return assertBalancedFences(prompt)
}

export const AGENT_INSTRUCTION_FORMATS: Array<{
  id: AgentInstructionsFormat
  label: string
  fileName?: string
}> = [
  { id: "conversation", label: "Direct conversation" },
  { id: "agents-md", label: "AGENTS.md", fileName: "AGENTS.md" },
  { id: "claude-md", label: "CLAUDE.md", fileName: "CLAUDE.md" },
]
