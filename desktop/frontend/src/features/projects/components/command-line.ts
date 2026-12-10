/**
 * Command-line helpers for the run sheet.
 *
 * The desktop never executes a command string through a shell. A single-line
 * command is tokenized deterministically into an executable and an exact argv
 * array, and shell syntax we cannot honor (operators, redirection, command
 * substitution, variable expansion) is rejected instead of being silently
 * passed to the child process as literal text.
 */

/** Display-only POSIX quoting. Execution always uses an argv array, never a shell. */
export function quoteArgument(value: string): string {
  if (value.length > 0 && /^[A-Za-z0-9_./:=@%+-]+$/.test(value)) return value
  return `'${value.replaceAll("'", `'\\''`)}'`
}

export function formatCommandLine(executable: string, args: string[]): string {
  if (!executable) return ""
  return [executable, ...args].map(quoteArgument).join(" ")
}

export function buildCommand(input: {
  project: string
  environments: string[]
  executable: string
  arguments: string[]
  /** One-time absolute directory override (CLI --working-directory). */
  workingDirectory?: string
  /** Saved run configuration id or exact name (CLI --run-config). */
  runConfigurationId?: string
  conflictStrategy?: "reject" | "lastWins"
  dryRun?: boolean
}): string {
  const parts = ["kavrix", "run", "--project", quoteArgument(input.project)]
  for (const environment of input.environments) {
    parts.push("--environment", quoteArgument(environment))
  }
  if (input.runConfigurationId) {
    parts.push("--run-config", quoteArgument(input.runConfigurationId))
  }
  if (input.workingDirectory) {
    parts.push("--working-directory", quoteArgument(input.workingDirectory))
  }
  if (input.conflictStrategy) {
    parts.push("--on-conflict", input.conflictStrategy)
  }
  parts.push(input.dryRun ? "--dry-run" : "--confirm", "--", quoteArgument(input.executable), ...input.arguments.map(quoteArgument))
  return parts.join(" ")
}

export type ParsedCommand =
  | { ok: true; executable: string; arguments: string[] }
  | { ok: false; error: string }

const OPERATOR_ERROR = (operator: string) =>
  `Shell operator "${operator}" is not supported. Kavrix runs an executable with an exact argument vector, without a shell. Quote it if it is meant literally.`

export function parseCommandLine(input: string): ParsedCommand {
  if (/[\r\n]/.test(input)) {
    return { ok: false, error: "The command must be a single line." }
  }
  const source = input.trim()
  if (!source) {
    return { ok: false, error: "Enter a command to run." }
  }

  const tokens: string[] = []
  let current = ""
  let tokenStarted = false
  let quote: "'" | '"' | null = null

  const pushToken = () => {
    if (!tokenStarted) return
    tokens.push(current)
    current = ""
    tokenStarted = false
  }

  for (let index = 0; index < source.length; index += 1) {
    const character = source[index]

    if (quote) {
      if (character === quote) {
        quote = null
        continue
      }
      if (character === "\\" && quote === '"' && index + 1 < source.length) {
        current += source[index + 1]
        index += 1
        continue
      }
      if (character === "$" && quote === '"' && /[A-Za-z_{]/.test(source[index + 1] ?? "")) {
        return { ok: false, error: 'Variable expansion "$" is not supported. The value would be passed literally, which is usually not what you mean.' }
      }
      current += character
      continue
    }

    if (character === "'" || character === '"') {
      quote = character
      tokenStarted = true
      continue
    }
    if (character === "\\") {
      if (index + 1 < source.length) {
        current += source[index + 1]
        tokenStarted = true
        index += 1
        continue
      }
      return { ok: false, error: "The command ends with a dangling escape character." }
    }
    if (/\s/.test(character)) {
      pushToken()
      continue
    }
    if (["|", "&", ";", ">", "<", "`"].includes(character)) {
      return { ok: false, error: OPERATOR_ERROR(character) }
    }
    if (character === "$") {
      if (source[index + 1] === "(") {
        return { ok: false, error: OPERATOR_ERROR("$(") }
      }
      if (/[A-Za-z_{]/.test(source[index + 1] ?? "")) {
        return { ok: false, error: 'Variable expansion "$" is not supported. Use single quotes for a literal dollar sign.' }
      }
    }
    current += character
    tokenStarted = true
  }

  if (quote) {
    return { ok: false, error: "The command has an unterminated quote." }
  }
  pushToken()
  if (tokens.length === 0) {
    return { ok: false, error: "Enter a command to run." }
  }
  return { ok: true, executable: tokens[0], arguments: tokens.slice(1) }
}
