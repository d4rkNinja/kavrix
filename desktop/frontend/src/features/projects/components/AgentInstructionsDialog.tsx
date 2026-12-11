import { useMemo, useState, type ReactNode } from "react"
import { Bot, Check, Copy, Download, RotateCcw, Terminal } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogScroll,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import {
  AGENT_INSTRUCTION_FORMATS,
  agentExecutionCommand,
  generateAgentInstructions,
  type AgentInstructionsFormat,
  type AgentInstructionsInput,
} from "./agent-instructions"

type PromptBlock =
  | { type: "heading"; level: 1 | 2; text: string }
  | { type: "paragraph"; text: string }
  | { type: "bullet"; text: string; nested: boolean }
  | { type: "code"; text: string }

/** Render inline markdown code spans without interpreting any other markdown. */
function inlinePromptText(text: string): ReactNode {
  return text.split(/(`[^`]+`)/g).map((part, index) => {
    if (part.length > 1 && part.startsWith("`") && part.endsWith("`")) {
      return (
        <code key={index} className="rounded-sm bg-background px-1 py-px font-mono text-xs">
          {part.slice(1, -1)}
        </code>
      )
    }
    return <span key={index}>{part}</span>
  })
}

/**
 * Present the generated markdown as readable instructions rather than one
 * monospaced wall. Copying still uses the exact generated markdown; this is
 * presentation only. Only the template's own heading, bullet, and fenced-code
 * structure is interpreted — metadata is already markdown-inert.
 */
function promptBlocks(markdown: string): PromptBlock[] {
  const blocks: PromptBlock[] = []
  let inCode = false
  let codeLines: string[] = []
  for (const line of markdown.split(String.fromCharCode(10))) {
    if (line.startsWith("```")) {
      if (inCode) {
        blocks.push({ type: "code", text: codeLines.join(String.fromCharCode(10)) })
        codeLines = []
        inCode = false
      } else {
        inCode = true
      }
      continue
    }
    if (inCode) {
      codeLines.push(line)
      continue
    }
    if (!line.trim()) continue
    if (line.startsWith("# ")) {
      blocks.push({ type: "heading", level: 1, text: line.slice(2) })
    } else if (line.startsWith("## ")) {
      blocks.push({ type: "heading", level: 2, text: line.slice(3) })
    } else if (/^\s*- /.test(line)) {
      blocks.push({ type: "bullet", text: line.replace(/^\s*- /, ""), nested: /^\s+/.test(line) })
    } else {
      blocks.push({ type: "paragraph", text: line })
    }
  }
  if (inCode) blocks.push({ type: "code", text: codeLines.join(String.fromCharCode(10)) })
  return blocks
}

function AgentPromptPreview({ markdown }: { markdown: string }) {
  const blocks = useMemo(() => promptBlocks(markdown), [markdown])
  return (
    <div
      aria-label="Agent instructions preview"
      role="document"
      tabIndex={0}
      className="max-h-96 overflow-auto rounded-lg bg-muted p-3 text-sm leading-relaxed break-words outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
    >
      <div className="grid gap-2">
        {blocks.map((block, index) => {
          if (block.type === "heading") {
            return (
              <h3
                key={index}
                className={block.level === 1 ? "text-sm font-semibold" : "pt-1 text-sm font-semibold"}
              >
                {block.text}
              </h3>
            )
          }
          if (block.type === "code") {
            return (
              <pre
                key={index}
                className="overflow-x-auto rounded-md bg-background p-2 font-mono text-xs leading-relaxed whitespace-pre"
              >
                {block.text}
              </pre>
            )
          }
          if (block.type === "bullet") {
            return (
              <div key={index} className={block.nested ? "flex gap-2 pl-4" : "flex gap-2"}>
                <span aria-hidden="true" className="shrink-0 text-muted-foreground">•</span>
                <span className="min-w-0">{inlinePromptText(block.text)}</span>
              </div>
            )
          }
          return <p key={index}>{inlinePromptText(block.text)}</p>
        })}
      </div>
    </div>
  )
}

interface CopyState {
  kind: "prompt" | "command" | null
  error: boolean
}

function downloadMarkdown(fileName: string, contents: string): void {
  const blob = new Blob([contents], { type: "text/markdown;charset=utf-8" })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement("a")
  anchor.href = url
  anchor.download = fileName
  anchor.click()
  URL.revokeObjectURL(url)
}

/**
 * "Copy agent instructions" for one environment. The prompt is generated
 * locally from metadata only (see agent-instructions.ts): it never contains
 * values, and the clipboard is written only on explicit button clicks.
 * The preview is regenerated from props on every render, so it can never
 * go stale when the configuration changes.
 */
export function AgentInstructionsDialog({
  open,
  onOpenChange,
  input,
  onRegenerate,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  input: AgentInstructionsInput
  /** Reload the metadata feeding the generator. The preview itself is derived and updates automatically. */
  onRegenerate?: () => void
}) {
  const [format, setFormat] = useState<AgentInstructionsFormat>("conversation")
  const [includeNames, setIncludeNames] = useState(false)
  const [includeWorkingDirectory, setIncludeWorkingDirectory] = useState(true)
  const [includeRunConfigurations, setIncludeRunConfigurations] = useState(true)
  const [copyState, setCopyState] = useState<CopyState>({ kind: null, error: false })

  const hasWorkingDirectory = Boolean(
    input.projectWorkingDirectorySegment || input.environmentWorkingDirectorySegment,
  )
  const hasRunConfigurations = (input.runConfigurations?.length ?? 0) > 0

  const promptInput: AgentInstructionsInput = useMemo(
    () => ({
      ...input,
      variableNames: includeNames ? input.variableNames : undefined,
      projectWorkingDirectorySegment: includeWorkingDirectory
        ? input.projectWorkingDirectorySegment
        : undefined,
      environmentWorkingDirectorySegment: includeWorkingDirectory
        ? input.environmentWorkingDirectorySegment
        : undefined,
      runConfigurations: includeRunConfigurations ? input.runConfigurations : undefined,
    }),
    [input, includeNames, includeWorkingDirectory, includeRunConfigurations],
  )
  const prompt = useMemo(
    () => generateAgentInstructions(promptInput, format),
    [promptInput, format],
  )
  const executionCommand = useMemo(
    () =>
      agentExecutionCommand({
        projectName: input.projectName,
        environmentName: input.environmentName,
      }),
    [input.projectName, input.environmentName],
  )

  const clipboardAvailable =
    typeof navigator !== "undefined" && Boolean(navigator.clipboard)
  const fileName =
    AGENT_INSTRUCTION_FORMATS.find((item) => item.id === format)?.fileName ?? "agent-instructions.md"

  async function copy(kind: CopyState["kind"], text: string) {
    if (!clipboardAvailable || kind === null) return
    try {
      await navigator.clipboard.writeText(text)
      setCopyState({ kind, error: false })
      window.setTimeout(() => setCopyState({ kind: null, error: false }), 2000)
    } catch {
      setCopyState({ kind, error: true })
    }
  }

  function close(next: boolean) {
    if (!next) {
      setCopyState({ kind: null, error: false })
    }
    onOpenChange(next)
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="2xl" framed>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bot className="size-4" /> Agent instructions
          </DialogTitle>
          <DialogDescription>
            Paste this into a coding agent (Claude Code, Codex, Factory Droid, Cursor, or any
            other harness) working in this project. It contains names and rules only — never
            secret values.
          </DialogDescription>
        </DialogHeader>

        <DialogScroll className="grid content-start gap-4">
          <div className="grid gap-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <span className="flex min-w-0 items-center gap-1 text-sm" aria-label="Project and environment">
                <span className="truncate font-medium">{input.projectName}</span>
                <span aria-hidden="true" className="text-muted-foreground">/</span>
                <span className="truncate text-muted-foreground">{input.environmentName}</span>
              </span>
            <ToggleGroup
              aria-label="Prompt format"
              value={[format]}
              onValueChange={(values) => {
                if (values.length > 0) setFormat(values[0] as AgentInstructionsFormat)
              }}
            >
              {AGENT_INSTRUCTION_FORMATS.map((item) => (
                <ToggleGroupItem key={item.id} value={item.id}>
                  {item.label}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t pt-3">
              {onRegenerate ? (
                <Button type="button" variant="ghost" size="xs" onClick={onRegenerate}>
                  <RotateCcw /> Regenerate
                </Button>
              ) : null}
              <span className="flex items-center gap-2">
                <Switch
                  id="agent-instructions-names"
                  checked={includeNames}
                  onCheckedChange={setIncludeNames}
                  disabled={!input.variableNames || input.variableNames.length === 0}
                />
                <Label htmlFor="agent-instructions-names" className="text-sm font-normal">
                  Include variable names
                </Label>
              </span>
              <span className="flex items-center gap-2">
                <Switch
                  id="agent-instructions-working-directory"
                  checked={includeWorkingDirectory}
                  onCheckedChange={setIncludeWorkingDirectory}
                  disabled={!hasWorkingDirectory}
                />
                <Label htmlFor="agent-instructions-working-directory" className="text-sm font-normal">
                  Include working directory
                </Label>
              </span>
              <span className="flex items-center gap-2">
                <Switch
                  id="agent-instructions-run-configurations"
                  checked={includeRunConfigurations}
                  onCheckedChange={setIncludeRunConfigurations}
                  disabled={!hasRunConfigurations}
                />
                <Label htmlFor="agent-instructions-run-configurations" className="text-sm font-normal">
                  Include run configurations
                </Label>
              </span>
            </div>
          </div>

          <AgentPromptPreview markdown={prompt} />

          <p className="text-xs text-muted-foreground">
            {format === "conversation"
              ? "Paste the whole prompt into a new agent conversation. The agent runs commands through Kavrix, so values stay inside the child process only."
              : `Save this as ${fileName} in your project root. Review it first — Kavrix never writes instruction files for you and will not overwrite an existing ${fileName}.`}
          </p>

          {copyState.error ? (
            <p role="alert" className="text-sm text-destructive">
              Clipboard write failed. Select the preview text and copy it manually.
            </p>
          ) : null}
        </DialogScroll>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            disabled={!clipboardAvailable}
            onClick={() => void copy("command", executionCommand)}
          >
            {copyState.kind === "command" && !copyState.error ? <Check /> : <Terminal />}
            {copyState.kind === "command" && !copyState.error ? "Copied" : "Copy execution command"}
          </Button>
          {format !== "conversation" ? (
            <Button
              type="button"
              variant="outline"
              onClick={() => downloadMarkdown(fileName, prompt)}
            >
              <Download /> Download {fileName}
            </Button>
          ) : null}
          <Button
            type="button"
            disabled={!clipboardAvailable}
            onClick={() => void copy("prompt", prompt)}
          >
            {copyState.kind === "prompt" && !copyState.error ? <Check /> : <Copy />}
            {copyState.kind === "prompt" && !copyState.error ? "Copied" : "Copy prompt"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
