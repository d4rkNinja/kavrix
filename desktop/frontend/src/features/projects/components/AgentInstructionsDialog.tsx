import { useMemo, useState } from "react"
import { Bot, Check, Copy, Download, Terminal } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  input: AgentInstructionsInput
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
      <DialogContent size="2xl" className="dialog-frame">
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

        <div className="dialog-scroll grid content-start gap-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <span className="text-sm text-muted-foreground">
              {input.projectName} · {input.environmentName}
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
            <div className="ml-auto flex flex-wrap items-center gap-x-4 gap-y-1">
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

          <pre
            aria-label="Agent instructions preview"
            className="max-h-96 overflow-auto rounded-lg bg-muted p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words"
          >
            {prompt}
          </pre>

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
        </div>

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
