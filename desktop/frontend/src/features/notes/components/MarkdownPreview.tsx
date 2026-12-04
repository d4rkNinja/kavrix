import { cn } from "@/lib/utils"

/**
 * Safe, dependency-free Markdown subset preview. It never uses
 * `dangerouslySetInnerHTML`; raw HTML is displayed as text, external resources
 * are never loaded, and links require a deliberate click.
 */
export function MarkdownPreview({ content, className }: { content: string; className?: string }) {
  const lines = content.split(/\r?\n/)
  const blocks: React.ReactNode[] = []
  let inCode = false
  let codeLines: string[] = []
  let key = 0
  const flushCode = () => {
    if (codeLines.length > 0) {
      blocks.push(
        <pre key={`code-${key++}`} className="overflow-x-auto rounded-md bg-muted p-2 text-xs">
          <code>{codeLines.join("\n")}</code>
        </pre>,
      )
      codeLines = []
    }
  }
  for (const line of lines.slice(0, 2_000)) {
    if (line.trimStart().startsWith("```")) {
      if (inCode) flushCode()
      inCode = !inCode
      continue
    }
    if (inCode) {
      codeLines.push(line)
      continue
    }
    if (!line.trim()) {
      blocks.push(<div key={`space-${key++}`} className="h-2" />)
    } else if (line.startsWith("### ")) {
      blocks.push(<h3 key={key++} className="text-sm font-semibold">{line.slice(4)}</h3>)
    } else if (line.startsWith("## ")) {
      blocks.push(<h2 key={key++} className="text-base font-semibold">{line.slice(3)}</h2>)
    } else if (line.startsWith("# ")) {
      blocks.push(<h1 key={key++} className="text-lg font-semibold">{line.slice(2)}</h1>)
    } else if (/^\s*[-*]\s+/.test(line)) {
      blocks.push(<div key={key++} className="flex gap-2 text-sm"><span aria-hidden>•</span><span className="min-w-0 flex-1">{line.replace(/^\s*[-*]\s+/, "")}</span></div>)
    } else {
      blocks.push(<p key={key++} className="whitespace-pre-wrap text-sm leading-6">{line}</p>)
    }
  }
  if (inCode) flushCode()
  return <div className={cn("grid gap-1", className)}>{blocks}</div>
}
