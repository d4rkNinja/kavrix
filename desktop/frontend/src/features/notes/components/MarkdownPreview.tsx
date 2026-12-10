import * as React from "react"
import { useEffect, useState } from "react"
import { Copy, ImageOff } from "lucide-react"

import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import { highlightCode } from "@/lib/highlighter"
import { cn } from "@/lib/utils"

/**
 * Safe, dependency-free Markdown renderer producing React nodes only. It
 * never uses `dangerouslySetInnerHTML`: raw HTML is displayed as text,
 * external resources are never loaded (images render as their alt text),
 * links are inert text with an explicit copy action (no navigation, no
 * `javascript:` execution), and every text node passes through the shared
 * display sanitizer so ANSI/C0 payloads cannot spoof the surface.
 *
 * Supported: headings, bold/italic/strikethrough, inline code, links,
 * autolinks, ordered/unordered/task lists with continuation lines,
 * blockquotes, GFM tables, fenced code (shiki-highlighted when the language
 * is allowlisted, plain otherwise), thematic breaks, paragraphs.
 * Rendering is capped at 2,000 lines / 400 table rows.
 */

const MAX_LINES = 2_000
const MAX_TABLE_ROWS = 400

function textnode(value: string): string {
  return sanitizeDisplayText(value, 8_192)
}

function HighlightedCode({ code, language }: { code: string; language: string }) {
  const [lines, setLines] = useState<React.ReactNode[] | null>(null)

  useEffect(() => {
    let cancelled = false
    if (!language) {
      setLines(null)
      return
    }
    void highlightCode(code, language).then((highlighted) => {
      if (!cancelled) setLines(highlighted)
    })
    return () => {
      cancelled = true
    }
  }, [code, language])

  if (!lines) {
    return (
      <pre className="overflow-x-auto rounded-md bg-muted p-3 font-technical text-xs leading-5">
        <code>{code}</code>
      </pre>
    )
  }

  return (
    <pre className="overflow-x-auto rounded-md bg-muted p-3 font-technical text-xs leading-5">
      <code>
        {lines.map((line, index) => (
          <React.Fragment key={index}>
            {index > 0 ? "\n" : null}
            {line}
          </React.Fragment>
        ))}
      </code>
    </pre>
  )
}

function CopyLinkButton({ url }: { url: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      className="ml-1 inline-flex shrink-0 items-center gap-1 rounded-sm px-1 text-xs text-muted-foreground hover:text-foreground"
      aria-label={`Copy link ${url}`}
      onClick={() => {
        void navigator.clipboard?.writeText(url).then(() => {
          setCopied(true)
          window.setTimeout(() => setCopied(false), 1_500)
        })
      }}
    >
      <Copy className="size-3" aria-hidden="true" />
      {copied ? "Copied" : "Copy"}
    </button>
  )
}

/** Inert link: shows the label, never navigates. http/https only. */
function SafeLink({ label, url }: { label: string; url: string }) {
  const safe = /^https?:\/\//i.test(url)
  return (
    <span className="inline-flex max-w-full items-baseline">
      <span className={cn("min-w-0 break-all", safe ? "text-primary underline decoration-dotted underline-offset-2" : "text-muted-foreground line-through")}>
        {textnode(label)}
      </span>
      {safe ? <CopyLinkButton url={url} /> : null}
    </span>
  )
}

const INLINE_RE =
  /(`{1,2})(.+?)\1|(\*\*\*|___)(.+?)\3|(\*\*|__)(.+?)\5|(\*|_)(.+?)\7|(~~)(.+?)\9|(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|(https?:\/\/[^\s<]+)/g

function renderInline(source: string, keyPrefix: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = []
  let lastIndex = 0
  let key = 0
  for (const match of source.matchAll(INLINE_RE)) {
    const index = match.index ?? 0
    if (index > lastIndex) {
      nodes.push(textnode(source.slice(lastIndex, index)))
    }
    const [full, codeTicks, codeText, boldItalicMark, boldItalicText, boldMark, boldText, italicMark, italicText, strikeMark, strikeText, imageBang, linkLabel, linkUrl, autolink] = match
    if (codeText !== undefined) {
      nodes.push(
        <code key={`${keyPrefix}-c${key++}`} className="rounded-sm bg-muted px-1 py-0.5 font-technical text-sm">
          {textnode(codeText)}
        </code>,
      )
    } else if (boldItalicText !== undefined) {
      nodes.push(
        <strong key={`${keyPrefix}-b${key++}`} className="font-semibold">
          <em>{renderInline(boldItalicText, `${keyPrefix}-bi${key}`)}</em>
        </strong>,
      )
    } else if (boldText !== undefined) {
      nodes.push(
        <strong key={`${keyPrefix}-b${key++}`} className="font-semibold">
          {renderInline(boldText, `${keyPrefix}-b${key}`)}
        </strong>,
      )
    } else if (italicText !== undefined) {
      nodes.push(<em key={`${keyPrefix}-i${key++}`}>{renderInline(italicText, `${keyPrefix}-i${key}`)}</em>)
    } else if (strikeText !== undefined) {
      nodes.push(<del key={`${keyPrefix}-s${key++}`}>{renderInline(strikeText, `${keyPrefix}-s${key}`)}</del>)
    } else if (linkUrl !== undefined) {
      if (imageBang === "!") {
        // Remote/local images are never loaded; show the alt text as a chip.
        nodes.push(
          <span
            key={`${keyPrefix}-img${key++}`}
            className="inline-flex items-center gap-1 rounded-sm bg-muted px-1.5 py-0.5 text-xs text-muted-foreground"
            title="Images are not loaded in secure notes"
          >
            <ImageOff className="size-3 shrink-0" aria-hidden="true" />
            <span className="min-w-0 truncate">{textnode(linkLabel || "image")}</span>
          </span>,
        )
      } else {
        nodes.push(<SafeLink key={`${keyPrefix}-l${key++}`} label={linkLabel} url={linkUrl} />)
      }
    } else if (autolink) {
      nodes.push(<SafeLink key={`${keyPrefix}-a${key++}`} label={autolink} url={autolink} />)
    }
    void full
    void codeTicks
    void boldItalicMark
    void boldMark
    void italicMark
    void strikeMark
    lastIndex = index + full.length
  }
  if (lastIndex < source.length) {
    nodes.push(textnode(source.slice(lastIndex)))
  }
  return nodes
}

const HEADING_RE = /^(#{1,6})\s+(.*?)\s*#*\s*$/
const UL_RE = /^(\s*)[-*+]\s+(.*)$/
const OL_RE = /^(\s*)\d+[.)]\s+(.*)$/
const TASK_RE = /^\[([ xX])\]\s+(.*)$/
const QUOTE_RE = /^>\s?(.*)$/
const HR_RE = /^\s*(-{3,}|\*{3,}|_{3,})\s*$/
const FENCE_RE = /^```\s*([\w+#.-]*)\s*$/
const TABLE_SEP_RE = /^\s*\|?[\s:|-]+\|?\s*$/

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "")
  return trimmed.split("|").map((cell) => cell.trim())
}

export function MarkdownPreview({ content, className }: { content: string; className?: string }) {
  const lines = content.split(/\r?\n/).slice(0, MAX_LINES)
  const blocks: React.ReactNode[] = []
  let index = 0
  let key = 0

  const renderList = (start: number, ordered: boolean): number => {
    let cursor = start
    const items: React.ReactNode[] = []
    let itemKey = 0
    while (cursor < lines.length) {
      const line = lines[cursor]
      const fence = FENCE_RE.test(line)
      const match = ordered ? OL_RE.exec(line) : UL_RE.exec(line)
      if (!match || fence) break
      if (line.trim() === "") break
      let body = match[2]
      const task = ordered ? null : TASK_RE.exec(body)
      cursor += 1
      // Continuation lines: indented or lazy paragraph lines belong to the item.
      const continuation: string[] = []
      while (cursor < lines.length) {
        const next = lines[cursor]
        if (next.trim() === "") break
        const nextItem = ordered ? OL_RE.test(next) : UL_RE.test(next)
        if (nextItem) break
        if (FENCE_RE.test(next) || HEADING_RE.test(next) || HR_RE.test(next)) break
        continuation.push(next.trim())
        cursor += 1
      }
      const full = continuation.length > 0 ? `${body} ${continuation.join(" ")}` : body
      const textPart = task ? task[2] : full
      items.push(
        <li key={`li-${key}-${itemKey++}`} className="flex gap-2">
          {task ? (
            <input
              type="checkbox"
              className="mt-1 size-3.5 shrink-0 accent-primary"
              checked={task[1].toLowerCase() === "x"}
              readOnly
              aria-label={task[1].toLowerCase() === "x" ? "Completed task" : "Open task"}
            />
          ) : ordered ? (
            <span className="shrink-0 font-technical text-xs text-muted-foreground">{items.length + 1}.</span>
          ) : (
            <span aria-hidden className="shrink-0">•</span>
          )}
          <span className={cn("min-w-0 flex-1", task && task[1].toLowerCase() === "x" && "text-muted-foreground line-through")}>
            {renderInline(textPart, `li-${key}-${itemKey}`)}
          </span>
        </li>,
      )
    }
    blocks.push(
      ordered ? (
        <ol key={`ol-${key++}`} className="grid gap-1 pl-1 text-sm leading-6">{items}</ol>
      ) : (
        <ul key={`ul-${key++}`} className="grid gap-1 pl-1 text-sm leading-6">{items}</ul>
      ),
    )
    return cursor
  }

  while (index < lines.length) {
    const line = lines[index]
    const trimmed = line.trim()

    const fence = FENCE_RE.exec(line)
    if (fence) {
      const language = sanitizeDisplayText(fence[1] ?? "", 32)
      const codeLines: string[] = []
      index += 1
      while (index < lines.length && !FENCE_RE.test(lines[index])) {
        codeLines.push(lines[index])
        index += 1
      }
      index += 1 // closing fence (or past end)
      blocks.push(<HighlightedCode key={`code-${key++}`} code={codeLines.join("\n")} language={language} />)
      continue
    }

    if (trimmed === "") {
      index += 1
      continue
    }

    const heading = HEADING_RE.exec(line)
    if (heading) {
      const level = heading[1].length
      const headingText = heading[2]
      const className = cn(
        "font-semibold tracking-tight",
        level === 1 && "text-lg leading-7",
        level === 2 && "text-base leading-6",
        level >= 3 && "text-sm leading-6",
      )
      const inner = renderInline(headingText, `h-${key}`)
      const blockKey = `h-${key++}`
      blocks.push(
        level === 1 ? <h1 key={blockKey} className={className}>{inner}</h1>
        : level === 2 ? <h2 key={blockKey} className={className}>{inner}</h2>
        : level === 3 ? <h3 key={blockKey} className={className}>{inner}</h3>
        : level === 4 ? <h4 key={blockKey} className={className}>{inner}</h4>
        : level === 5 ? <h5 key={blockKey} className={className}>{inner}</h5>
        : <h6 key={blockKey} className={className}>{inner}</h6>,
      )
      index += 1
      continue
    }

    if (HR_RE.test(line)) {
      blocks.push(<hr key={`hr-${key++}`} className="border-border" />)
      index += 1
      continue
    }

    if (QUOTE_RE.test(line)) {
      const quoteLines: string[] = []
      while (index < lines.length) {
        const quoteMatch = QUOTE_RE.exec(lines[index])
        if (!quoteMatch) break
        quoteLines.push(quoteMatch[1])
        index += 1
      }
      blocks.push(
        <blockquote key={`q-${key++}`} className="border-l-2 border-border pl-3 text-sm leading-6 text-muted-foreground">
          {renderInline(quoteLines.join(" "), `q-${key}`)}
        </blockquote>,
      )
      continue
    }

    // GFM table: header row followed by a separator row.
    if (
      line.includes("|") &&
      index + 1 < lines.length &&
      TABLE_SEP_RE.test(lines[index + 1]) &&
      lines[index + 1].includes("-")
    ) {
      const header = splitTableRow(line)
      index += 2
      const rows: string[][] = []
      while (index < lines.length && lines[index].includes("|") && lines[index].trim() !== "" && rows.length < MAX_TABLE_ROWS) {
        rows.push(splitTableRow(lines[index]))
        index += 1
      }
      blocks.push(
        <div key={`t-${key++}`} className="overflow-x-auto">
          <table className="w-full border-collapse text-sm leading-6">
            <thead>
              <tr>
                {header.map((cell, cellIndex) => (
                  <th key={cellIndex} className="border-b border-border px-2 py-1 text-left font-semibold">
                    {renderInline(cell, `th-${key}-${cellIndex}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, rowIndex) => (
                <tr key={rowIndex}>
                  {header.map((_, cellIndex) => (
                    <td key={cellIndex} className="border-b border-border/60 px-2 py-1 align-top">
                      {renderInline(row[cellIndex] ?? "", `td-${key}-${rowIndex}-${cellIndex}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      )
      continue
    }

    if (UL_RE.test(line)) {
      index = renderList(index, false)
      continue
    }
    if (OL_RE.test(line)) {
      index = renderList(index, true)
      continue
    }

    // Paragraph: consume following plain lines.
    const paragraph: string[] = [line.trim()]
    index += 1
    while (index < lines.length) {
      const next = lines[index]
      if (
        next.trim() === "" ||
        FENCE_RE.test(next) ||
        HEADING_RE.test(next) ||
        HR_RE.test(next) ||
        QUOTE_RE.test(next) ||
        UL_RE.test(next) ||
        OL_RE.test(next) ||
        (next.includes("|") && index + 1 < lines.length && TABLE_SEP_RE.test(lines[index + 1]))
      ) {
        break
      }
      paragraph.push(next.trim())
      index += 1
    }
    blocks.push(
      <p key={`p-${key++}`} className="whitespace-pre-wrap text-sm leading-6">
        {renderInline(paragraph.join(" "), `p-${key}`)}
      </p>,
    )
  }

  return <div className={cn("grid gap-2", className)}>{blocks}</div>
}
