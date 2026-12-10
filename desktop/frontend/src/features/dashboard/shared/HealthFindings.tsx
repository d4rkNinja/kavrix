import { useMemo, useState } from "react"
import { TriangleAlert } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import type { HealthFinding } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"

export type FindingSeverity = "action" | "review" | "informational"

export interface FindingGroupDef {
  kind: string
  title: string
  severity: FindingSeverity
  what: string
  why: string
  actionLabel: string
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  action: 0,
  review: 1,
  informational: 2,
}

const SEVERITY_LABEL: Record<FindingSeverity, string> = {
  action: "Needs action",
  review: "Review",
  informational: "Informational",
}

export const CREDENTIAL_HEALTH_GROUPS: FindingGroupDef[] = [
  {
    kind: "expired",
    title: "Expired",
    severity: "action",
    what: "The stored expiry date has passed.",
    why: "Services still accepting this credential may reject it, or worse, an expired credential may keep being used unnoticed.",
    actionLabel: "Open credential",
  },
  {
    kind: "expiring",
    title: "Expiring within 30 days",
    severity: "review",
    what: "The credential expires within the next 30 days.",
    why: "Renewal needs lead time with the issuing service.",
    actionLabel: "Open credential",
  },
  {
    kind: "rotation-due",
    title: "Rotation overdue",
    severity: "action",
    what: "The rotation interval has elapsed since the last recorded rotation (or creation, when no rotation was recorded).",
    why: "Long-lived secrets have a wider exposure window if they leak.",
    actionLabel: "Open credential",
  },
  {
    kind: "rotation-due-soon",
    title: "Rotation due soon",
    severity: "review",
    what: "Rotation is due within 30 days.",
    why: "Plan the rotation before it becomes overdue.",
    actionLabel: "Open credential",
  },
  {
    kind: "missing-required-field",
    title: "Missing required fields",
    severity: "action",
    what: "A required field has no stored value.",
    why: "Managed executions and copies using this credential will fail or fall back unexpectedly.",
    actionLabel: "Open credential",
  },
  {
    kind: "broken-reference",
    title: "Broken references",
    severity: "action",
    what: "A project environment references this credential, but it is no longer available.",
    why: "Executions that need the value will fail at resolution time.",
    actionLabel: "Open credential",
  },
  {
    kind: "denied-activity",
    title: "Denied attempts recorded",
    severity: "review",
    what: "Recorded denied executions touched this credential's projects.",
    why: "Repeated denials can signal a misconfigured policy or a probing client.",
    actionLabel: "Open credential",
  },
  {
    kind: "never-referenced",
    title: "No recorded usage",
    severity: "informational",
    what: "No retained execution references this credential. Retention is bounded, so this is not proof it was never used.",
    why: "Unreferenced credentials are usually stale clutter, not a vulnerability on their own.",
    actionLabel: "Open credential",
  },
  {
    kind: "unused-in-period",
    title: "Not used in this period",
    severity: "informational",
    what: "This credential was referenced before, but not within the selected period.",
    why: "Included for inventory hygiene only.",
    actionLabel: "Open credential",
  },
]

/**
 * Grouped health findings with what/why/action per category.
 *
 * Severity is a presentation mapping from recorded finding kinds; no risk
 * score is synthesized. "No recorded usage" is informational, never presented
 * as a vulnerability without evidence.
 */
export function CredentialHealthFindings({
  findings,
  groups,
  onOpen,
}: {
  findings: HealthFinding[]
  groups: FindingGroupDef[]
  onOpen?: (credentialId: string) => void
}) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const grouped = useMemo(() => {
    const byKind = new Map<string, HealthFinding[]>()
    for (const finding of findings) {
      const list = byKind.get(finding.kind) ?? []
      list.push(finding)
      byKind.set(finding.kind, list)
    }
    return groups
      .map((group) => ({ group, items: byKind.get(group.kind) ?? [] }))
      .filter((entry) => entry.items.length > 0)
      .sort(
        (left, right) =>
          SEVERITY_ORDER[left.group.severity] - SEVERITY_ORDER[right.group.severity],
      )
  }, [findings, groups])

  if (findings.length === 0) {
    return (
      <EmptyAnalytics
        title="Nothing needs attention"
        description="No expiry, rotation, required-field, broken-reference, or recorded-usage finding was raised."
      />
    )
  }

  return (
    <div className="grid gap-3">
      {grouped.map(({ group, items }) => {
        const isOpen = expanded[group.kind] ?? false
        const visible = isOpen ? items : items.slice(0, 5)
        return (
          <section key={group.kind} aria-label={group.title} className="grid gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-xs font-medium">{group.title}</h4>
              <Badge
                variant={group.severity === "action" ? "destructive" : "outline"}
                className="text-xs"
              >
                {SEVERITY_LABEL[group.severity]}
              </Badge>
              <span className="text-xs text-muted-foreground tabular-nums">{items.length}</span>
              {group.severity === "action" ? (
                <TriangleAlert className="size-3.5 text-destructive" aria-hidden="true" />
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground">
              <span className="font-medium text-foreground">What:</span> {group.what}{" "}
              <span className="font-medium text-foreground">Why it matters:</span> {group.why}
            </p>
            <ul className="grid gap-0.5">
              {visible.map((finding, index) => (
                <li
                  key={`${finding.credentialId}-${index}`}
                  className="flex min-w-0 items-baseline justify-between gap-3 border-b py-1 text-xs last:border-0"
                >
                  <span className="min-w-0 flex-1">
                    {onOpen ? (
                      <button
                        type="button"
                        className="-ml-1 cursor-pointer truncate rounded-sm px-1 font-medium underline-offset-3 transition-colors hover:bg-hover hover:underline focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none motion-reduce:transition-none"
                        onClick={() => onOpen(finding.credentialId)}
                      >
                        {finding.name}
                      </button>
                    ) : (
                      <span className="font-medium">{finding.name}</span>
                    )}{" "}
                    <span className="text-muted-foreground">{finding.detail}</span>
                  </span>
                  <span className="shrink-0 text-muted-foreground">{group.actionLabel}</span>
                </li>
              ))}
            </ul>
            {items.length > 5 ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-fit"
                aria-expanded={isOpen}
                onClick={() =>
                  setExpanded((current) => ({ ...current, [group.kind]: !isOpen }))
                }
              >
                {isOpen ? "Show fewer" : `Show all ${items.length}`}
              </Button>
            ) : null}
          </section>
        )
      })}
      <p className={cn("text-xs text-muted-foreground")}>
        Findings come from credential metadata and retained records. They never read secret values.
      </p>
    </div>
  )
}
