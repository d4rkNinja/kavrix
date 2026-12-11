import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { executionStatusVariant, recordedOutcomeVariant } from "@/lib/execution-status"
import type { CredentialActivityRow, ExecutionRow } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { formatDuration, formatTimestamp, humanizeEnum } from "./format"

function OutcomeBadge({ outcome }: { outcome: string }) {
  return <Badge variant={recordedOutcomeVariant(outcome)}>{humanizeEnum(outcome)}</Badge>
}

export function CredentialActivityTable({ rows }: { rows: CredentialActivityRow[] }) {
  if (rows.length === 0) {
    return <EmptyAnalytics title="No recent activity" description="No credential activity was recorded in this period." />
  }
  return (
    <Table wide>
      <TableHeader>
        <TableRow>
          <TableHead>Time</TableHead>
          <TableHead>Credential</TableHead>
          <TableHead>Operation</TableHead>
          <TableHead>Source</TableHead>
          <TableHead>Result</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row, index) => (
          <TableRow key={`${row.timestamp}-${row.operation}-${index}`}>
            <TableCell className="font-technical whitespace-nowrap text-xs text-muted-foreground tabular-nums">
              {formatTimestamp(row.timestamp)}
            </TableCell>
            <TableCell
              className="max-w-48 truncate text-control"
              title={row.credentialName ?? row.credentialId ?? "Vault-wide"}
            >
              {row.credentialName ?? row.credentialId ?? "Vault-wide"}
            </TableCell>
            <TableCell className="text-control">{humanizeEnum(row.operation)}</TableCell>
            <TableCell className="text-xs text-muted-foreground">{humanizeEnum(row.source)}</TableCell>
            <TableCell>
              <OutcomeBadge outcome={row.result} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

export function ExecutionTable({
  rows,
  onOpen,
}: {
  rows: ExecutionRow[]
  onOpen: (executionId: string) => void
}) {
  if (rows.length === 0) {
    return <EmptyAnalytics title="No executions" description="No managed execution was recorded in this period." />
  }
  return (
    <Table wide>
      <TableHeader>
        <TableRow>
          <TableHead>Requested</TableHead>
          <TableHead>Project</TableHead>
          <TableHead>Environment</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Duration</TableHead>
          <TableHead>Agent</TableHead>
          <TableHead className="text-right">Detail</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.executionId}>
            <TableCell className="font-technical whitespace-nowrap text-xs text-muted-foreground tabular-nums">
              {formatTimestamp(row.requestedAt)}
            </TableCell>
            <TableCell className="max-w-40 truncate text-control" title={row.projectName}>{row.projectName}</TableCell>
            <TableCell
              className="max-w-32 truncate text-xs text-muted-foreground"
              title={row.environmentNames.join(", ") || "None"}
            >
              {row.environmentNames.join(", ") || "None"}
            </TableCell>
            <TableCell>
              <Badge variant={executionStatusVariant(row.status)}>
                {humanizeEnum(row.status)}
              </Badge>
            </TableCell>
            <TableCell className="text-xs tabular-nums">{formatDuration(row.durationMs)}</TableCell>
            <TableCell
              className="max-w-32 truncate font-technical text-xs text-muted-foreground"
              title={row.agentId ?? "Unknown"}
            >
              {row.agentId ?? "Unknown"}
            </TableCell>
            <TableCell className="text-right">
              <Button type="button" variant="ghost" size="sm" onClick={() => onOpen(row.executionId)}>
                Inspect
              </Button>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
