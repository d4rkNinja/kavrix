import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex min-w-0 items-baseline justify-between gap-3 border-b py-1.5 last:border-0">
      <dt className="shrink-0 text-xs text-muted-foreground">{label}</dt>
      <dd className="min-w-0 truncate text-right font-mono text-xs" title={value}>
        {value}
      </dd>
    </div>
  )
}

/**
 * Contextual review before delivering environment values to a child process.
 * This is a human confirmation step, not an authorization decision: Rust
 * still evaluates authentication, policy, grants, and approval requirements.
 */
export function ExecutionReviewDialog({
  open,
  onOpenChange,
  project,
  environments,
  command,
  workingDirectory,
  variableCount,
  onConfirm,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  project: string
  environments: string[]
  command: string
  /** Engine-resolved canonical directory from preflight, when available. */
  workingDirectory?: string
  /** Engine-authorized variable count from preflight, when available. */
  variableCount?: number
  onConfirm: () => void
}) {
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Confirm environment execution</AlertDialogTitle>
          <AlertDialogDescription>
            This operation will deliver authorized environment variables to the selected process.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <dl className="divide-y border-y px-0 py-1">
          <Row label="Project" value={project} />
          <Row label="Environments" value={environments.join(", ") || "none"} />
          <Row label="Command" value={command} />
          {workingDirectory ? <Row label="Working directory" value={workingDirectory} /> : null}
          {variableCount !== undefined ? (
            <Row label="Variables authorized" value={String(variableCount)} />
          ) : null}
        </dl>
        <p className="text-xs text-muted-foreground">
          The Rust engine evaluates authentication, policy, grants, and any required approval. This dialog does
          not authorize anything by itself, and no secret value is shown here.
        </p>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={onConfirm}>Confirm &amp; Run</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
