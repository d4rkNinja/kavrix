import type { ReactNode } from "react"

/**
 * Shared definition-list rhythm for operational metadata.
 *
 * One label column and one value column across settings screens. Use divided
 * sections rather than wrapping each metadata group in another card.
 */
export function MetadataList({ children }: { children: ReactNode }) {
  return (
    <dl className="grid gap-x-6 gap-y-3 text-sm @min-[35rem]:grid-cols-[11rem_minmax(0,1fr)]">
      {children}
    </dl>
  )
}

export function MetadataRow({
  label,
  value,
  mono = false,
}: {
  label: string
  value: ReactNode
  mono?: boolean
}) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd
        className={
          mono
            ? "min-w-0 font-mono text-xs break-all"
            : "min-w-0 break-words"
        }
      >
        {value}
      </dd>
    </>
  )
}
