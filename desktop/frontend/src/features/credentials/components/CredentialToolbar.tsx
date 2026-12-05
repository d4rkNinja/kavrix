import { Plus, RefreshCw, Search } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type {
  CredentialSortDirection,
  CredentialSortKey,
  CredentialTemplateMetadata,
  VaultSummary,
} from "../contracts"

export function CredentialToolbar({
  query,
  activeVaultId,
  templateId,
  sort,
  direction,
  vaults,
  templates,
  refreshing,
  onQueryChange,
  onVaultSwitch,
  onTemplateChange,
  onSortChange,
  onRefresh,
  onCreate,
}: {
  query: string
  activeVaultId?: string
  templateId?: string
  sort: CredentialSortKey
  direction: CredentialSortDirection
  vaults: VaultSummary[]
  templates: CredentialTemplateMetadata[]
  refreshing: boolean
  onQueryChange: (value: string) => void
  onVaultSwitch: (vaultId: string) => void
  onTemplateChange: (value: string | undefined) => void
  onSortChange: (sort: CredentialSortKey, direction: CredentialSortDirection) => void
  onRefresh: () => void
  onCreate: () => void
}) {
  // Credential operations are scoped to the one vault selected at unlock.
  // Other vaults are listed for awareness only: picking one starts an
  // explicit re-unlock flow rather than silently producing cross-vault
  // operations that the engine must reject.
  const otherVaults = vaults.filter((vault) => vault.id !== activeVaultId)
  return (
    <div className="flex flex-wrap items-center gap-2 border-b px-4 py-3">
      <div className="relative min-w-48 flex-1">
        <Search className="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
        <Input
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          placeholder="Search credentials"
          aria-label="Search credentials"
          className="pl-8"
        />
      </div>
      <NativeSelect
        value={activeVaultId ?? ""}
        onChange={(event) => {
          const chosen = event.target.value
          if (chosen.length > 0 && chosen !== activeVaultId) {
            onVaultSwitch(chosen)
          }
        }}
        aria-label="Active vault"
        title="Credential operations are scoped to the vault selected at unlock"
      >
        {activeVaultId ? (
          <NativeSelectOption value={activeVaultId}>
            {activeVaultId} (active)
          </NativeSelectOption>
        ) : (
          <NativeSelectOption value="">Active vault</NativeSelectOption>
        )}
        {otherVaults.map((vault) => (
          <NativeSelectOption key={vault.id} value={vault.id}>
            {vault.id} — re-unlock to switch
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <NativeSelect
        value={templateId ?? ""}
        onChange={(event) =>
          onTemplateChange(event.target.value || undefined)
        }
        aria-label="Type filter"
      >
        <NativeSelectOption value="">All types</NativeSelectOption>
        {templates.map((template) => (
          <NativeSelectOption key={template.id} value={template.id}>
            {template.displayName}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <NativeSelect
        value={`${sort}:${direction}`}
        onChange={(event) => {
          const [nextSort, nextDirection] = event.target.value.split(":")
          onSortChange(
            nextSort as CredentialSortKey,
            nextDirection as CredentialSortDirection,
          )
        }}
        aria-label="Sort order"
      >
        <NativeSelectOption value="name:ascending">Name A–Z</NativeSelectOption>
        <NativeSelectOption value="template:ascending">Type</NativeSelectOption>
        <NativeSelectOption value="name:descending">Name Z–A</NativeSelectOption>
        <NativeSelectOption value="updatedAt:descending">Recently updated</NativeSelectOption>
        <NativeSelectOption value="createdAt:descending">Recently created</NativeSelectOption>
      </NativeSelect>
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={onRefresh}
        disabled={refreshing}
        title="Refresh"
      >
        <RefreshCw className={refreshing ? "size-4 animate-spin motion-reduce:animate-none" : "size-4"} />
        <span className="sr-only">Refresh</span>
      </Button>
      <Button type="button" size="sm" onClick={onCreate}>
        <Plus className="size-4" />
        New credential
      </Button>
    </div>
  )
}
