/** Safe, secret-free usage metadata a credential details pane may render. */
export interface CredentialUsageEvent {
  id: string
  eventType: string
  status: string
  timestamp: string
  executionId?: string
  projectId?: string
  environmentId?: string
  agentId?: string
}

/**
 * Narrow read-only usage port. The projects service implements it over the
 * encrypted usage collection; credential code never opens storage itself and
 * never requests decrypted values.
 */
export interface CredentialUsageReader {
  listCredentialUsage(credentialId: string, limit?: number): Promise<CredentialUsageEvent[]>
}
