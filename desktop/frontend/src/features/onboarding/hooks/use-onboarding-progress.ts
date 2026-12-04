import { useCallback, useEffect, useRef, useState } from "react"

import type { OnboardingProgressEventPayload } from "../contracts"
import {
  normalizeOnboardingError,
  type OnboardingService,
} from "../service"

export function useOnboardingProgress(
  service: OnboardingService,
  enabled: boolean,
): {
  latestProgress: OnboardingProgressEventPayload | null
  progressSubscriptionError: string | null
  resetProgress: () => void
  beginOperation: (operationId: string) => void
  endOperation: (operationId: string) => void
} {
  const [latestProgress, setLatestProgress] =
    useState<OnboardingProgressEventPayload | null>(null)
  const [progressSubscriptionError, setProgressSubscriptionError] = useState<
    string | null
  >(null)

  const activeOperationRef = useRef<string | null>(null)

  const resetProgress = useCallback(() => {
    setLatestProgress(null)
  }, [])

  const beginOperation = useCallback(
    (operationId: string) => {
      activeOperationRef.current = operationId
      resetProgress()
    },
    [resetProgress],
  )

  const endOperation = useCallback((operationId: string) => {
    if (activeOperationRef.current === operationId) {
      activeOperationRef.current = null
    }
  }, [])

  useEffect(() => {
    if (!enabled || !service.isBackendAvailable()) {
      return
    }

    let cancelled = false
    let unlisten: (() => void) | null = null

    service
      .subscribeProgress((payload) => {
        if (!cancelled && payload.operationId === activeOperationRef.current) {
          setLatestProgress(payload)
        }
      })
      .then((unsubscribe) => {
        if (cancelled) {
          unsubscribe()
          return
        }
        unlisten = unsubscribe
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setProgressSubscriptionError(normalizeOnboardingError(error).message)
        }
      })

    return () => {
      cancelled = true
      unlisten?.()
    }
  }, [enabled, service])

  return {
    latestProgress,
    progressSubscriptionError,
    resetProgress,
    beginOperation,
    endOperation,
  }
}
