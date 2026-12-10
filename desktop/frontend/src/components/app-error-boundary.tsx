import { Component } from "react"
import type { ErrorInfo, ReactNode } from "react"
import { TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"

/**
 * Last-resort render boundary. A throw anywhere below it (a malformed engine
 * payload that slipped past a parser, a primitive misuse) must never blank
 * the whole window: the user gets an honest, recoverable panel instead.
 *
 * Recovery is a remount of the child tree (key bump), which re-runs the
 * normal data loads; nothing here retries a failed mutation. The error is
 * logged to the console for diagnosis but never rendered as raw stack text
 * or engine message detail in the primary view.
 */
export class AppErrorBoundary extends Component<
  { children: ReactNode; label?: string },
  { error: Error | null; attempt: number }
> {
  state = { error: null as Error | null, attempt: 0 }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Kavrix render failure", error, info.componentStack)
  }

  render() {
    // Keyed remount: "Try again" clears the error and remounts the subtree
    // so it re-runs its normal loads instead of re-showing the broken tree.
    if (!this.state.error) {
      return <div key={this.state.attempt} className="flex min-h-0 flex-1 flex-col">{this.props.children}</div>
    }
    return (
      <div className="flex min-h-0 flex-1 items-center justify-center p-6" role="alert">
        <div className="w-full max-w-md">
          <Alert variant="destructive">
            <TriangleAlert />
            <AlertTitle>Something went wrong displaying this screen.</AlertTitle>
            <AlertDescription className="grid gap-3">
              <span>
                Your vault stays encrypted and locked to the engine; no data was changed by the display
                failure. {this.props.label ? `${this.props.label} ` : ""}Try again to reload the screen.
                If it keeps failing, lock the vault and reopen Kavrix.
              </span>
              <span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => this.setState((current) => ({ error: null, attempt: current.attempt + 1 }))}
                >
                  Try again
                </Button>
              </span>
            </AlertDescription>
          </Alert>
        </div>
      </div>
    )
  }
}
