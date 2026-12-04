import { FileKey, LockKeyhole, ShieldCheck, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import type { OnboardingBackendProbeState } from "../contracts"

const commitments = [
  {
    icon: LockKeyhole,
    title: "Encrypted before it is stored",
    description:
      "Your vault is encrypted by the Kavrix backend before anything is written. This window never encrypts or stores your secrets.",
  },
  {
    icon: FileKey,
    title: "Independent recovery",
    description:
      "The recovery kit uses an independent passphrase and is verified before setup can complete.",
  },
  {
    icon: ShieldCheck,
    title: "Verified before completion",
    description:
      "Setup finishes only after the owner key, database, recovery kit, and profile are read back and verified.",
  },
]

export function WelcomeStep({
  backendPhase,
}: {
  backendPhase: OnboardingBackendProbeState["phase"]
}) {
  return (
    <div className="flex flex-col gap-6">
      <div className="max-w-2xl space-y-3">
        <p className="text-sm font-medium text-muted-foreground">
          Guided setup
        </p>
        <h2 className="text-2xl font-semibold tracking-tight text-balance">
          Create a verified encrypted foundation, not just a password file.
        </h2>
        <p className="text-sm leading-6 text-muted-foreground">
          Kavrix will guide you through storage, the owner key, a default
          Personal vault, and an independently protected recovery kit. You can
          move backward safely before initialization; no secret is shown in the
          final review.
        </p>
      </div>

      {backendPhase !== "available" ? (
        <Alert>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>The backend is not connected</AlertTitle>
          <AlertDescription>
            The Kavrix backend is not available to this window, so validation
            and initialization cannot run. You can look through the steps and
            fill in the form, but nothing will be created — this window cannot
            validate, encrypt, or complete setup on its own.
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-3 md:grid-cols-3">
        {commitments.map((item) => (
          <section key={item.title} className="rounded-xl border bg-card p-4">
            <div className="mb-3 flex size-9 items-center justify-center rounded-lg bg-secondary text-secondary-foreground">
              <item.icon className="size-4" aria-hidden="true" />
            </div>
            <h3 className="text-sm font-medium">{item.title}</h3>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              {item.description}
            </p>
          </section>
        ))}
      </div>

      <div className="rounded-xl border border-dashed p-4 text-sm leading-6 text-muted-foreground">
        <strong className="font-medium text-foreground">Honest memory boundary:</strong>{" "}
        passphrases exist in this window&rsquo;s memory while you type them. The
        form clears them as soon as initialization finishes or fails, but no
        application can guarantee erasure of every copy made by the operating
        system or the window runtime. They are never written to browser storage.
      </div>
    </div>
  )
}
