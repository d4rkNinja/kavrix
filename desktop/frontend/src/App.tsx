import { LockKeyhole, ShieldCheck, TerminalSquare } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Separator } from "@/components/ui/separator"

const foundations = [
  {
    icon: TerminalSquare,
    title: "One Rust engine",
    description:
      "CLI, TUI, and desktop interfaces must call the same typed application services.",
  },
  {
    icon: LockKeyhole,
    title: "No frontend authority",
    description:
      "React renders typed outcomes only. Rust owns validation, authorization, cryptography, and storage.",
  },
  {
    icon: ShieldCheck,
    title: "Explicit secret handling",
    description:
      "Secret-bearing screens require narrow IPC contracts, redacted defaults, and documented webview memory limits.",
  },
]

function App() {
  return (
    <main className="min-h-screen bg-background text-foreground">
      <section className="mx-auto flex min-h-screen w-full max-w-6xl flex-col justify-center gap-8 px-6 py-10">
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">Kavrix desktop foundation</Badge>
            <Badge variant="outline">React + TypeScript + shadcn/ui</Badge>
          </div>
          <div className="max-w-3xl space-y-3">
            <h1 className="text-4xl font-semibold tracking-tight text-balance md:text-5xl">
              A security-first desktop shell, before any privileged integration.
            </h1>
            <p className="text-base leading-7 text-muted-foreground md:text-lg">
              This workspace is the approved presentation layer for the future
              Tauri desktop interface. It is not yet connected to vault,
              credential, policy, grant, agent, recovery, or execution services.
            </p>
          </div>
        </div>

        <Alert>
          <ShieldCheck />
          <AlertTitle>Integration boundary</AlertTitle>
          <AlertDescription>
            Tauri IPC remains governed by ADR 0006 and the single-package spike.
            Until that evidence exists, this frontend must not imply operational
            access to secrets or privileged workflows.
          </AlertDescription>
        </Alert>

        <div className="grid gap-4 md:grid-cols-3">
          {foundations.map((item) => (
            <Card key={item.title}>
              <CardHeader>
                <div className="mb-2 flex size-9 items-center justify-center rounded-lg bg-secondary text-secondary-foreground">
                  <item.icon className="size-4" aria-hidden="true" />
                </div>
                <CardTitle>{item.title}</CardTitle>
                <CardDescription>{item.description}</CardDescription>
              </CardHeader>
            </Card>
          ))}
        </div>

        <Card size="sm">
          <CardHeader>
            <CardTitle>Current implementation status</CardTitle>
            <CardDescription>
              Presentation scaffold only; no secret-bearing workflow is enabled.
            </CardDescription>
          </CardHeader>
          <Separator />
          <CardContent className="grid gap-3 pt-4 text-sm text-muted-foreground md:grid-cols-3">
            <span>63 shadcn/ui component modules installed</span>
            <span>Typecheck, lint, unit test, and production build gates configured</span>
            <span>All business operations remain owned by Rust services</span>
          </CardContent>
        </Card>
      </section>
    </main>
  )
}

export default App
