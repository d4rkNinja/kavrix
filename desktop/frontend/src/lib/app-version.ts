/**
 * Single source for the pre-auth version label.
 *
 * The footer on the unlock screen is the only place a version is shown
 * before authentication, so it must never come from vault metadata.
 * `import.meta.env.VITE_APP_VERSION` is stamped from the root `Cargo.toml`
 * package version by the release build (see `scripts`/`vite.config.ts`
 * `define`); the literal fallback keeps dev and preview honest when no
 * build stamp is present.
 */
const raw = import.meta.env.VITE_APP_VERSION as string | undefined

export const APP_VERSION_LABEL: string =
  typeof raw === "string" && raw.trim().length > 0 ? `v${raw.trim().replace(/^v/i, "")}` : "v0.1.0"
