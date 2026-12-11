import { useEffect, useState } from "react"
import { invoke, isTauri } from "@tauri-apps/api/core"
import { getCurrentWindow } from "@tauri-apps/api/window"
import { Copy, Info, Menu, Minus, Moon, Square, Sun, X } from "lucide-react"

import { KavrixMark } from "@/components/kavrix-mark"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { useColorTheme } from "@/features/appearance/hooks/use-color-theme"
import { NotificationsButton } from "@/features/notifications/NotificationsButton"
import { requestSettingsNavigation } from "@/features/settings-navigation"
import { cn } from "@/lib/utils"

const CONTROL_CLASS =
  "inline-flex w-11 items-center justify-center text-muted-foreground transition-colors focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none motion-reduce:transition-none"
const CONTROL_HOVER_CLASS = "hover:bg-hover hover:text-foreground"

/**
 * In-app window chrome replacing the native caption.
 *
 * The window is undecorated, so dragging and the window actions are explicit
 * here and the bar keeps the app's own theme on every platform.
 */
export function AppTitleBar({ className }: { className?: string }) {
  // `isTauri()` is also true under the development IPC mock (preview.html),
  // which has no window plugin; resolve the window defensively so the
  // browser preview renders without window controls instead of crashing.
  const appWindow = (() => {
    if (!isTauri()) return null
    try {
      return getCurrentWindow()
    } catch {
      return null
    }
  })()
  const [maximized, setMaximized] = useState(false)
  const { theme, toggleTheme } = useColorTheme()
  const nextTheme = theme === "dark" ? "light" : "dark"
  const themeLabel = `Switch to ${nextTheme} theme`

  useEffect(() => {
    if (!appWindow) return
    let disposed = false
    const sync = () => {
      appWindow
        .isMaximized()
        .then((value) => {
          if (!disposed) setMaximized(value)
        })
        .catch(() => {})
    }
    sync()
    const unlisten = appWindow.onResized(sync)
    return () => {
      disposed = true
      unlisten.then((stop) => stop()).catch(() => {})
    }
  }, [appWindow])

  const act = (action: "minimize" | "toggle" | "close") => {
    if (!appWindow) return
    if (action === "minimize") void appWindow.minimize()
    else if (action === "toggle") void appWindow.toggleMaximize()
    else {
      // Explicit user close goes through the Rust lifecycle gate
      // (`desktop_request_close`) so implicit close requests can never
      // terminate the app silently. Only call the window close as a
      // fallback when IPC is unavailable (dev preview).
      void invoke("desktop_request_close").catch(() => {
        if (appWindow) void appWindow.close()
      })
    }
  }

  return (
    <header
      data-tauri-drag-region
      onDoubleClick={() => act("toggle")}
      className={cn(
        "flex h-(--shell-titlebar-height) shrink-0 items-center gap-2 bg-background pl-3 select-none",
        className,
      )}
    >
      {/* Mark only: the sidebar header owns the wordmark in the unlocked
          workspace (one identity owner per shell state). The titlebar mark
          covers locked/onboarding states where no sidebar exists. */}
      <div className="pointer-events-none flex items-center gap-2" data-slot="titlebar-mark">
        <KavrixMark className="size-4 text-foreground" />
      </div>
      <div data-tauri-drag-region className="h-full flex-1" />
      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="Application menu"
              onDoubleClick={(event) => event.stopPropagation()}
            />
          }
        >
          <Menu aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-48">
          <DropdownMenuItem onClick={() => requestSettingsNavigation("about")}>
            <Info aria-hidden="true" /> About Kavrix
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => requestSettingsNavigation("updates")}>
            Updates
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => requestSettingsNavigation("database")}>
            Settings
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <NotificationsButton />
      <TooltipProvider delay={150}>
        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label={themeLabel}
                className="mr-1"
                onClick={toggleTheme}
                onDoubleClick={(event) => event.stopPropagation()}
              />
            }
          >
            {theme === "dark" ? (
              <Sun aria-hidden="true" />
            ) : (
              <Moon aria-hidden="true" />
            )}
          </TooltipTrigger>
          <TooltipContent side="bottom">{themeLabel}</TooltipContent>
        </Tooltip>
      </TooltipProvider>
      {appWindow ? (
        <div
          className="flex h-full items-stretch"
          onDoubleClick={(event) => event.stopPropagation()}
        >
          <button
            type="button"
            aria-label="Minimize window"
            className={cn(CONTROL_CLASS, CONTROL_HOVER_CLASS)}
            onClick={() => act("minimize")}
          >
            <Minus className="size-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            aria-label={maximized ? "Restore window" : "Maximize window"}
            className={cn(CONTROL_CLASS, CONTROL_HOVER_CLASS)}
            onClick={() => act("toggle")}
          >
            {maximized ? (
              <Copy className="size-3" aria-hidden="true" />
            ) : (
              <Square className="size-3" aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            aria-label="Close window"
            className={cn(CONTROL_CLASS, "hover:bg-destructive hover:text-destructive-foreground")}
            onClick={() => act("close")}
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      ) : null}
    </header>
  )
}
