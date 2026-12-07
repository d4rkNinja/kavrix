/*
 * Development-only entry point: runs the real desktop UI in a browser against
 * the in-memory IPC mock. Only preview.html loads this module.
 */
import { createRoot } from "react-dom/client"

import "../index.css"
import "../features/appearance/fonts.css"
import App from "../App"
import { AppearanceProvider } from "../features/appearance/provider"
import { installMockIpc } from "./mock-ipc"

installMockIpc()

createRoot(document.getElementById("root")!).render(
  <AppearanceProvider>
    <App />
  </AppearanceProvider>,
)
