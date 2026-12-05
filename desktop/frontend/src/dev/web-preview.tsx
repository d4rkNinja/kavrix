/*
 * Development-only entry point: runs the real desktop UI in a browser against
 * the in-memory IPC mock. Only preview.html loads this module.
 */
import { createRoot } from "react-dom/client"

import "../index.css"
import App from "../App"
import { installMockIpc } from "./mock-ipc"

installMockIpc()

createRoot(document.getElementById("root")!).render(<App />)
