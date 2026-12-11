import * as React from "react"

const MOBILE_BREAKPOINT = 768

export function useIsMobile() {
  const [isMobile, setIsMobile] = React.useState<boolean | undefined>(undefined)

  React.useEffect(() => {
    const mql = window.matchMedia(`(max-width: ${MOBILE_BREAKPOINT - 1}px)`)
    const onChange = () => {
      setIsMobile(window.innerWidth < MOBILE_BREAKPOINT)
    }
    mql.addEventListener("change", onChange)
    setIsMobile(window.innerWidth < MOBILE_BREAKPOINT)
    return () => mql.removeEventListener("change", onChange)
  }, [])

  return !!isMobile
}
// Docked sidebar <-> mobile sheet hand off where the docked rail becomes
// unusable: the Tauri window minimum is 760px, but a 256px docked sidebar
// would leave a 504px workspace at that size. Below 768px the sheet owns
// navigation and the workspace takes the full window width. Keep the
// sidebar's min-[48rem] display gate in step with this value.
