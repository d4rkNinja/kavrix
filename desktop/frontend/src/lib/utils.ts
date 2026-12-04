export { cn } from "cn"

/**
 * Joins the ids of description/help/error elements that are actually rendered
 * into an `aria-describedby` token list. Returns `undefined` when no element
 * is present so the attribute is omitted entirely instead of referencing
 * missing ids.
 */
export function describedBy(
  ...ids: Array<string | null | undefined | false>
): string | undefined {
  const joined = ids
    .filter((id): id is string => typeof id === "string" && id.length > 0)
    .join(" ")
  return joined.length > 0 ? joined : undefined
}
