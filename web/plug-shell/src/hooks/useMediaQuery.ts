import { useEffect, useState } from "react";

/** Matches the `desk:` Tailwind breakpoint (56.25rem / 900px). */
export const DESKTOP_QUERY = "(min-width: 900px)";

function matches(query: string, fallback: boolean) {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia(query).matches
    : fallback;
}

export function useMediaQuery(query: string, fallback = true) {
  const [value, setValue] = useState(() => matches(query, fallback));
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia(query);
    const update = () => setValue(mql.matches);
    update();
    mql.addEventListener?.("change", update);
    return () => mql.removeEventListener?.("change", update);
  }, [query]);
  return value;
}

/** True at >= 900px. Desktop when matchMedia is unavailable (e.g. tests). */
export const useIsDesktop = () => useMediaQuery(DESKTOP_QUERY, true);
