export type Theme = "light" | "dark" | "system";

const KEY = "noctower.theme";
const LEGACY_KEY = "nexusnoc.theme";

export function loadTheme(): Theme {
  try {
    const v = localStorage.getItem(KEY) ?? localStorage.getItem(LEGACY_KEY);
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    /* storage may be blocked */
  }
  return "system";
}

export function applyTheme(t: Theme) {
  const root = document.documentElement;
  if (t === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", t);
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* ignore */
  }
}
