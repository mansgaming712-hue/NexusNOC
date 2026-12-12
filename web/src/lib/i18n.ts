// Interface language: English (default) and Bahasa Indonesia.
//
// Strings are keyed by their English text, so an untranslated string falls back
// to English instead of showing a key. Placeholders use {name}. Measured values,
// device names and API text are never translated.
import { useSyncExternalStore } from "react";
import { ID } from "./i18n-id";

export type Lang = "en" | "id";
export const LANGS: { value: Lang; label: string; short: string }[] = [
  { value: "en", label: "English", short: "EN" },
  { value: "id", label: "Bahasa Indonesia", short: "ID" },
];

const KEY = "nexusnoc.lang";
const DICTS: Record<Lang, Record<string, string>> = { en: {}, id: ID };

/** Picks the stored choice first, then the browser's preferred languages. */
export function detectLang(stored: string | null | undefined, preferred: readonly string[] = []): Lang {
  if (stored === "en" || stored === "id") return stored;
  for (const p of preferred) {
    const base = p.toLowerCase().split("-")[0];
    if (base === "id" || base === "in" || base === "ms") return "id";
    if (base === "en") return "en";
  }
  return "en";
}

function initial(): Lang {
  let stored: string | null = null;
  try {
    stored = typeof localStorage === "undefined" ? null : localStorage.getItem(KEY);
  } catch {
    /* storage may be blocked */
  }
  const prefs = typeof navigator === "undefined" ? [] : navigator.languages?.length ? navigator.languages : [navigator.language];
  return detectLang(stored, prefs.filter(Boolean));
}

let current: Lang = initial();
const listeners = new Set<() => void>();
syncDocument();

function syncDocument() {
  if (typeof document !== "undefined") document.documentElement.lang = current;
}

export function getLang(): Lang {
  return current;
}

export function setLang(l: Lang) {
  if (l === current) return;
  current = l;
  try {
    localStorage.setItem(KEY, l);
  } catch {
    /* ignore */
  }
  syncDocument();
  listeners.forEach((f) => f());
}

function subscribe(f: () => void) {
  listeners.add(f);
  return () => listeners.delete(f);
}

/** Re-renders the caller when the language changes. Use it near the root. */
export function useLang(): Lang {
  return useSyncExternalStore(subscribe, getLang, getLang);
}

export function translate(lang: Lang, s: string, vars?: Record<string, string | number>): string {
  const out = DICTS[lang][s] ?? s;
  if (!vars) return out;
  return out.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}

/** Translates an English UI string into the current language. */
export function t(s: string, vars?: Record<string, string | number>): string {
  return translate(current, s, vars);
}
