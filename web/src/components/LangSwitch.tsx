import { LANGS, setLang, t, useLang } from "../lib/i18n";
import { Icon } from "./Icons";

/** Language switch shown in the top bar, on the landing page and on sign-in. */
export function LangSwitch() {
  const lang = useLang();
  const next = LANGS.find((l) => l.value !== lang)!;
  return (
    <button className="btn ghost sm lang-switch" onClick={() => setLang(next.value)} aria-label={t("Change language to {lang}", { lang: next.label })} title={next.label}>
      <Icon name="globe" />
      <span aria-hidden="true">{LANGS.find((l) => l.value === lang)!.short}</span>
    </button>
  );
}
