import { useState } from "react";
import { ApiError, post } from "../lib/api";
import { useGet } from "../lib/hooks";
import { t } from "../lib/i18n";
import { navigate } from "../lib/router";
import { useSession } from "../lib/session";
import type { SwitchableTenants } from "../lib/types";

/** localStorage key written on every switch; the other tabs of the session reload when it changes. */
export const TENANT_SWITCH_KEY = "noctower.tenant-switch";

/** Moves this browser session into another tenant (or back home), then reloads so no page keeps the old tenant's data. */
export async function enterTenant(id: number, then = "/overview") {
  await post("/api/v1/auth/tenant", { tenant_id: id });
  try {
    // The switch is the whole session's: tell the other tabs, which still show the old tenant.
    localStorage.setItem(TENANT_SWITCH_KEY, String(Date.now()));
  } catch {
    /* storage unavailable: those tabs keep acting in their own tenant (see pinTenant) */
  }
  navigate(then);
  window.location.reload();
}

/** Roles that can work in more than their own tenant. Everyone else gets no switcher at all. */
export function canSwitchTenants(role: string): boolean {
  return role === "super_admin" || role === "msp_admin" || role === "msp_operator";
}

/**
 * Tenant switcher in the top bar. The list comes from the server, which offers a
 * super admin every tenant and MSP staff only their own customers.
 */
export function TenantSwitch() {
  const s = useSession();
  const q = useGet<SwitchableTenants>(canSwitchTenants(s.me.user.role) ? "/api/v1/auth/tenants" : null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const list = q.data?.tenants ?? [];
  if (list.length < 2) return null;
  return (
    <label className="tenant-switch">
      <span className="sr-only">{t("Working in tenant")}</span>
      <select
        value={s.me.tenant.id}
        disabled={busy}
        title={err || t("Working in tenant")}
        aria-invalid={err ? true : undefined}
        onChange={async (e) => {
          setBusy(true);
          setErr("");
          try {
            await enterTenant(Number(e.target.value));
          } catch (e2) {
            setErr(e2 instanceof ApiError ? e2.message : String(e2));
            setBusy(false);
            q.reload();
          }
        }}
      >
        {list.map((x) => (
          <option key={x.id} value={x.id}>
            {x.home ? t("{name} (your tenant)", { name: x.name }) : x.name}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Banner shown on every page while the session works in a tenant other than the user's own. */
export function TenantBanner() {
  const s = useSession();
  const [busy, setBusy] = useState(false);
  if (!s.me.switched) return null;
  return (
    <div className="tenant-bar" role="status">
      <span>{t("You are working in {tenant}. Changes you make apply to this tenant.", { tenant: s.me.tenant.name })}</span>
      <button
        className="btn sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await enterTenant(s.me.home_tenant_id);
          } catch {
            setBusy(false);
          }
        }}
      >
        {t("Back to your tenant")}
      </button>
    </div>
  );
}
