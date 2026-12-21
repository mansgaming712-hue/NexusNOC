import { createContext, useContext } from "react";
import type { Me, Tenant } from "./types";

export interface SessionCtx {
  me: Me;
  can: (perm: string) => boolean;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

export const Session = createContext<SessionCtx | null>(null);

export function useSession(): SessionCtx {
  const s = useContext(Session);
  if (!s) throw new Error("no session");
  return s;
}

/** The MSP views (customer list, overview) answer only in a top-level MSP tenant: MSP staff at home, or a super admin
 * switched into an MSP. Not inside a customer, and not in the platform tenant. */
export function worksInMSP(t: Tenant | null | undefined): boolean {
  return !!t && t.msp && t.parent_tenant_id === null;
}
