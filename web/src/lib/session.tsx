import { createContext, useContext } from "react";
import type { Me } from "./types";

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
