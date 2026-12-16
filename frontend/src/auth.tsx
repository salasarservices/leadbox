import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, post, type Me, type Role } from "./api";

interface AuthState {
  user: Me | null;
  loading: boolean;
  signIn(email: string, password: string, totp?: string): Promise<void>;
  signOut(): Promise<void>;
}
const Ctx = createContext<AuthState | null>(null);
const RANK: Record<Role, number> = { viewer: 0, manager: 1, admin: 2 };

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api<Me>("/auth/me").then(setUser).catch(() => setUser(null)).finally(() => setLoading(false));
  }, []);

  const signIn = useCallback(async (email: string, password: string, totp?: string) => {
    setUser(await post<Me>("/auth/login", { email, password, totp_code: totp || null }));
  }, []);
  const signOut = useCallback(async () => {
    await post("/auth/logout").catch(() => undefined);
    setUser(null);
  }, []);

  const value = useMemo(() => ({ user, loading, signIn, signOut }), [user, loading, signIn, signOut]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth must be used inside AuthProvider");
  return v;
}

/** True when the signed-in person has at least this role. Hiding a control is a convenience; the API enforces the rule. */
export const can = (user: Me | null, min: Role) => !!user && RANK[user.role] >= RANK[min];
