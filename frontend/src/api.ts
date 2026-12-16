// Thin fetch wrapper. The API shares this address under /api, so sign-in cookies are same-site and sent automatically.
export class ApiError extends Error {
  constructor(public status: number, public detail: unknown, message: string) {
    super(message);
  }
  /** Readable text for a form. Password-rule lists from the server are joined into one line each. */
  get friendly(): string {
    const d = this.detail as { password?: string[] } | string | undefined;
    if (d && typeof d === "object" && Array.isArray(d.password)) return d.password.join(" ");
    return typeof d === "string" ? d : this.message;
  }
}

async function raw(path: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json", ...(init.headers as Record<string, string>) };
  if (init.body && typeof init.body === "string") headers["Content-Type"] = "application/json";
  return fetch(`/api${path}`, { credentials: "same-origin", ...init, headers });
}

let refreshing: Promise<boolean> | null = null;
function refresh(): Promise<boolean> {
  refreshing ??= raw("/auth/refresh", { method: "POST" }).then((r) => r.ok).finally(() => { refreshing = null; });
  return refreshing;
}

export async function api<T = unknown>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  let res = await raw(path, init);
  // Sign-in calls are never repeated (a wrong password must count once). /auth/me is: it is how a reload
  // finds out the short access cookie expired while the 7-day refresh session is still good.
  if (res.status === 401 && retry && (!path.startsWith("/auth/") || path === "/auth/me")) {
    if (await refresh()) res = await raw(path, init);
  }
  if (!res.ok) {
    let detail: unknown = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* body was not JSON */ }
    const msg = typeof detail === "string" ? detail : "Something went wrong. Please try again.";
    throw new ApiError(res.status, detail, msg);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export const post = <T,>(path: string, body?: unknown) =>
  api<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

export type Role = "admin" | "manager" | "viewer";
export interface Me { email: string; role: Role; full_name: string | null; totp_enabled?: boolean; password_changed_at?: string | null }

export const put = <T,>(path: string, body: FormData) => api<T>(path, { method: "PUT", body });
export const del = (path: string) => api<void>(path, { method: "DELETE" });
export const patch = <T,>(path: string, body: unknown) => api<T>(path, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
