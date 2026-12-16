const rupees = new Intl.NumberFormat("en-IN", { maximumFractionDigits: 0 });
export const inr = (v: number | string) => `₹${rupees.format(Number(v))}`;
export const num = (v: number | string) => Number(v);

/** The API sends UTC. A time with no zone marker is read as UTC, not as the browser's local time. */
export const parseTime = (iso: string) => new Date(/(Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`);

export function ago(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - parseTime(iso).getTime()) / 1000));
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return d === 1 ? "Yesterday" : `${d} days ago`;
}

export function delta(value: number | string, previous: number | string, prevLabel: string, money = false): { text: string; up: boolean } {
  const v = num(value), p = num(previous);
  if (p === 0) return { text: v === 0 ? `no change ${prevLabel}` : `new ${prevLabel}`, up: v > 0 };
  if (money) {
    const pct = Math.round(((v - p) / p) * 100);
    return { text: `${pct >= 0 ? "+" : ""}${pct}% ${prevLabel}`, up: pct >= 0 };
  }
  const diff = v - p;
  return { text: diff === 0 ? `same ${prevLabel}` : `${diff > 0 ? "+" : ""}${diff} ${prevLabel}`, up: diff >= 0 };
}

const ACTIONS: Record<string, string> = {
  lead_created: "Lead created", lead_updated: "Lead updated", lead_archived: "Lead archived", lead_restored: "Lead restored",
  comment_added: "Comment added", comment_edited: "Comment edited", comment_deleted: "Comment deleted",
  policy_uploaded: "Policy copy uploaded", policy_downloaded: "Policy copy downloaded", policy_deleted: "Policy copy removed",
  login_ok: "Signed in", login_failed: "Wrong email or password", login_totp_failed: "Wrong authenticator code",
  login_blocked_locked: "Sign-in blocked (locked)", refresh_reuse_detected: "Suspicious session reuse",
  invite_accepted: "Invitation accepted", password_changed: "Password changed", password_change_failed: "Password change failed",
  totp_enrol_started: "Authenticator set-up started", totp_enrolled: "Authenticator set up",
  user_created: "User invited", user_updated: "User changed", invite_issued: "New invitation link",
  user_unlocked: "User unlocked", authenticator_reset: "Authenticator reset",
};
export const actionLabel = (a: string) => ACTIONS[a] ?? a.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const initials = (name: string) => name.replace(/[^A-Za-z ]/g, "").split(" ").filter(Boolean).slice(0, 2).map((p) => p[0]).join("").toUpperCase() || "?";

const longDate = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "long", year: "numeric" });
export const dateLong = (isoDate: string) => longDate.format(new Date(`${isoDate.slice(0, 10)}T00:00:00`)); // calendar date, no zone
export const money = (v: string | number | null | undefined) => (v === null || v === undefined || v === "" ? "—" : inr(v));
export const fileSize = (bytes: number) => (bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1048576).toFixed(1)} MB`);
