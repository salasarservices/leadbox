const rupees = new Intl.NumberFormat("en-IN", { maximumFractionDigits: 0 });
export const inr = (v: number | string) => `₹${rupees.format(Number(v))}`;
export const num = (v: number | string) => Number(v);

export function ago(iso: string, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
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
};
export const actionLabel = (a: string) => ACTIONS[a] ?? a.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const initials = (name: string) => name.replace(/[^A-Za-z ]/g, "").split(" ").filter(Boolean).slice(0, 2).map((p) => p[0]).join("").toUpperCase() || "?";
