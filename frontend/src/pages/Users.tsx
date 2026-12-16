import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, patch, post, type Role } from "../api";
import { useAuth } from "../auth";
import { cap, dateLong, initials, parseTime } from "../format";

export interface UserRow {
  id: string; email: string; full_name: string | null; role: Role; is_active: boolean;
  totp_enabled: boolean; has_password: boolean; locked: boolean; created_at: string; created_by: string | null;
}
interface Invite { invite_token: string; invite_url: string | null; invite_expires_at: string }
const ROLES: Role[] = ["viewer", "manager", "admin"];
const ROLE_HELP: Record<Role, string> = {
  viewer: "Can see leads and the dashboard.",
  manager: "Can also create and edit leads, comment and attach policy copies.",
  admin: "Can also archive leads and manage users. Must use an authenticator app.",
};
const DOMAIN = "@salasarservices.com";
const errText = (e: unknown) => (e instanceof ApiError ? e.friendly : "Something went wrong. Please try again.");
const linkFor = (i: Invite) => i.invite_url ?? `${window.location.origin}/accept-invite?token=${i.invite_token}`;
const expiry = (iso: string) => {
  const d = parseTime(iso);
  return `${dateLong(d.toISOString())}, ${d.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hour12: false })}`;
};

/** Plain-language account state, most urgent first. */
export function stateOf(u: UserRow): { label: string; tone: "ok" | "wait" | "off" | "warn" } {
  if (!u.is_active) return { label: "Deactivated", tone: "off" };
  if (u.locked) return { label: "Locked", tone: "warn" };
  if (!u.has_password) return { label: "Invitation pending", tone: "wait" };
  if (u.role === "admin" && !u.totp_enabled) return { label: "Authenticator needed", tone: "wait" };
  return { label: "Active", tone: "ok" };
}
const TONES = { ok: ["rgba(122,193,67,.18)", "#4f8a1f"], wait: ["rgba(0,112,192,.12)", "var(--mid)"], warn: ["rgba(26,58,143,.14)", "var(--blue)"], off: ["rgba(77,77,77,.10)", "var(--slate)"] } as const;
const State = ({ u }: { u: UserRow }) => { const s = stateOf(u); const [bg, fg] = TONES[s.tone];
  return <span className="pill" style={{ background: bg, color: fg }}>{s.label}</span>; };

function Modal({ title, onClose, children }: { title: string; onClose(): void; children: ReactNode }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
      style={{ position: "fixed", inset: 0, background: "rgba(26,58,143,.28)", backdropFilter: "blur(4px)", display: "grid", placeItems: "center", padding: 16, zIndex: 50 }}>
      <div role="dialog" aria-modal="true" aria-labelledby="um-title" className="card" style={{ width: "min(520px,100%)", maxHeight: "92vh", overflow: "auto", padding: 0 }}>
        <div style={{ background: "var(--grad)", color: "#fff", padding: "16px 22px", display: "flex", alignItems: "center" }}>
          <h2 id="um-title" style={{ margin: 0, fontSize: 18, flex: 1, overflowWrap: "anywhere" }}>{title}</h2>
          <button type="button" onClick={onClose} aria-label="Close" style={{ border: 0, background: "rgba(255,255,255,.2)", color: "#fff", borderRadius: 8, width: 28, height: 28, cursor: "pointer" }}>×</button>
        </div>
        <div style={{ padding: "18px 22px 20px" }}>{children}</div>
      </div>
    </div>
  );
}

/** Shows a one-time link once, with a copy button. The link is never stored in the browser. */
function LinkBox({ invite, who }: { invite: Invite; who: string }) {
  const [copied, setCopied] = useState(false);
  const url = linkFor(invite);
  return (
    <div role="status" style={{ border: "1px dashed var(--green)", borderRadius: 12, padding: "12px 14px", background: "rgba(122,193,67,.10)" }}>
      <b style={{ color: "var(--blue)" }}>One-time link for {who}</b>
      <p className="mut" style={{ margin: "4px 0 8px" }}>Send it to them directly, for example on Teams. It works once and expires on {expiry(invite.invite_expires_at)}. It will not be shown again.</p>
      <input readOnly value={url} aria-label="One-time link" onFocus={(e) => e.target.select()} className="mono"
        style={{ width: "100%", border: "1px solid var(--line2)", borderRadius: 10, padding: "8px 10px", background: "#fff", fontSize: 12 }} />
      <button type="button" className="btn p" style={{ marginTop: 10 }}
        onClick={() => void navigator.clipboard?.writeText(url).then(() => setCopied(true), () => setCopied(false))}>{copied ? "Copied" : "Copy link"}</button>
    </div>
  );
}

function InviteForm({ onClose }: { onClose(): void }) {
  const qc = useQueryClient();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [error, setError] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => post<Invite & { user: UserRow }>("/users", { email: email.trim().toLowerCase(), full_name: name.trim() || null, role }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
    onError: (e) => setError(errText(e)),
  });
  function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!email.trim().toLowerCase().endsWith(DOMAIN)) return setError(`Use a ${DOMAIN} email address.`);
    create.mutate();
  }
  return (
    <Modal title={create.data ? "Invitation ready" : "Invite a colleague"} onClose={onClose}>
      {create.data ? (
        <><LinkBox invite={create.data} who={create.data.user.email} />
          <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 14 }}><button className="btn" onClick={onClose}>Done</button></div></>
      ) : (
        <form onSubmit={submit} noValidate>
          {error && <div className="err" role="alert">{error}</div>}
          <label className="field"><span>Work email</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder={`name${DOMAIN}`} autoFocus required /></label>
          <label className="field"><span>Full name (optional)</span>
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} /></label>
          <label className="field"><span>Role</span>
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r} value={r}>{cap(r)}</option>)}</select></label>
          <p className="mut" style={{ marginTop: -6 }}>{ROLE_HELP[role]}</p>
          <div style={{ display: "flex", gap: 10, justifyContent: "flex-end", marginTop: 14 }}>
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
            <button className="btn p" disabled={create.isPending}>{create.isPending ? "Creating…" : "Create invitation"}</button>
          </div>
        </form>
      )}
    </Modal>
  );
}

function Manage({ u, self, onClose }: { u: UserRow; self: boolean; onClose(): void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(u.full_name ?? "");
  const [role, setRole] = useState<Role>(u.role);
  const [confirm, setConfirm] = useState<null | "deactivate" | "reset">(null);
  const [done, setDone] = useState<string | null>(null);
  const [invite, setInvite] = useState<Invite | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["users"] });
  const act = useMutation({
    mutationFn: async (kind: "save" | "activate" | "deactivate" | "unlock" | "reset" | "invite") => {
      if (kind === "save") return patch(`/users/${u.id}`, { full_name: name.trim() || null, role });
      if (kind === "activate" || kind === "deactivate") return patch(`/users/${u.id}`, { is_active: kind === "activate" });
      if (kind === "unlock") return post(`/users/${u.id}/unlock`);
      if (kind === "reset") return post(`/users/${u.id}/reset-authenticator`);
      setInvite(await post<Invite>(`/users/${u.id}/invite`));
    },
    onSuccess: (_d, kind) => {
      setConfirm(null); refresh();
      setDone({ save: "Changes saved." + (role !== u.role ? " Their open sessions were signed out." : ""), activate: "Account reactivated.",
        deactivate: "Account deactivated and signed out everywhere.", unlock: "Account unlocked.",
        reset: "Authenticator removed. They will set up a new one at their next sign-in.", invite: null }[kind]);
    },
  });
  const changed = name.trim() !== (u.full_name ?? "") || role !== u.role;
  const row = { display: "flex", gap: 8, flexWrap: "wrap" as const, alignItems: "center", marginTop: 10 };
  return (
    <Modal title={u.full_name || u.email} onClose={onClose}>
      <p className="mut" style={{ marginTop: 0 }}>{u.email} · <State u={u} /></p>
      {act.isError && <div className="err" role="alert">{errText(act.error)}</div>}
      {done && <div className="ok" role="status">{done}</div>}
      {invite && <div style={{ marginBottom: 12 }}><LinkBox invite={invite} who={u.email} /></div>}

      <label className="field"><span>Full name</span><input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} /></label>
      <label className="field"><span>Role</span>
        <select value={role} onChange={(e) => setRole(e.target.value as Role)} disabled={self}>{ROLES.map((r) => <option key={r} value={r}>{cap(r)}</option>)}</select></label>
      <p className="mut" style={{ marginTop: -6 }}>{self ? "You cannot change your own role." : ROLE_HELP[role]}</p>
      <button className="btn p" disabled={!changed || act.isPending} onClick={() => act.mutate("save")}>Save changes</button>

      <h3 style={{ margin: "20px 0 0", fontSize: 13 }}>Access</h3>
      <div style={row}>
        {u.is_active && <button className="btn" onClick={() => act.mutate("invite")} disabled={act.isPending}>{u.has_password ? "Send password reset link" : "New invitation link"}</button>}
        {u.locked && u.is_active && <button className="btn" onClick={() => act.mutate("unlock")} disabled={act.isPending}>Unlock</button>}
        {u.totp_enabled && !self && confirm !== "reset" && <button className="btn" onClick={() => setConfirm("reset")}>Reset authenticator</button>}
        {!self && u.is_active && confirm !== "deactivate" && <button className="btn" onClick={() => setConfirm("deactivate")}>Deactivate</button>}
        {!u.is_active && <button className="btn" onClick={() => act.mutate("activate")} disabled={act.isPending}>Reactivate</button>}
      </div>
      {confirm && (
        <div role="alert" style={{ ...row, padding: "10px 12px", borderRadius: 12, background: "rgba(26,58,143,.07)" }}>
          <span style={{ flex: "1 1 100%" }}>{confirm === "deactivate"
            ? "Deactivate this account? They are signed out everywhere and cannot sign in until reactivated. Their leads and comments stay."
            : "Remove their authenticator? They must set up a new one before they can sign in again."}</span>
          <button className="btn p" onClick={() => act.mutate(confirm)} disabled={act.isPending}>{confirm === "deactivate" ? "Yes, deactivate" : "Yes, reset"}</button>
          <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
        </div>)}
      <p className="mut" style={{ marginTop: 14, fontSize: 11 }}>Added {dateLong(u.created_at)}{u.created_by ? ` by ${u.created_by}` : ""}. Every change here is recorded in the audit log.</p>
    </Modal>
  );
}

export default function Users() {
  const { user } = useAuth();
  const q = useQuery({ queryKey: ["users"], queryFn: () => api<UserRow[]>("/users") });
  const [inviting, setInviting] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const open = q.data?.find((u) => u.id === openId);
  const rows = [...(q.data ?? [])].sort((a, b) => Number(b.is_active) - Number(a.is_active) || ROLES.indexOf(b.role) - ROLES.indexOf(a.role) || a.email.localeCompare(b.email));
  return (
    <>
      <div className="head">
        <div><h1>Users &amp; roles</h1><p className="mut">Only {DOMAIN} addresses can be added. New people get a one-time link to choose their password.</p></div>
        <div className="sp" />
        <button className="btn p" onClick={() => setInviting(true)}>+ Invite colleague</button>
      </div>
      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        {q.isLoading && <p className="empty" role="status">Loading users…</p>}
        {q.isError && <div className="empty" role="alert"><b>Users could not be loaded.</b> <button className="btn" onClick={() => void q.refetch()}>Try again</button></div>}
        {q.data && (
          <div style={{ overflowX: "auto" }}>
            <table>
              <thead><tr><th>Person</th><th>Role</th><th>Status</th><th>Authenticator</th><th>Added</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>{rows.map((u) => (
                <tr key={u.id} style={{ opacity: u.is_active ? 1 : 0.6 }}>
                  <td><div className="who"><div className="av" aria-hidden="true">{initials(u.full_name || u.email.split("@")[0])}</div>
                    <div><b style={{ color: "var(--blue)" }}>{u.full_name || u.email.split("@")[0]}</b>{u.email === user?.email && <span className="mut"> (you)</span>}<br /><span className="mut">{u.email}</span></div></div></td>
                  <td>{cap(u.role)}</td>
                  <td><State u={u} /></td>
                  <td>{u.totp_enabled ? "On" : <span className="mut">{u.role === "admin" ? "Required" : "Off"}</span>}</td>
                  <td className="mut">{dateLong(u.created_at)}</td>
                  <td style={{ textAlign: "right" }}><button className="btn" onClick={() => setOpenId(u.id)} aria-label={`Manage ${u.email}`}>Manage</button></td>
                </tr>))}</tbody>
            </table>
          </div>)}
      </div>
      {inviting && <InviteForm onClose={() => setInviting(false)} />}
      {open && <Manage u={open} self={open.email === user?.email} onClose={() => setOpenId(null)} />}
    </>
  );
}
