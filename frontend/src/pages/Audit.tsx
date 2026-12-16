import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { shown } from "../components/History";
import { actionLabel, parseTime } from "../format";

interface AuditRow {
  id: number; at: string; actor: string | null; actor_name: string | null; action: string; entity: string | null;
  entity_id: string | null; ip: string | null; warning: boolean; summary: string | null;
  changes: Record<string, { from: string | null; to: string | null }>;
}
const PAGE = 50;
const CATEGORIES: [string, string][] = [["all", "Everything"], ["leads", "Leads"], ["users", "Users"], ["sign_in", "Sign-ins"], ["warnings", "Warnings"]];
const FIELDS: Record<string, string> = { lead_date: "Lead date", company_name: "Company", contact_name: "Contact", contact_email: "Email",
  contact_phone: "Phone", product_type: "Product", status: "Status", allocated_to_name: "Allocated to", net_premium: "Net premium", brokerage_received: "Brokerage" };
const when = (iso: string) => parseTime(iso).toLocaleString("en-IN", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });

export default function Audit() {
  const [sp, setSp] = useSearchParams();
  const category = sp.get("category") ?? "all";
  const actor = sp.get("actor") ?? "";
  const q = sp.get("q") ?? "";
  const from = sp.get("from") ?? "";
  const to = sp.get("to") ?? "";
  const page = Math.max(1, Number(sp.get("page") ?? 1) || 1);
  const [box, setBox] = useState(q);

  const set = (patch: Record<string, string | null>, keepPage = false) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) (v ? next.set(k, v) : next.delete(k));
    if (!keepPage) next.delete("page");
    setSp(next, { replace: true });
  };
  useEffect(() => {
    if (box === q) return;
    const t = setTimeout(() => set({ q: box.trim() || null }), 300);
    return () => clearTimeout(t);
  });

  const filters = new URLSearchParams();
  if (category !== "all") filters.set("category", category);
  if (actor) filters.set("actor", actor);
  if (q) filters.set("q", q);
  if (from) filters.set("date_from", from);
  if (to) filters.set("date_to", to);
  const paged = new URLSearchParams(filters); paged.set("limit", String(PAGE)); paged.set("offset", String((page - 1) * PAGE));

  const list = useQuery({ queryKey: ["audit", filters.toString(), page], queryFn: () => api<{ total: number; items: AuditRow[] }>(`/audit?${paged}`), placeholderData: keepPreviousData });
  const people = useQuery({ queryKey: ["audit", "actors"], queryFn: () => api<{ email: string; name: string | null }[]>("/audit/actors"), staleTime: 60_000 });
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));
  const filtered = category !== "all" || actor || q || from || to;

  return (
    <>
      <div className="head">
        <div><h1>Audit log</h1><p className="mut">Every sign-in, lead change and user change, newest first. Read-only: entries cannot be edited or removed here.</p></div>
        <div className="sp" />
        <a className="btn" href={`/api/audit/export.csv?${filters}`} download>Download CSV</a>
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 14, flexWrap: "wrap" }}>
        <div className="seg" role="group" aria-label="Type">
          {CATEGORIES.map(([k, label]) => <button key={k} className={category === k ? "on" : ""} aria-pressed={category === k} onClick={() => set({ category: k === "all" ? null : k })}>{label}</button>)}
        </div>
        <div className="sp" />
        <label className="field" style={{ margin: 0, flex: "0 0 230px" }}>
          <select aria-label="Person" value={actor} onChange={(e) => set({ actor: e.target.value || null })}>
            <option value="">Everyone</option>
            {people.data?.map((p) => <option key={p.email} value={p.email}>{p.name ? `${p.name} (${p.email})` : p.email}</option>)}
          </select></label>
        <label className="search" style={{ flex: "0 0 220px", maxWidth: 220 }}>
          <input aria-label="Search the log" value={box} onChange={(e) => setBox(e.target.value)} placeholder="Lead ID, email or action" /></label>
        <label className="btn" style={{ padding: "5px 10px" }}>From&nbsp;<input type="date" aria-label="From date" value={from} max={to || undefined} onChange={(e) => set({ from: e.target.value || null })} style={{ border: 0, background: "none", font: "inherit", color: "inherit" }} /></label>
        <label className="btn" style={{ padding: "5px 10px" }}>To&nbsp;<input type="date" aria-label="To date" value={to} min={from || undefined} onChange={(e) => set({ to: e.target.value || null })} style={{ border: 0, background: "none", font: "inherit", color: "inherit" }} /></label>
        {filtered && <button className="btn" onClick={() => { setBox(""); setSp({}, { replace: true }); }}>Clear filters</button>}
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        {list.isLoading && <p className="empty" role="status">Loading the log…</p>}
        {list.isError && <div className="empty" role="alert"><b>The log could not be loaded.</b> <button className="btn" onClick={() => void list.refetch()}>Try again</button></div>}
        {list.data?.items.length === 0 && <p className="empty">No entries match these filters.</p>}
        {list.data && list.data.items.length > 0 && (
          <div style={{ overflowX: "auto", opacity: list.isPlaceholderData ? .6 : 1 }}>
            <table>
              <thead><tr><th>When</th><th>Who</th><th>What</th><th>Record</th><th>Details</th><th>IP address</th></tr></thead>
              <tbody>{list.data.items.map((r) => {
                const changes = Object.entries(r.changes);
                return (
                  <tr key={r.id} style={r.warning ? { background: "rgba(26,58,143,.06)" } : undefined}>
                    <td className="mut" style={{ whiteSpace: "nowrap" }}>{when(r.at)}</td>
                    <td>{r.actor_name ? <><b style={{ color: "var(--blue)" }}>{r.actor_name}</b><br /><span className="mut">{r.actor}</span></> : (r.actor ?? <span className="mut">Unknown</span>)}</td>
                    <td>{r.warning ? <span className="pill" style={{ background: "rgba(26,58,143,.14)", color: "var(--blue)" }}>⚠ {actionLabel(r.action)}</span> : actionLabel(r.action)}</td>
                    <td>{r.entity === "lead" && r.entity_id ? <Link to={`/leads?q=${encodeURIComponent(r.entity_id)}`}>{r.entity_id}</Link> : (r.entity_id ?? <span className="mut">—</span>)}</td>
                    <td style={{ maxWidth: 380 }}>
                      {changes.length > 0 ? (
                        <ul style={{ margin: 0, paddingLeft: 16 }}>{changes.map(([f, c]) => (
                          <li key={f} style={{ overflowWrap: "anywhere" }}>{FIELDS[f] ?? f}: <span className="mut">{shown(f, c.from)}</span> → <b>{shown(f, c.to)}</b></li>))}</ul>
                      ) : <span className={r.summary ? "" : "mut"}>{r.summary ?? "—"}</span>}
                    </td>
                    <td className="mut mono" style={{ fontSize: 11.5 }}>{r.ip ?? "—"}</td>
                  </tr>);
              })}</tbody>
            </table>
          </div>)}
        {list.data && total > 0 && (
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "12px 16px", borderTop: "1px solid var(--line)" }}>
            <span className="mut">Showing {(page - 1) * PAGE + 1}–{Math.min(page * PAGE, total)} of {total}</span>
            <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <button className="btn" disabled={page <= 1} onClick={() => set({ page: String(page - 1) }, true)} aria-label="Previous page">‹</button>
              <span className="num">Page {page} of {pages}</span>
              <button className="btn" disabled={page >= pages} onClick={() => set({ page: String(page + 1) }, true)} aria-label="Next page">›</button>
            </span>
          </div>)}
      </div>
    </>
  );
}
