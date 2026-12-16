import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import LeadForm from "../components/LeadForm";
import LeadPanel from "../components/LeadPanel";
import { can, useAuth } from "../auth";
import { StatusPill } from "../components/Status";
import { ago, initials, money } from "../format";
import { STATUSES, type LeadPage } from "../types";

const PAGE = 25;

export default function Leads({ archived = false }: { archived?: boolean }) {
  const { user } = useAuth();
  const [creating, setCreating] = useState(false);
  const [sp, setSp] = useSearchParams();
  const status = sp.get("status") ?? "all";
  const month = sp.get("month") ?? "";
  const q = sp.get("q") ?? "";
  const page = Math.max(1, Number(sp.get("page") ?? 1) || 1);
  const selected = sp.get("lead");
  const [box, setBox] = useState(q);

  const set = (patch: Record<string, string | null>, keepPage = false) => {
    const next = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) (v ? next.set(k, v) : next.delete(k));
    if (!keepPage) next.delete("page");
    setSp(next, { replace: true });
  };

  useEffect(() => {            // wait for a pause in typing before searching
    if (box === q) return;
    const t = setTimeout(() => set({ q: box.trim() || null }), 300);
    return () => clearTimeout(t);
  });

  const params = new URLSearchParams({ limit: String(PAGE), offset: String((page - 1) * PAGE) });
  if (status !== "all") params.set("status", status);
  if (month) params.set("month", month);
  if (q) params.set("search", q);
  if (archived) params.set("archived", "true");
  const list = useQuery({ queryKey: ["leads", archived, status, month, q, page], queryFn: () => api<LeadPage>(`/leads?${params}`), placeholderData: keepPreviousData });
  const counts = useQuery({ queryKey: ["dashboard", "counts"], queryFn: () => api<{ status_counts: Record<string, number> }>("/dashboard?period=month") });

  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));
  const allCount = counts.data && !archived ? Object.values(counts.data.status_counts).reduce((a, b) => a + b, 0) : null;
  const chips: [string, string, number | null][] = [["all", "All", allCount], ...STATUSES.map((s): [string, string, number | null] => [s, s[0].toUpperCase() + s.slice(1), archived ? null : counts.data?.status_counts[s] ?? null])];
  const select = (id: string | null) => set({ lead: id }, true);

  return (
    <>
      <div className="head">
        <div><h1>{archived ? "Archive" : "All leads"}</h1><p className="mut">{archived ? "Archived leads are read-only. An admin can restore one." : "Filter, search and open any lead without leaving the list."}</p></div>
        <div className="sp" />
        {!archived && can(user, "manager") && <button className="btn p" onClick={() => setCreating(true)}>+ New lead</button>}
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 14, flexWrap: "wrap" }}>
        <div className="seg" role="group" aria-label="Status">
          {chips.map(([k, label, n]) => (
            <button key={k} className={status === k ? "on" : ""} aria-pressed={status === k} onClick={() => set({ status: k === "all" ? null : k })}>
              {label}{n !== null && <>{" "}<span className="num" style={{ opacity: .75 }}>{n}</span></>}</button>))}
        </div>
        <div className="sp" />
        <label className="search" style={{ maxWidth: 280 }}>
          <input aria-label="Search leads" value={box} onChange={(e) => setBox(e.target.value)} placeholder="Search name, company, phone, email" /></label>
        <label className="btn" style={{ padding: "5px 12px" }}>Month&nbsp;
          <input type="month" value={month} onChange={(e) => set({ month: e.target.value || null })} aria-label="Month" style={{ border: 0, background: "none", font: "inherit", color: "inherit" }} /></label>
        {(status !== "all" || month || q) && <button className="btn" onClick={() => { setBox(""); setSp(selected ? { lead: selected } : {}, { replace: true }); }}>Clear filters</button>}
      </div>

      <div className="grid" style={{ gridTemplateColumns: selected ? "minmax(0,1fr) 372px" : "minmax(0,1fr)" }}>
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          {list.isError && <div className="empty" role="alert"><b>The leads could not be loaded.</b> <button className="btn" onClick={() => void list.refetch()}>Try again</button></div>}
          {list.isLoading && <p className="empty" role="status">Loading leads…</p>}
          {list.data && list.data.items.length === 0 && <p className="empty">{archived ? "No archived leads." : "No leads match these filters."}</p>}
          {list.data && list.data.items.length > 0 && (
            <div style={{ overflowX: "auto", opacity: list.isPlaceholderData ? .6 : 1 }}>
              <table>
                <thead><tr><th>Lead ID</th><th>Company</th><th>Status</th><th>Allocated to</th><th>Net premium</th><th>Updated</th></tr></thead>
                <tbody>
                  {list.data.items.map((l) => (
                    <tr key={l.id} onClick={() => select(l.id)} aria-selected={selected === l.id}
                      style={{ cursor: "pointer", background: selected === l.id ? "rgba(26,58,143,.07)" : undefined }}>
                      <td><button onClick={(e) => { e.stopPropagation(); select(l.id); }} style={{ border: 0, background: "none", font: "inherit", fontWeight: 700, color: "var(--blue)", cursor: "pointer", padding: 0 }}>{l.lead_id}</button></td>
                      <td><span>{l.company_name || l.contact_name || "—"}</span><br /><span className="mut">{l.product_type ?? "No product"}</span></td>
                      <td><StatusPill s={l.status} /></td>
                      <td>{l.allocated_to_name ? <div className="who"><div className="av" style={{ width: 24, height: 24, fontSize: 9.5 }} aria-hidden="true">{initials(l.allocated_to_name)}</div>{l.allocated_to_name}</div> : <span className="mut">Unassigned</span>}</td>
                      <td className="num">{money(l.net_premium)}</td>
                      <td className="mut">{ago(l.updated_at)}</td>
                    </tr>))}
                </tbody>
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
        {creating && <LeadForm onClose={() => setCreating(false)} onSaved={(id) => { setCreating(false); select(id); }} />}
        {selected && <LeadPanel key={selected} id={selected} onClose={() => select(null)} />}
      </div>
    </>
  );
}
