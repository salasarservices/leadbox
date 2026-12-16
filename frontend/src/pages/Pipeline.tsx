import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type DragEvent, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, api, post } from "../api";
import { can, useAuth } from "../auth";
import LeadPanel from "../components/LeadPanel";
import { StatusPill } from "../components/Status";
import { cap, initials, money } from "../format";
import { STATUSES } from "../types";

export interface Card {
  id: string; lead_id: string; lead_date: string; company_name: string | null; contact_name: string | null;
  product_type: string | null; allocated_to_name: string | null; net_premium: string | null; updated_at: string;
  has_policy: boolean; idle_days: number; stale: boolean;
}
export interface Column { status: string; count: number; premium_total: string; items: Card[] }
export interface Board { columns: Column[]; products: string[]; people: string[]; stale_days: number }

const NEEDS_PERSON = ["allocated", "interested", "closed"];
interface Pending { card: Card; from: string; to: string; ask: "person" | "detach" | null }
const age = (d: number) => (d <= 0 ? "today" : `${d} d`);

export default function Pipeline() {
  const { user } = useAuth();
  const canMove = can(user, "manager");
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const product = sp.get("product") ?? "", person = sp.get("person") ?? "", month = sp.get("month") ?? "";
  const staleOnly = sp.get("stale") === "1", selected = sp.get("lead");
  const [showLost, setShowLost] = useState(false);
  const [pending, setPending] = useState<Pending | null>(null);
  const [notice, setNotice] = useState<{ text: string; lead?: string; error?: boolean } | null>(null);
  const [dragging, setDragging] = useState<string | null>(null);
  const [over, setOver] = useState<string | null>(null);

  const set = (k: string, v: string | null) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const params = new URLSearchParams();
  if (product) params.set("product", product);
  if (person) params.set("allocated_to", person);
  if (month) params.set("month", month);
  if (staleOnly) params.set("stale_only", "true");
  const key = ["leads", "board", params.toString()];   // under "leads", so every lead edit refreshes the board
  const board = useQuery({ queryKey: key, queryFn: () => api<Board>(`/pipeline?${params}`) });

  const move = useMutation({
    mutationFn: (m: { card: Card; from: string; to: string; allocated_to_name?: string; comment?: string; confirm?: boolean }) =>
      post(`/pipeline/${m.card.id}/move`, { from_status: m.from, to_status: m.to, allocated_to_name: m.allocated_to_name || null,
        comment: m.comment || null, confirm_policy_detach: !!m.confirm }),
    onMutate: async (m) => {     // move the card at once; put it back if the server says no
      await qc.cancelQueries({ queryKey: key });
      const before = qc.getQueryData<Board>(key);
      if (before) qc.setQueryData<Board>(key, { ...before, columns: before.columns.map((c) => {
        if (c.status === m.from) return { ...c, count: c.count - 1, items: c.items.filter((i) => i.id !== m.card.id) };
        if (c.status === m.to) return { ...c, count: c.count + 1, items: [{ ...m.card, allocated_to_name: m.allocated_to_name || m.card.allocated_to_name, idle_days: 0, stale: false }, ...c.items] };
        return c;
      }) });
      return { before };
    },
    onError: (e, m, ctx) => {
      if (ctx?.before) qc.setQueryData(key, ctx.before);
      if (e instanceof ApiError && e.status === 409 && /policy_detach/.test(e.message)) { setPending({ card: m.card, from: m.from, to: m.to, ask: "detach" }); return; }
      setNotice({ text: e instanceof ApiError ? e.friendly : "The lead could not be moved. Please try again.", error: true });
    },
    onSuccess: (_d, m) => {
      setPending(null);
      setNotice(m.to === "closed" && !m.card.has_policy
        ? { text: `${m.card.lead_id} is closed. Attach the policy copy when you have it.`, lead: m.card.id }
        : { text: `${m.card.lead_id} moved to ${cap(m.to)}.` });
    },
    onSettled: () => { void qc.invalidateQueries({ queryKey: ["leads"] }); void qc.invalidateQueries({ queryKey: ["lead"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }); },
  });

  const request = (card: Card, from: string, to: string) => {
    if (from === to || move.isPending) return;
    setNotice(null);
    if (NEEDS_PERSON.includes(to) && !card.allocated_to_name) return setPending({ card, from, to, ask: "person" });
    if (from === "closed" && card.has_policy) return setPending({ card, from, to, ask: "detach" });
    move.mutate({ card, from, to });
  };

  const onDrop = (e: DragEvent, to: string) => {
    e.preventDefault(); setOver(null); setDragging(null);
    const [id, from] = e.dataTransfer.getData("text/plain").split("|");
    const card = board.data?.columns.find((c) => c.status === from)?.items.find((i) => i.id === id);
    if (card) request(card, from, to);
  };

  const filtered = product || person || month || staleOnly;
  return (
    <>
      <div className="head">
        <div><h1>Pipeline</h1>
          <p className="mut">{canMove ? "Drag a card to change its stage, or use the stage menu on the card. Every move is recorded in the lead's History."
            : "A view of every open lead by stage. Managers and admins can move cards."}</p></div>
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 14, flexWrap: "wrap" }}>
        <label className="field" style={{ margin: 0, flex: "0 0 190px" }}>
          <select aria-label="Product" value={product} onChange={(e) => set("product", e.target.value || null)}>
            <option value="">All products</option>{board.data?.products.map((p) => <option key={p}>{p}</option>)}
          </select></label>
        <label className="field" style={{ margin: 0, flex: "0 0 190px" }}>
          <select aria-label="Allocated to" value={person} onChange={(e) => set("person", e.target.value || null)}>
            <option value="">Allocated to anyone</option><option value="__none__">Unassigned</option>
            {board.data?.people.map((p) => <option key={p}>{p}</option>)}
          </select></label>
        <label className="btn" style={{ padding: "5px 10px" }}>Month&nbsp;<input type="month" aria-label="Month" value={month} onChange={(e) => set("month", e.target.value || null)} style={{ border: 0, background: "none", font: "inherit", color: "inherit" }} /></label>
        <button className={`btn${staleOnly ? " p" : ""}`} aria-pressed={staleOnly} onClick={() => set("stale", staleOnly ? null : "1")}>
          Stale only{board.data ? ` (no update in ${board.data.stale_days}+ days)` : ""}</button>
        {filtered && <button className="btn" onClick={() => setSp(selected ? { lead: selected } : {}, { replace: true })}>Clear filters</button>}
      </div>

      {notice && (
        <div className={notice.error ? "err" : "card"} role={notice.error ? "alert" : "status"} style={{ display: "flex", gap: 10, alignItems: "center", padding: "10px 14px", marginBottom: 12 }}>
          <span>{notice.text}</span><span className="sp" />
          {notice.lead && <button className="btn" onClick={() => set("lead", notice.lead!)}>Open lead</button>}
          <button className="btn" aria-label="Dismiss" onClick={() => setNotice(null)}>×</button>
        </div>)}

      {board.isLoading && <p className="empty" role="status">Loading the pipeline…</p>}
      {board.isError && <div className="empty" role="alert"><b>The pipeline could not be loaded.</b> <button className="btn" onClick={() => void board.refetch()}>Try again</button></div>}
      {board.data && (
        <div className="board" style={{ gridTemplateColumns: showLost ? "repeat(5,minmax(220px,1fr))" : "repeat(4,minmax(220px,1fr)) 150px" }}>
          {board.data.columns.map((col) => {
            const lostClosed = col.status === "lost" && !showLost;
            return (
              <section key={col.status} aria-label={`${cap(col.status)}: ${col.count} leads`}
                className={`col${over === col.status ? " over" : ""}`}
                onDragOver={canMove ? (e) => { e.preventDefault(); setOver(col.status); } : undefined}
                onDragLeave={() => setOver((o) => (o === col.status ? null : o))}
                onDrop={canMove ? (e) => onDrop(e, col.status) : undefined}>
                <header>
                  <StatusPill s={col.status} />
                  <span className="mut num" style={{ marginLeft: "auto" }}>{col.count}{lostClosed ? "" : ` · ${Number(col.premium_total) ? money(col.premium_total) : "₹—"}`}</span>
                </header>
                {lostClosed ? (
                  <div className="mut" style={{ fontSize: 12, padding: "6px 2px" }}>
                    Lost leads are folded away to keep the board readable.
                    <button className="btn" style={{ marginTop: 8, width: "100%" }} onClick={() => setShowLost(true)}>Show {col.count}</button>
                  </div>
                ) : (
                  <div className="cards">
                    {col.items.length === 0 && <p className="mut" style={{ fontSize: 12, textAlign: "center", padding: "14px 0" }}>{canMove ? "Drop a lead here" : "No leads"}</p>}
                    {col.items.map((c) => (
                      <article key={c.id} className={`lcard${dragging === c.id ? " dragging" : ""}${selected === c.id ? " on" : ""}`}
                        draggable={canMove} onDragStart={(e) => { e.dataTransfer.setData("text/plain", `${c.id}|${col.status}`); e.dataTransfer.effectAllowed = "move"; setDragging(c.id); }}
                        onDragEnd={() => { setDragging(null); setOver(null); }}>
                        <button className="lcard-open" onClick={() => set("lead", c.id)} aria-label={`Open ${c.lead_id}`}>
                          <span style={{ display: "flex", justifyContent: "space-between" }}><b className="lid">{c.lead_id}</b><span className="mut">{age(c.idle_days)}</span></span>
                          <span className="co">{c.company_name || c.contact_name || "—"}</span>
                          <span className="mut">{c.product_type || "No product"}</span>
                          <span style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 6 }}>
                            <b className="num">{money(c.net_premium)}</b><span className="sp" />
                            {c.allocated_to_name ? <span className="av" style={{ width: 24, height: 24, fontSize: 10 }} title={c.allocated_to_name}>{initials(c.allocated_to_name)}</span> : <span className="mut" style={{ fontSize: 11 }}>Unassigned</span>}
                          </span>
                          {c.stale && <span className="flag warn">No update {c.idle_days} d</span>}
                          {col.status === "closed" && <span className={`flag${c.has_policy ? " ok" : " warn"}`}>{c.has_policy ? "Policy copy ✓" : "Policy copy needed"}</span>}
                        </button>
                        {canMove && (
                          <select className="lcard-move" aria-label={`Move ${c.lead_id} to`} value={col.status} disabled={move.isPending}
                            onChange={(e) => request(c, col.status, e.target.value)}>
                            {STATUSES.map((s) => <option key={s} value={s}>{s === col.status ? `Stage: ${cap(s)}` : `Move to ${cap(s)}`}</option>)}
                          </select>)}
                      </article>))}
                    {col.count > col.items.length && <p className="mut" style={{ fontSize: 11.5, textAlign: "center" }}>Showing the {col.items.length} most recently updated of {col.count}. Use filters to narrow.</p>}
                    {col.status === "lost" && <button className="btn" onClick={() => setShowLost(false)}>Fold away</button>}
                  </div>)}
              </section>);
          })}
        </div>)}

      {pending && <MoveDialog p={pending} busy={move.isPending} onCancel={() => setPending(null)}
        onConfirm={(extra) => move.mutate({ card: pending.card, from: pending.from, to: pending.to, ...extra })} />}
      {selected && (
        <div className="drawer"><LeadPanel key={selected} id={selected} onClose={() => set("lead", null)} /></div>)}
    </>
  );
}

function MoveDialog({ p, busy, onCancel, onConfirm }: { p: Pending; busy: boolean; onCancel(): void;
  onConfirm(x: { allocated_to_name?: string; comment?: string; confirm?: boolean }): void }) {
  const [name, setName] = useState(p.card.allocated_to_name ?? "");
  const [comment, setComment] = useState("");
  const [err, setErr] = useState("");
  const needsPerson = NEEDS_PERSON.includes(p.to) && !p.card.allocated_to_name;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (needsPerson && !name.trim()) return setErr("Name the person this lead is allocated to.");
    onConfirm({ allocated_to_name: needsPerson ? name.trim() : undefined, comment: comment.trim() || undefined, confirm: p.ask === "detach" || p.card.has_policy });
  };
  return (
    <div style={{ position: "fixed", inset: 0, background: "rgba(26,58,143,.28)", backdropFilter: "blur(4px)", display: "grid", placeItems: "center", padding: 16, zIndex: 60 }}
      onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onCancel(); }}>
      <form role="dialog" aria-modal="true" aria-labelledby="mv-h" className="card" onSubmit={submit} style={{ width: "min(420px,100%)", padding: 20 }}
        onKeyDown={(e) => { if (e.key === "Escape" && !busy) onCancel(); }}>
        <h2 id="mv-h" style={{ marginTop: 0, fontSize: 17 }}>Move {p.card.lead_id} to {cap(p.to)}</h2>
        {p.ask === "detach" && <p className="err" role="alert">This lead has a policy copy. Policy copies are kept only on closed leads, so moving it to {cap(p.to)} will remove the copy from this lead.</p>}
        {needsPerson && (
          <label className="field"><span>Allocated to</span>
            <input autoFocus value={name} onChange={(e) => { setName(e.target.value); setErr(""); }} maxLength={120} aria-invalid={!!err} aria-describedby={err ? "mv-err" : undefined} /></label>)}
        {err && <div id="mv-err" className="err" role="alert" style={{ marginTop: -6 }}>{err}</div>}
        <label className="field"><span>Add a comment (optional)</span>
          <textarea rows={2} value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} /></label>
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end", marginTop: 12 }}>
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>Cancel</button>
          <button className="btn p" disabled={busy} autoFocus={!needsPerson}>{busy ? "Moving…" : p.ask === "detach" ? "Move and remove copy" : `Move to ${cap(p.to)}`}</button>
        </div>
      </form>
    </div>);
}
