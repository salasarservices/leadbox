import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import History from "./History";
import LeadForm from "./LeadForm";
import { api, ApiError, del, post, put } from "../api";
import { can, useAuth } from "../auth";
import { ago, dateLong, fileSize, initials, money } from "../format";
import type { LeadDetail } from "../types";
import { StatusPill } from "./Status";

type Tab = "details" | "comments" | "allocation" | "policy" | "history";

function Fact({ k, v }: { k: string; v: string | null | undefined }) {
  return <div><div className="mut" style={{ fontSize: 10.5, textTransform: "uppercase", letterSpacing: ".08em" }}>{k}</div>
    <b style={{ color: "var(--blue)", fontWeight: 500 }}>{v || "—"}</b></div>;
}
const errText = (e: unknown) => (e instanceof ApiError ? e.friendly : "Something went wrong. Please try again.");

function Comments({ lead }: { lead: LeadDetail }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const add = useMutation({
    mutationFn: () => post(`/leads/${lead.id}/comments`, { body: text }),
    onSuccess: () => { setText(""); void qc.invalidateQueries({ queryKey: ["lead", lead.id] }); void qc.invalidateQueries({ queryKey: ["leads"] }); },
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (text.trim()) add.mutate(); };
  return (
    <div style={{ padding: "6px 18px 18px" }}>
      {can(user, "manager") && !lead.is_archived && (
        <form onSubmit={submit} style={{ margin: "10px 0 6px" }}>
          <label className="field" style={{ marginBottom: 8 }}><span>Add a comment</span>
            <textarea value={text} onChange={(e) => setText(e.target.value)} maxLength={5000} rows={3} style={{ width: "100%", font: "inherit", border: "1px solid var(--line2)", borderRadius: 11, padding: "9px 12px", background: "rgba(255,255,255,.8)" }} /></label>
          {add.isError && <div className="err" role="alert">{errText(add.error)}</div>}
          <button className="btn p" disabled={add.isPending || !text.trim()}>{add.isPending ? "Posting…" : "Post comment"}</button>
        </form>)}
      {lead.comments.length === 0 && <p className="mut" style={{ paddingTop: 10 }}>No comments yet.</p>}
      {lead.comments.map((c) => (
        <div key={c.id} style={{ display: "flex", gap: 10, padding: "11px 0", borderTop: "1px solid var(--line)" }}>
          <div className="av" aria-hidden="true">{initials(c.created_by?.split("@")[0] ?? "?")}</div>
          <div style={{ flex: 1, minWidth: 0 }}><b style={{ color: "var(--blue)" }}>{c.created_by ?? "Unknown"}</b> <span className="mut">· {ago(c.created_at)}</span>
            <div style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{c.body}</div></div>
        </div>))}
    </div>
  );
}

function Policy({ lead }: { lead: LeadDetail }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const doc = lead.documents[0];
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["lead", lead.id] }); void qc.invalidateQueries({ queryKey: ["leads"] }); };
  const upload = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return put(`/leads/${lead.id}/policy`, fd); },
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: () => del(`/leads/${lead.id}/policy`), onSuccess: refresh });
  const editable = can(user, "manager") && !lead.is_archived;
  const err = upload.error ?? remove.error;
  return (
    <div style={{ padding: "14px 18px 18px" }}>
      {err && <div className="err" role="alert">{errText(err)}</div>}
      {doc ? (
        <div style={{ border: "1px dashed var(--green)", borderRadius: 12, padding: "10px 12px", background: "rgba(122,193,67,.10)" }}>
          <b style={{ color: "var(--blue)", overflowWrap: "anywhere" }}>{doc.file_name}</b>
          <div className="mut">{fileSize(doc.size_bytes)} · checksum checked on every download</div>
          <div style={{ display: "flex", gap: 8, marginTop: 10, flexWrap: "wrap" }}>
            <a className="btn g" href={`/api/leads/${lead.id}/policy/download`}>Download</a>
            {editable && <button className="btn" onClick={() => input.current?.click()} disabled={upload.isPending}>Replace</button>}
            {editable && <button className="btn" onClick={() => remove.mutate()} disabled={remove.isPending}>Remove</button>}
          </div>
        </div>
      ) : (
        <p className="mut">{lead.status === "closed" ? "No policy copy has been attached yet." : "A policy copy can be attached once the lead is closed."}</p>
      )}
      {!doc && editable && lead.status === "closed" && <button className="btn p" style={{ marginTop: 10 }} onClick={() => input.current?.click()} disabled={upload.isPending}>{upload.isPending ? "Uploading…" : "Attach policy copy"}</button>}
      <input ref={input} type="file" accept="application/pdf,image/jpeg,image/png" hidden aria-label="Choose policy copy"
        onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ""; }} />
      <p className="mut" style={{ marginTop: 10, fontSize: 11 }}>PDF, JPEG or PNG up to 10 MB. If the status moves away from Closed, the copy is detached.</p>
    </div>
  );
}

function Actions({ lead, onEdit }: { lead: LeadDetail; onEdit(): void }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState(false);
  const toggle = useMutation({
    mutationFn: () => post(`/leads/${lead.id}/${lead.is_archived ? "restore" : "archive"}`),
    onSuccess: () => { setConfirm(false); void qc.invalidateQueries({ queryKey: ["lead"] }); void qc.invalidateQueries({ queryKey: ["leads"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }); },
  });
  const edit = can(user, "manager") && !lead.is_archived, admin = can(user, "admin");
  if (!edit && !admin) return null;
  return (
    <div style={{ padding: "10px 18px 0", display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
      {edit && <button className="btn" onClick={onEdit}>Edit lead</button>}
      {admin && !confirm && <button className="btn" onClick={() => (lead.is_archived ? toggle.mutate() : setConfirm(true))} disabled={toggle.isPending}>{lead.is_archived ? "Restore lead" : "Archive"}</button>}
      {admin && confirm && (
        <span role="alert" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span className="mut">Archive this lead?</span>
          <button className="btn p" onClick={() => toggle.mutate()} disabled={toggle.isPending}>Yes, archive</button>
          <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
        </span>)}
      {toggle.isError && <span className="err" role="alert">{errText(toggle.error)}</span>}
    </div>
  );
}

export default function LeadPanel({ id, onClose }: { id: string; onClose(): void }) {
  const [tab, setTab] = useState<Tab>("details");
  const [editing, setEditing] = useState(false);
  const q = useQuery({ queryKey: ["lead", id], queryFn: () => api<LeadDetail>(`/leads/${id}`) });
  const lead = q.data;
  const tabs: [Tab, string][] = [["details", "Details"], ["comments", `Comments${lead ? ` ${lead.comments.length}` : ""}`], ["allocation", "Allocation"], ["policy", "Policy"], ["history", "History"]];
  return (
    <aside className="card" style={{ padding: 0, position: "sticky", top: 78, alignSelf: "start", overflow: "hidden" }} aria-label="Lead details">
      {q.isLoading && <p className="empty" role="status">Loading…</p>}
      {q.isError && <div className="empty" role="alert">This lead could not be loaded. <button className="btn" onClick={onClose}>Close</button></div>}
      {lead && (
        <>
          <div className="panel-head" style={{ background: "var(--grad)", color: "#fff", padding: "16px 18px", position: "relative" }}>
            <button onClick={onClose} aria-label="Close panel" style={{ position: "absolute", right: 12, top: 10, border: 0, background: "rgba(255,255,255,.2)", color: "#fff", borderRadius: 8, width: 26, height: 26, cursor: "pointer" }}>×</button>
            <div style={{ opacity: .9, fontSize: 11 }}>{lead.lead_id}{lead.is_archived ? " · Archived" : ""}</div>
            <div style={{ fontSize: 17, fontWeight: 700, lineHeight: 1.3, paddingRight: 28 }}>{lead.company_name || lead.contact_name || "Unnamed lead"}</div>
            <div style={{ marginTop: 6 }}><StatusPill s={lead.status} /></div>
          </div>
          <Actions lead={lead} onEdit={() => setEditing(true)} />
          <div role="tablist" style={{ display: "flex", gap: 0, padding: "10px 8px 0", borderBottom: "1px solid var(--line)", overflowX: "auto", scrollbarWidth: "none" }}>
            {tabs.map(([k, label]) => (
              <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
                style={{ border: 0, background: "none", font: "inherit", padding: "7px 8px", whiteSpace: "nowrap", flex: "none", fontWeight: 600, fontSize: 12, cursor: "pointer", color: tab === k ? "var(--blue)" : "var(--slate)", borderBottom: tab === k ? "2px solid var(--blue)" : "2px solid transparent" }}>{label}</button>))}
          </div>
          {tab === "details" && (
            <div style={{ padding: "14px 18px 18px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px 14px" }}>
              <Fact k="Product" v={lead.product_type} /><Fact k="Allocated to" v={lead.allocated_to_name} />
              <Fact k="Contact" v={lead.contact_name} /><Fact k="Phone" v={lead.contact_phone} />
              <Fact k="Email" v={lead.contact_email} /><Fact k="Lead date" v={dateLong(lead.lead_date)} />
              <Fact k="Net premium" v={money(lead.net_premium)} /><Fact k="Brokerage" v={money(lead.brokerage_received)} />
              <Fact k="Updated" v={ago(lead.updated_at)} />
            </div>)}
          {tab === "comments" && <Comments lead={lead} />}
          {tab === "allocation" && (
            <div style={{ padding: "12px 18px 18px" }}>
              {lead.allocations.length === 0 && <p className="mut">No allocation history yet.</p>}
              {[...lead.allocations].sort((a, b) => b.seq - a.seq).map((a) => (
                <div key={a.seq} style={{ display: "flex", gap: 11, padding: "8px 0" }}>
                  <div style={{ width: 10, height: 10, borderRadius: "50%", border: "2px solid var(--mid)", marginTop: 6, flex: "none" }} />
                  <div><b style={{ color: "var(--blue)" }}>{a.to_name ? `${a.from_name ?? "—"} → ${a.to_name}` : `Allocated to ${a.from_name ?? "—"}`}</b>
                    <br /><span className="mut">{a.edited_at ? dateLong(a.edited_at) : "Date not recorded"}{a.edited_by ? ` · by ${a.edited_by}` : ""}</span></div>
                </div>))}
            </div>)}
          {tab === "policy" && <Policy lead={lead} />}
          {tab === "history" && <History leadId={lead.id} />}
          {editing && <LeadForm lead={lead} onClose={() => setEditing(false)} onSaved={() => setEditing(false)} />}
        </>)}
    </aside>
  );
}
