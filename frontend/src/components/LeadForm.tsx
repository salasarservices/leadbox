import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, patch, post } from "../api";
import { cap } from "../format";
import { STATUSES, type LeadDetail } from "../types";

interface Dup { id: string; lead_id: string; contact_name: string | null; company_name: string | null; status: string }
interface Values {
  lead_date: string; company_name: string; contact_name: string; contact_phone: string; contact_email: string;
  product_type: string; status: string; allocated_to_name: string; net_premium: string; brokerage_received: string; comment: string;
}
const todayIso = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const blank = (): Values => ({ lead_date: todayIso(), company_name: "", contact_name: "", contact_phone: "", contact_email: "", product_type: "", status: "fresh", allocated_to_name: "", net_premium: "", brokerage_received: "", comment: "" });
const fromLead = (l: LeadDetail): Values => ({
  lead_date: l.lead_date.slice(0, 10), company_name: l.company_name ?? "", contact_name: l.contact_name ?? "", contact_phone: l.contact_phone ?? "",
  contact_email: l.contact_email ?? "", product_type: l.product_type ?? "", status: l.status, allocated_to_name: l.allocated_to_name ?? "",
  net_premium: l.net_premium ?? "", brokerage_received: l.brokerage_received ?? "", comment: "",
});
const AMOUNT = /^\d{1,14}(\.\d{1,2})?$/;
const clean = (s: string) => s.replace(/[,\s₹]/g, "");

/** Checks the form; returns a message per field. Exported so the rules can be tested on their own. */
export function validate(v: Values): Partial<Record<keyof Values, string>> {
  const e: Partial<Record<keyof Values, string>> = {};
  if (!v.lead_date) e.lead_date = "Choose the lead date.";
  if (!v.company_name.trim() && !v.contact_name.trim()) e.company_name = "Enter a company or a contact name.";
  if (v.contact_email.trim() && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v.contact_email.trim())) e.contact_email = "Enter a valid email address.";
  for (const k of ["net_premium", "brokerage_received"] as const) if (v[k].trim() && !AMOUNT.test(clean(v[k]))) e[k] = "Use numbers only, for example 250000 or 250000.50.";
  if (["allocated", "interested", "closed"].includes(v.status) && !v.allocated_to_name.trim()) e.allocated_to_name = "Name the person this lead is allocated to.";
  return e;
}

function Row({ label, error, children, id }: { label: string; error?: string; children: ReactNode; id: string }) {
  return <div className="field" style={{ marginBottom: 12 }}><label htmlFor={id}><span>{label}</span></label>{children}
    {error && <div className="err" id={`${id}-err`} role="alert" style={{ marginTop: 4 }}>{error}</div>}</div>;
}

export default function LeadForm({ lead, onClose, onSaved }: { lead?: LeadDetail; onClose(): void; onSaved(id: string): void }) {
  const qc = useQueryClient();
  const [v, setV] = useState<Values>(lead ? fromLead(lead) : blank());
  const [errors, setErrors] = useState<ReturnType<typeof validate>>({});
  const [dups, setDups] = useState<Dup[]>([]);
  const first = useRef<HTMLInputElement>(null);
  const set = (k: keyof Values) => (e: { target: { value: string } }) => setV((p) => ({ ...p, [k]: e.target.value }));
  const people = useQuery({ queryKey: ["dashboard", "counts"], queryFn: () => api<{ status_counts: Record<string, number>; team: { name: string }[] }>("/dashboard?period=month"), staleTime: 60_000 });

  useEffect(() => { first.current?.focus(); }, []);
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);

  async function checkDuplicates() {          // only on a new lead; a shared phone or email is the signal, not the name
    if (lead) return;
    const p = new URLSearchParams();
    if (v.contact_phone.trim()) p.set("phone", v.contact_phone.trim());
    if (v.contact_email.trim()) p.set("email", v.contact_email.trim());
    if (!p.size) return setDups([]);
    try { setDups(await api<Dup[]>(`/leads/duplicates?${p}`)); } catch { setDups([]); }
  }

  const save = useMutation({
    mutationFn: () => {
      const body = {
        lead_date: v.lead_date, company_name: v.company_name, contact_name: v.contact_name, contact_phone: v.contact_phone, contact_email: v.contact_email,
        product_type: v.product_type, status: v.status, allocated_to_name: v.allocated_to_name, comment: v.comment,
        net_premium: v.net_premium.trim() ? clean(v.net_premium) : null, brokerage_received: v.brokerage_received.trim() ? clean(v.brokerage_received) : null,
      };
      return lead ? patch<LeadDetail>(`/leads/${lead.id}`, body) : post<LeadDetail>("/leads", body);
    },
    onSuccess: (saved) => {
      void qc.invalidateQueries({ queryKey: ["leads"] }); void qc.invalidateQueries({ queryKey: ["lead"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] });
      onSaved(saved.id);
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    const found = validate(v);
    setErrors(found);
    if (Object.keys(found).length === 0) save.mutate();
  }
  const detaches = !!lead && lead.documents.length > 0 && lead.status === "closed" && v.status !== "closed";
  const inputStyle = { width: "100%" };

  return (
    <div role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
      style={{ position: "fixed", inset: 0, background: "rgba(26,58,143,.28)", backdropFilter: "blur(4px)", display: "grid", placeItems: "center", padding: 16, zIndex: 50 }}>
      <form role="dialog" aria-modal="true" aria-labelledby="lf-title" onSubmit={submit} noValidate className="card"
        style={{ width: "min(720px,100%)", maxHeight: "92vh", overflow: "auto", padding: 0 }}>
        <div style={{ background: "var(--grad)", color: "#fff", padding: "16px 22px", display: "flex", alignItems: "center" }}>
          <h2 id="lf-title" style={{ margin: 0, fontSize: 18, flex: 1 }}>{lead ? `Edit ${lead.lead_id}` : "New lead"}</h2>
          <button type="button" onClick={onClose} aria-label="Close form" style={{ border: 0, background: "rgba(255,255,255,.2)", color: "#fff", borderRadius: 8, width: 28, height: 28, cursor: "pointer" }}>×</button>
        </div>
        <div style={{ padding: "18px 22px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0 16px" }}>
          {save.isError && <div className="err" role="alert" style={{ gridColumn: "1 / -1" }}>{save.error instanceof ApiError ? save.error.friendly : "Could not save. Please try again."}</div>}
          <Row id="lf-company" label="Company" error={errors.company_name}><input id="lf-company" ref={first} style={inputStyle} value={v.company_name} onChange={set("company_name")} maxLength={255} /></Row>
          <Row id="lf-contact" label="Contact name"><input id="lf-contact" style={inputStyle} value={v.contact_name} onChange={set("contact_name")} maxLength={255} /></Row>
          <Row id="lf-phone" label="Phone"><input id="lf-phone" style={inputStyle} value={v.contact_phone} onChange={set("contact_phone")} onBlur={() => void checkDuplicates()} inputMode="tel" maxLength={40} placeholder="+91 XXXXX XXXXX" /></Row>
          <Row id="lf-email" label="Email" error={errors.contact_email}><input id="lf-email" style={inputStyle} type="email" value={v.contact_email} onChange={set("contact_email")} onBlur={() => void checkDuplicates()} maxLength={254} /></Row>
          {dups.length > 0 && (
            <div role="status" style={{ gridColumn: "1 / -1", margin: "0 0 12px", padding: "10px 12px", borderRadius: 12, background: "rgba(0,112,192,.10)", border: "1px solid rgba(0,112,192,.3)" }}>
              <b style={{ color: "var(--blue)" }}>This phone or email is already on {dups.length === 1 ? "a lead" : `${dups.length} leads`}:</b>{" "}
              {dups.map((d) => `${d.lead_id} (${d.company_name || d.contact_name || "unnamed"}, ${d.status})`).join("; ")}. You can still save if this is a different enquiry.
            </div>)}
          <Row id="lf-date" label="Lead date" error={errors.lead_date}><input id="lf-date" style={inputStyle} type="date" value={v.lead_date} onChange={set("lead_date")} /></Row>
          <Row id="lf-product" label="Product"><input id="lf-product" style={inputStyle} value={v.product_type} onChange={set("product_type")} maxLength={120} placeholder="For example Group health" /></Row>
          <Row id="lf-status" label="Status">
            <select id="lf-status" style={inputStyle} value={v.status} onChange={set("status")}>{STATUSES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select></Row>
          <Row id="lf-alloc" label="Allocated to" error={errors.allocated_to_name}>
            <input id="lf-alloc" style={inputStyle} list="lf-people" value={v.allocated_to_name} onChange={set("allocated_to_name")} maxLength={120} />
            <datalist id="lf-people">{people.data?.team.map((p) => <option key={p.name} value={p.name} />)}</datalist></Row>
          <Row id="lf-net" label="Net premium (₹)" error={errors.net_premium}><input id="lf-net" style={inputStyle} inputMode="decimal" value={v.net_premium} onChange={set("net_premium")} /></Row>
          <Row id="lf-brk" label="Brokerage received (₹)" error={errors.brokerage_received}><input id="lf-brk" style={inputStyle} inputMode="decimal" value={v.brokerage_received} onChange={set("brokerage_received")} /></Row>
          <div style={{ gridColumn: "1 / -1" }}>
            <Row id="lf-comment" label={lead ? "Add a comment (optional)" : "First comment (optional)"}>
              <textarea id="lf-comment" rows={3} maxLength={5000} value={v.comment} onChange={set("comment")} style={{ width: "100%", font: "inherit", border: "1px solid var(--line2)", borderRadius: 11, padding: "9px 12px", background: "rgba(255,255,255,.8)" }} /></Row>
          </div>
          {detaches && <div role="status" style={{ gridColumn: "1 / -1", marginBottom: 8, color: "var(--blue)" }}><b>Heads up:</b> moving this lead away from Closed detaches its policy copy.</div>}
          {lead && <p className="mut" style={{ gridColumn: "1 / -1", margin: 0 }}>The Lead ID stays {lead.lead_id}, even if you change the date.</p>}
        </div>
        <div style={{ padding: "0 22px 20px", display: "flex", gap: 10, justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn p" disabled={save.isPending}>{save.isPending ? "Saving…" : lead ? "Save changes" : "Create lead"}</button>
        </div>
      </form>
    </div>
  );
}
