import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { actionLabel, ago, cap, dateLong, money, parseTime } from "../format";

export interface HistoryEntry {
  at: string; action: string; actor: string | null; actor_name: string | null;
  changes: Record<string, { from: string | null; to: string | null }>; changes_recorded?: boolean; note: string | null;
}
const FIELDS: Record<string, string> = {
  lead_date: "Lead date", company_name: "Company", contact_name: "Contact", contact_email: "Email", contact_phone: "Phone",
  product_type: "Product", status: "Status", allocated_to_name: "Allocated to", net_premium: "Net premium", brokerage_received: "Brokerage",
};
/** A value as people read it: dates in words, money in rupees, statuses capitalised, blanks as an em dash. */
export function shown(field: string, v: string | null): string {
  if (v === null) return "—";
  if (field === "lead_date") return dateLong(v);
  if (field === "net_premium" || field === "brokerage_received") return money(v);
  if (field === "status") return cap(v);
  return v;
}

export default function History({ leadId }: { leadId: string }) {
  const q = useQuery({ queryKey: ["lead", leadId, "history"], queryFn: () => api<HistoryEntry[]>(`/leads/${leadId}/history`) });
  return (
    <div style={{ padding: "12px 18px 18px" }}>
      {q.isLoading && <p className="mut" role="status">Loading history…</p>}
      {q.isError && <p className="err" role="alert">History could not be loaded.</p>}
      {q.data?.length === 0 && <p className="mut">No changes recorded in the new app yet.</p>}
      {q.data?.map((h, i) => {
        const fields = Object.entries(h.changes);
        return (
          <div key={i} style={{ display: "flex", gap: 11, padding: "9px 0", borderTop: i ? "1px solid var(--line)" : 0 }}>
            <div style={{ width: 8, height: 8, borderRadius: "50%", background: "var(--mid)", marginTop: 7, flex: "none" }} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <b style={{ color: "var(--blue)" }}>{h.action === "lead_updated" && h.changes_recorded && fields.length === 0 && !h.note ? "Saved with no changes" : actionLabel(h.action)}</b>
              <div className="mut" title={parseTime(h.at).toLocaleString("en-IN")}>{h.actor_name ?? h.actor ?? "System"} · {ago(h.at)}</div>
              {fields.length > 0 && (
                <ul style={{ margin: "6px 0 0", paddingLeft: 16 }}>
                  {fields.map(([f, c]) => (
                    <li key={f} style={{ overflowWrap: "anywhere" }}>{FIELDS[f] ?? f}: <span className="mut">{shown(f, c.from)}</span> → <b>{shown(f, c.to)}</b></li>))}
                </ul>)}
              {h.note && <div className="mut" style={{ marginTop: 4 }}>{cap(h.note)}</div>}
            </div>
          </div>);
      })}
      <p className="mut" style={{ marginTop: 12, fontSize: 11 }}>History starts when the lead moved to the new app. Earlier work is under Comments and Allocation.</p>
    </div>
  );
}
