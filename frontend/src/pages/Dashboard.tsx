import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { actionLabel, ago, cap, delta, inr, initials, num } from "../format";

type Period = "month" | "quarter" | "fy";
interface Metric { value: string; previous: string }
interface Data {
  period: { label: string; previous_label: string };
  created: Metric; reached_interested: Metric; closed: Metric; brokerage: Metric;
  funnel: { stage: string; count: number }[];
  monthly: { month: string; label: string; count: number }[];
  status_counts: Record<string, number>;
  product_mix: { name: string; count: number; percent: number }[];
  team: { name: string; open_leads: number }[];
  needs_attention: { id: string; lead_id: string; company_name: string | null; status: string; allocated_to: string | null; days: number }[];
  recent_activity: { action: string; lead_id: string | null; actor: string | null; at: string }[];
}
const PERIODS: [Period, string][] = [["month", "This month"], ["quarter", "Last 3 months"], ["fy", "FY to date"]];
const MIX_COLOURS = ["#1A3A8F", "#0070C0", "#7AC143", "#4D4D4D", "#B8C6E3"];
const Pill = ({ s }: { s: string }) => <span className={`pill s-${s}`}>{cap(s)}</span>;

function Kpi({ label, m, money, d }: { label: string; m: Metric; money?: boolean; d: string }) {
  const dl = delta(m.value, m.previous, `vs ${d}`, money);
  return (
    <div className="card">
      <div className="mut">{label}</div>
      <div className="kpi-val num">{money ? inr(m.value) : num(m.value)}</div>
      <span className="pill" style={{ color: dl.up ? "#4f8a1f" : "var(--slate)", background: dl.up ? "rgba(122,193,67,.18)" : "rgba(77,77,77,.10)" }}>{dl.text}</span>
    </div>
  );
}

function MonthChart({ data, from, to }: { data: Data["monthly"]; from: string; to: string }) {
  const max = Math.max(5, ...data.map((p) => p.count));
  const top = Math.ceil(max / 5) * 5, k = 150 / top;
  return (
    <svg viewBox="0 0 500 200" width="100%" role="img" aria-label="Leads created in each of the last 12 months">
      <defs>
        <linearGradient id="gBar" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#0070C0" /><stop offset="1" stopColor="#1A3A8F" /></linearGradient>
        <linearGradient id="gSoft" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#7AC143" stopOpacity=".55" /><stop offset="1" stopColor="#0070C0" stopOpacity=".3" /></linearGradient>
      </defs>
      {[0, 1, 2, 3, 4].map((i) => { const g = (top / 4) * i; return (
        <g key={i}><line x1="28" x2="496" y1={170 - g * k} y2={170 - g * k} stroke="rgba(26,58,143,.10)" />
          <text x="22" y={174 - g * k} fontSize="9.5" textAnchor="end" fill="#4D4D4D">{Math.round(g)}</text></g>
      ); })}
      {data.map((p, i) => { const on = p.month >= from && p.month <= to; return (
        <g key={p.month}>
          <rect x={34 + i * 38} y={170 - p.count * k} width="22" height={p.count * k} rx="6" fill={on ? "url(#gBar)" : "url(#gSoft)"}>
            <title>{`${p.label}: ${p.count} lead${p.count === 1 ? "" : "s"}`}</title>
          </rect>
          <text x={45 + i * 38} y="192" fontSize="10" textAnchor="middle" fill="#4D4D4D">{p.label}</text>
          {on && p.count > 0 && <text x={45 + i * 38} y={164 - p.count * k} fontSize="10" fontWeight="600" textAnchor="middle" fill="#1A3A8F">{p.count}</text>}
        </g>
      ); })}
    </svg>
  );
}

function Donut({ mix, total }: { mix: Data["product_mix"]; total: number }) {
  let a = -Math.PI / 2;
  const R = 46, r = 28, pt = (t: number, q: number) => `${50 + Math.cos(t) * q},${50 + Math.sin(t) * q}`;
  return (
    <svg viewBox="0 0 100 100" width="124" height="124" role="img" aria-label="Share of leads by product">
      {mix.map((s, i) => {
        const b = a + Math.min(s.percent, 99.99) / 100 * 2 * Math.PI, big = s.percent > 50 ? 1 : 0;
        const d = `M${pt(a, R)} A${R},${R} 0 ${big} 1 ${pt(b, R)} L${pt(b, r)} A${r},${r} 0 ${big} 0 ${pt(a, r)}Z`;
        a = b;
        return <path key={s.name} d={d} fill={MIX_COLOURS[i % MIX_COLOURS.length]} stroke="#fff" strokeWidth="1.5"><title>{`${s.name}: ${s.percent}%`}</title></path>;
      })}
      <text x="50" y="48" textAnchor="middle" fontSize="11" fontWeight="700" fill="#1A3A8F">{total}</text>
      <text x="50" y="59" textAnchor="middle" fontSize="6" fill="#4D4D4D">leads</text>
    </svg>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const [period, setPeriod] = useState<Period>("month");
  const q = useQuery({ queryKey: ["dashboard", period], queryFn: () => api<Data>(`/dashboard?period=${period}`) });
  const d = q.data;
  const first = user?.full_name?.split(" ")[0] || user?.email.split("@")[0] || "";
  const hour = new Date().getHours();
  const hello = hour < 12 ? "Good morning" : hour < 17 ? "Good afternoon" : "Good evening";

  return (
    <>
      <div className="head">
        <div><h1>{hello}, {cap(first)}</h1><p className="mut">Here is where your pipeline stands.</p></div>
        <div className="sp" />
        <div className="seg" role="group" aria-label="Period">
          {PERIODS.map(([k, label]) => <button key={k} className={k === period ? "on" : ""} aria-pressed={k === period} onClick={() => setPeriod(k)}>{label}</button>)}
        </div>
      </div>

      {q.isError && <div className="card empty" role="alert"><b>The figures could not be loaded.</b><p className="mut">Check your connection and <button className="btn" onClick={() => void q.refetch()}>try again</button>.</p></div>}
      {q.isLoading && <div className="card empty" role="status">Loading the latest figures…</div>}

      {d && (() => {
        const range = d.monthly.filter((p) => p.count >= 0);
        const pl = d.period.previous_label;
        const cur = period === "month" ? 1 : period === "quarter" ? 3 : range.length;
        const to = range[range.length - 1].month;
        const from = period === "fy" ? fyStart(to) : range[range.length - cur].month;
        const top = d.funnel[0].count;
        return (
          <>
            <div className="grid" style={{ gridTemplateColumns: "repeat(4,1fr)" }}>
              <Kpi label="Leads created" m={d.created} d={pl} />
              <Kpi label="Reached interested" m={d.reached_interested} d={pl} />
              <Kpi label="Closed" m={d.closed} d={pl} />
              <Kpi label="Brokerage recorded" m={d.brokerage} money d={pl} />
            </div>
            <div className="grid" style={{ gridTemplateColumns: "2fr 1fr", marginTop: 16 }}>
              <div className="card"><h3>Leads by month <small>Dark bars are in {d.period.label}</small></h3><MonthChart data={d.monthly} from={from} to={to} /></div>
              <div className="card"><h3>Conversion <small>{d.period.label}</small></h3>
                {d.funnel.map((s, i) => (
                  <div key={s.stage}>
                    {i > 0 && d.funnel[i - 1].count > 0 && <div className="conv">{Math.round((s.count / d.funnel[i - 1].count) * 100)}% of {d.funnel[i - 1].stage.toLowerCase()}</div>}
                    <div className="stage"><span>{s.stage}</span>
                      <div style={{ height: 12, borderRadius: 9, background: "var(--tint)" }}>
                        <div style={{ width: top ? `${(s.count / top) * 100}%` : 0, height: "100%", borderRadius: 9, background: "var(--grad)" }} /></div>
                      <b className="num" style={{ color: "var(--blue)" }}>{s.count}</b></div>
                  </div>
                ))}
                <p className="mut" style={{ marginTop: 12 }}>Counts show where each lead stands now, not how it moved over time.</p>
              </div>
            </div>
            <div className="grid" style={{ gridTemplateColumns: "1fr 1fr 1.3fr", marginTop: 16 }}>
              <div className="card"><h3>Product mix <small>{d.period.label}</small></h3>
                {d.product_mix.length === 0 ? <p className="mut">No leads in this period.</p> : (
                  <div style={{ display: "flex", gap: 16, alignItems: "center" }}>
                    <Donut mix={d.product_mix} total={d.created.value ? num(d.created.value) : 0} />
                    <div style={{ flex: 1 }}>{d.product_mix.map((s, i) => (
                      <div key={s.name} style={{ display: "flex", alignItems: "center", gap: 8, margin: "5px 0" }}>
                        <i style={{ width: 10, height: 10, borderRadius: 3, background: MIX_COLOURS[i % MIX_COLOURS.length], flex: "none" }} />
                        <span style={{ flex: 1, fontSize: 12 }}>{s.name}</span><b className="num" style={{ color: "var(--blue)" }}>{s.percent}%</b></div>))}</div>
                  </div>)}
              </div>
              <div className="card"><h3>Open leads per person</h3>
                {d.team.length === 0 ? <p className="mut">No open allocated leads.</p> : d.team.map((p) => (
                  <div key={p.name} style={{ display: "flex", alignItems: "center", gap: 10, margin: "11px 0" }}>
                    <div className="av" aria-hidden="true">{initials(p.name)}</div>
                    <div style={{ flex: 1 }}><div style={{ display: "flex", justifyContent: "space-between" }}><b style={{ color: "var(--blue)" }}>{p.name}</b><span className="num">{p.open_leads} open</span></div>
                      <div style={{ height: 6, borderRadius: 6, background: "var(--tint)", marginTop: 4 }}>
                        <div style={{ width: `${Math.min(100, (p.open_leads / Math.max(...d.team.map((t) => t.open_leads))) * 100)}%`, height: "100%", borderRadius: 6, background: "var(--grad)" }} /></div></div>
                  </div>))}
              </div>
              <div className="card"><h3>Recent activity <small>From the audit trail</small></h3>
                {d.recent_activity.length === 0 ? <p className="mut">Nothing yet.</p> : d.recent_activity.map((e, i) => (
                  <div key={i} style={{ display: "flex", gap: 11, padding: "9px 0", borderTop: "1px solid var(--line)" }}>
                    <div style={{ width: 8, height: 8, borderRadius: "50%", background: "var(--green)", marginTop: 7, flex: "none" }} />
                    <div style={{ flex: 1 }}><b style={{ color: "var(--blue)" }}>{actionLabel(e.action)}</b> <span className="mut">· {e.lead_id}</span><br /><span className="mut">by {e.actor ?? "system"}</span></div>
                    <span className="mut">{ago(e.at)}</span>
                  </div>))}
              </div>
            </div>
            <div className="card" style={{ marginTop: 16, padding: 0, overflow: "hidden" }}>
              <h3 style={{ padding: "16px 18px 0" }}>Needs attention <small>No update for 7+ days · oldest first</small></h3>
              {d.needs_attention.length === 0 ? <p className="mut" style={{ padding: "0 18px 18px" }}>Every open lead has been updated this week.</p> : (
                <table><thead><tr><th>Lead</th><th>Company</th><th>Status</th><th>Allocated to</th><th>Last update</th></tr></thead>
                  <tbody>{d.needs_attention.map((s) => (
                    <tr key={s.id}><td><b>{s.lead_id}</b></td><td>{s.company_name ?? "—"}</td><td><Pill s={s.status} /></td><td>{s.allocated_to ?? "Unassigned"}</td><td className="mut">{s.days} days ago</td></tr>))}</tbody></table>)}
            </div>
          </>
        );
      })()}
    </>
  );
}

/** First month (YYYY-MM) of the financial year (April to March) that contains the given month. */
export function fyStart(ym: string): string {
  const y = Number(ym.slice(0, 4)), m = Number(ym.slice(5));
  return `${m >= 4 ? y : y - 1}-04`;
}
