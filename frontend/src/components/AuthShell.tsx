import type { ReactNode } from "react";

export const LOGO = "https://ik.imagekit.io/salasarservices/Salasar-Logo-white.png";

export function AuthShell({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <main className="auth-wrap">
      <section className="card auth-card" aria-labelledby="auth-title">
        <header className="auth-hero">
          <img src={LOGO} alt="Salasar Services" />
          <h1 id="auth-title">{title}</h1>
          {subtitle && <p>{subtitle}</p>}
        </header>
        <div className="auth-body">{children}</div>
      </section>
    </main>
  );
}

export function Field(props: { label: string; type?: string; value: string; onChange(v: string): void; autoComplete?: string; inputMode?: "numeric"; maxLength?: number; autoFocus?: boolean }) {
  return (
    <label className="field">
      <span>{props.label}</span>
      <input type={props.type ?? "text"} value={props.value} onChange={(e) => props.onChange(e.target.value)} required
        autoComplete={props.autoComplete} inputMode={props.inputMode} maxLength={props.maxLength} autoFocus={props.autoFocus} />
    </label>
  );
}
