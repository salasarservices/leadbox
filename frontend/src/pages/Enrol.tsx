import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, post } from "../api";
import { AuthShell, Field } from "../components/AuthShell";
import { take } from "../handoff";

interface Setup { secret: string; otpauth_uri: string }

export default function Enrol() {
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<Setup | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const p = take();
    if (p) { setEmail(p.email); setPassword(p.password); }
  }, []);

  useEffect(() => {
    if (!setup) return;
    let live = true;
    import("qrcode").then((q) => q.toDataURL(setup.otpauth_uri, { width: 200, margin: 1 })).then((u) => live && setQr(u));
    return () => { live = false; };
  }, [setup]);

  const fail = (err: unknown) => setError(err instanceof ApiError ? err.friendly : "We could not reach the server. Please try again.");

  async function start(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try { setSetup(await post<Setup>("/auth/totp/enrol", { email: email.trim(), password })); } catch (err) { fail(err); } finally { setBusy(false); }
  }
  async function confirm(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      await post("/auth/totp/confirm", { email: email.trim(), password, totp_code: code.trim() });
      nav("/login", { replace: true, state: { notice: "Authenticator app set up. Sign in with your password and a code." } });
    } catch (err) { fail(err); setCode(""); } finally { setBusy(false); }
  }

  return (
    <AuthShell title="Set up your authenticator app" subtitle="A second step that keeps your account safe.">
      {error && <div className="err" role="alert">{error}</div>}
      {!setup ? (
        <form onSubmit={start}>
          <Field label="Email" type="email" value={email} onChange={setEmail} autoComplete="username" autoFocus={!email} />
          <Field label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" />
          <button className="btn p" style={{ width: "100%", justifyContent: "center" }} disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
          <p className="mut" style={{ marginTop: 14 }}><Link to="/login">Back to sign in</Link></p>
        </form>
      ) : (
        <form onSubmit={confirm}>
          <ol className="rules" style={{ marginLeft: 18 }}>
            <li>Open an authenticator app (Microsoft Authenticator, Google Authenticator or similar).</li>
            <li>Scan this code, or type the key by hand.</li>
            <li>Enter the 6-digit code it shows.</li>
          </ol>
          {qr && <img className="qr" src={qr} width={200} height={200} alt="QR code for your authenticator app" />}
          <p className="mono" aria-label="Setup key">{setup.secret}</p>
          <div style={{ height: 12 }} />
          <Field label="6-digit code" value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" maxLength={6} autoFocus />
          <button className="btn p" style={{ width: "100%", justifyContent: "center" }} disabled={busy}>{busy ? "Checking…" : "Turn on"}</button>
        </form>
      )}
    </AuthShell>
  );
}
