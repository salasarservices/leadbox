import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { ApiError } from "../api";
import { useAuth } from "../auth";
import { AuthShell, Field } from "../components/AuthShell";
import { stash } from "../handoff";

export default function Login() {
  const { user, signIn } = useAuth();
  const nav = useNavigate();
  const notice = (useLocation().state as { notice?: string } | null)?.notice;
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(email.trim(), password, needTotp ? totp.trim() : undefined);
      nav("/", { replace: true });
    } catch (err) {
      const apiErr = err instanceof ApiError ? err : null;
      if (apiErr?.status === 401 && apiErr.message === "Authenticator code required.") {
        setNeedTotp(true);
      } else if (apiErr?.status === 403 && /authenticator/i.test(apiErr.message)) {
        stash(email.trim(), password);
        nav("/enrol", { replace: true });
      } else {
        setError(apiErr?.friendly ?? "We could not reach the server. Please try again.");
        if (needTotp) setTotp("");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title="Sign in" subtitle="Use your Salasar email address.">
      <form onSubmit={submit} noValidate={false}>
        {notice && <div className="ok" role="status">{notice}</div>}
        {error && <div className="err" role="alert">{error}</div>}
        <Field label="Email" type="email" value={email} onChange={setEmail} autoComplete="username" autoFocus />
        <Field label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" />
        {needTotp && (
          <Field label="6-digit code from your authenticator app" value={totp} onChange={setTotp} autoComplete="one-time-code"
            inputMode="numeric" maxLength={6} autoFocus />
        )}
        <button className="btn p" style={{ width: "100%", justifyContent: "center" }} disabled={busy}>
          {busy ? "Signing in…" : needTotp ? "Verify and sign in" : "Sign in"}
        </button>
        <p className="mut" style={{ marginTop: 14 }}>
          Invited, or need an authenticator? <Link to="/enrol">Set up your authenticator app</Link>.
        </p>
      </form>
    </AuthShell>
  );
}
