import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ApiError, post } from "../api";
import { AuthShell, Field } from "../components/AuthShell";

export default function AcceptInvite() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const nav = useNavigate();
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (pw !== again) return setError("The two passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await post("/auth/accept-invite", { token, password: pw });
      nav("/login", { replace: true, state: { notice: "Password saved. Sign in to continue." } });
    } catch (err) {
      setError(err instanceof ApiError ? err.friendly : "We could not reach the server. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <AuthShell title="Invitation link needed">
        <p>This page needs the link from your invitation. Ask an administrator for a new one.</p>
        <p style={{ marginTop: 12 }}><Link to="/login">Back to sign in</Link></p>
      </AuthShell>
    );
  }
  return (
    <AuthShell title="Choose your password" subtitle="Welcome to LeadBox.">
      <form onSubmit={submit}>
        {error && <div className="err" role="alert">{error}</div>}
        <ul className="rules">
          <li>At least 12 characters, using three of: capitals, lower case, numbers, symbols.</li>
          <li>Not your name or email, and not a common word.</li>
        </ul>
        <Field label="New password" type="password" value={pw} onChange={setPw} autoComplete="new-password" autoFocus />
        <Field label="Repeat the password" type="password" value={again} onChange={setAgain} autoComplete="new-password" />
        <button className="btn p" style={{ width: "100%", justifyContent: "center" }} disabled={busy}>
          {busy ? "Saving…" : "Save password"}
        </button>
      </form>
    </AuthShell>
  );
}
