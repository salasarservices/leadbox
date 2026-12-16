import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, api, post } from "../api";
import { useAuth } from "../auth";
import { cap, dateLong } from "../format";

const MIN = 12;
/** Mirrors the server's rules so people see what is needed as they type. The server still decides. */
export function checks(pw: string, email: string, current: string) {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  const local = email.split("@")[0].toLowerCase();
  return [
    { label: `At least ${MIN} characters`, met: pw.length >= MIN && pw.length <= 128 },
    { label: "Three of: lower case, upper case, numbers, symbols", met: classes >= 3 },
    { label: "Not your name or email", met: !!pw && !(local.length >= 3 && pw.toLowerCase().includes(local)) },
    { label: "Different from your current password", met: !!pw && pw !== current },
  ];
}

export default function Account() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const [current, setCurrent] = useState("");
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  if (!user) return null;
  const list = checks(pw, user.email, current);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (!current) return setError("Enter your current password.");
    if (list.some((c) => !c.met)) return setError("The new password does not meet every rule yet.");
    if (pw !== again) return setError("The two new passwords do not match.");
    setBusy(true);
    try {
      await api("/auth/me");   // renews a lapsed 15-minute session first, so the change is never sent twice
      await post("/auth/change-password", { current_password: current, new_password: pw });
      await signOut();
      navigate("/login", { replace: true, state: { notice: "Password changed. You have been signed out everywhere; sign in with your new password." } });
    } catch (err) {
      setError(err instanceof ApiError
        ? (err.status === 401 && /current password/.test(err.friendly) ? `${err.friendly} Several wrong attempts lock the account for 15 minutes.` : err.friendly)
        : "Could not change the password. Please try again.");
      setBusy(false);
    }
  };

  const type = show ? "text" : "password";
  return (
    <>
      <div className="head"><div><h1>My account</h1><p className="mut">Your sign-in details. Only an administrator can change your name or role.</p></div></div>
      <div style={{ display: "grid", gridTemplateColumns: "minmax(0,1fr) minmax(0,1.2fr)", gap: 16, alignItems: "start" }}>
        <section className="card" aria-labelledby="acc-h">
          <h2 id="acc-h" style={{ marginTop: 0, fontSize: 15 }}>Details</h2>
          <dl className="kv" style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "8px 16px", margin: 0, fontSize: 13 }}>
            <dt className="mut">Name</dt><dd style={{ margin: 0 }}>{user.full_name || "—"}</dd>
            <dt className="mut">Email</dt><dd style={{ margin: 0 }}>{user.email}</dd>
            <dt className="mut">Role</dt><dd style={{ margin: 0 }}>{cap(user.role)}</dd>
            <dt className="mut">Authenticator</dt><dd style={{ margin: 0 }}>{user.totp_enabled ? "On" : user.role === "admin" ? "Needed for administrators" : "Off"}</dd>
            <dt className="mut">Password changed</dt><dd style={{ margin: 0 }}>{user.password_changed_at ? dateLong(user.password_changed_at) : "—"}</dd>
          </dl>
        </section>
        <form className="card" aria-labelledby="pw-h" onSubmit={submit} noValidate>
          <h2 id="pw-h" style={{ marginTop: 0, fontSize: 15 }}>Change password</h2>
          <p className="mut" style={{ marginTop: -4 }}>After the change you will be signed out on every device, including this one.</p>
          <label className="field"><span>Current password</span>
            <input type={type} autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} maxLength={128} /></label>
          <label className="field"><span>New password</span>
            <input type={type} autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} maxLength={128} aria-describedby="pw-rules" /></label>
          <ul className="checks" id="pw-rules" aria-label="Password rules">
            {list.map((c) => <li key={c.label} className={c.met ? "met" : ""}>{c.label}<span className="sr-only">{c.met ? " (met)" : " (not met yet)"}</span></li>)}
          </ul>
          <label className="field"><span>Repeat the new password</span>
            <input type={type} autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} maxLength={128} /></label>
          <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 12.5, margin: "4px 0 12px" }}>
            <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} /> Show passwords</label>
          {error && <div className="err" role="alert">{error}</div>}
          <button className="btn p" disabled={busy}>{busy ? "Changing…" : "Change password"}</button>
        </form>
      </div>
    </>
  );
}
