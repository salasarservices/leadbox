import { NavLink, Outlet } from "react-router-dom";
import { can, useAuth } from "../auth";
import { cap, initials } from "../format";
import leadboxLogo from "../assets/leadbox-logo.svg";

const I = {
  dash: <><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></>,
  pipe: <><rect x="3" y="4" width="5" height="16" rx="1.5" /><rect x="10" y="4" width="5" height="10" rx="1.5" /><rect x="17" y="4" width="4" height="6" rx="1.5" /></>,
  list: <><path d="M8 6h13M8 12h13M8 18h13" /><circle cx="4" cy="6" r="1" /><circle cx="4" cy="12" r="1" /><circle cx="4" cy="18" r="1" /></>,
  arch: <><rect x="3" y="4" width="18" height="5" rx="1" /><path d="M5 9v10h14V9M10 13h4" /></>,
  usr: <><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20c.5-4 3.2-6 6.5-6s6 2 6.5 6M17 11a3 3 0 1 0 0-6M21.5 19c-.3-2.6-1.6-4.3-3.5-5" /></>,
  log: <><path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z" /><path d="M9 12l2 2 4-4" /></>,
};
const Icon = ({ d }: { d: keyof typeof I }) => (
  <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true" style={{ stroke: "currentColor", fill: "none", strokeWidth: 1.8, strokeLinecap: "round", strokeLinejoin: "round" }}>{I[d]}</svg>
);
const link = ({ isActive }: { isActive: boolean }) => (isActive ? "on" : "");

export default function Layout() {
  const { user, signOut } = useAuth();
  const name = user?.full_name || user?.email.split("@")[0] || "";
  return (
    <div className="app">
      <a className="skip" href="#main">Skip to content</a>
      <aside className="side">
        <div className="logo"><img className="brand-logo" src={leadboxLogo} alt="LeadBox" width={200} height={52} /><small>Salasar Services</small></div>
        <nav className="nav" aria-label="Main">
          <NavLink to="/" end className={link}><Icon d="dash" />Dashboard</NavLink>
          <NavLink to="/pipeline" className={link}><Icon d="pipe" />Pipeline</NavLink>
          <NavLink to="/leads" className={link}><Icon d="list" />All leads</NavLink>
          <div className="sec">Records</div>
          <NavLink to="/archive" className={link}><Icon d="arch" />Archive</NavLink>
          {can(user, "admin") && (
            <>
              <div className="sec">Admin</div>
              <NavLink to="/users" className={link}><Icon d="usr" />Users &amp; roles</NavLink>
              <NavLink to="/audit" className={link}><Icon d="log" />Audit log</NavLink>
            </>
          )}
        </nav>
        <NavLink to="/account" className="me" title="My account and password">
          <div className="av b" aria-hidden="true">{initials(name)}</div>
          <div style={{ minWidth: 0 }}><b>{name}</b><span>{user ? cap(user.role) : ""} · My account</span></div>
        </NavLink>
      </aside>
      <div className="main">
        <header className="top">
          <div className="sp" />
          <button className="btn" onClick={() => void signOut()}>Sign out</button>
        </header>
        <main id="main" className="content"><Outlet /></main>
      </div>
    </div>
  );
}
