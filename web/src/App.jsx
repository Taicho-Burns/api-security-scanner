// The dashboard's root component: top bar, login check, and the page for the
// current URL hash (see router.js).
import { useEffect, useState } from "react";
import { api, post } from "./api.js";
import { Shield } from "./components.jsx";
import Login from "./pages/Login.jsx";
import Projects from "./pages/Projects.jsx";
import Project from "./pages/Project.jsx";
import AuditLog from "./pages/AuditLog.jsx";
import { navigate, parseHash } from "./router.js";

export default function App() {
  const [user, setUser] = useState(undefined); // undefined = still checking, null = logged out
  const [demo, setDemo] = useState(null);      // demo-mode info from the server, null outside demo mode
  const [route, setRoute] = useState(parseHash());

  // Re-render the right page whenever the part of the URL after "#" changes.
  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Ask the server who is logged in (the session cookie itself is HttpOnly,
  // so page scripts cannot read it, by design).
  const refreshUser = () =>
    api("/api/auth/me")
      .then((me) => { setUser(me.email || null); setDemo(me.demo || null); })
      .catch(() => setUser(null));
  useEffect(() => { refreshUser(); }, []);

  async function logout() {
    await post("/api/auth/logout");
    setUser(null);
    navigate("/");
  }

  return (
    <>
      <header className="topbar">
        <a className="brand" href="#/"><Shield /> API Security Scanner</a>
        {user && (
          <nav>
            <a href="#/" className={route.page !== "audit" ? "active" : ""}>Projects</a>
            <a href="#/audit" className={route.page === "audit" ? "active" : ""}>Audit log</a>
            <span className="muted email">{user}</span>
            <button className="ghost small" onClick={logout}>Log out</button>
          </nav>
        )}
      </header>
      {demo && (
        <div className="demo-banner" role="note">
          <b>Demo mode.</b> Everything runs on this PC, in the demo window. Its data is deleted when you
          close that window.
        </div>
      )}
      <main className="wrap">
        {user === undefined && <p className="muted">Loading…</p>}
        {user === null && <Login onLogin={refreshUser} demo={demo} />}
        {user && route.page === "projects" && <Projects />}
        {user && route.page === "project" && <Project id={route.id} tab={route.tab} demo={demo} />}
        {user && route.page === "audit" && <AuditLog />}
      </main>
    </>
  );
}
