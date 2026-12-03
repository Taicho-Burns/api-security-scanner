// Login and account creation, on one card with two tabs.
import { useEffect, useState } from "react";
import { api, post } from "../api.js";
import { ErrorText, Shield } from "../components.jsx";

export default function Login({ onLogin, demo }) {
  const [mode, setMode] = useState("login");          // "login" or "register" (which tab is open)
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [note, setNote] = useState("");               // a success message, shown in green
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);            // disables the button while a request runs

  // In demo mode the account already exists: fill in its email address.
  useEffect(() => { if (demo?.email) setEmail(demo.email); }, [demo]);

  async function submit(e) {
    e.preventDefault();                               // stay on the page (no classic form submit)
    setError(""); setNote(""); setBusy(true);
    try {
      if (mode === "register") {
        const res = await post("/api/auth/register", { email, password });
        if (res.confirm_link) {
          // No mail server is configured, so the server hands back the link and
          // we open it here instead of the user clicking it in an email.
          const link = new URL(res.confirm_link);
          await api(link.pathname + link.search);
          setNote("Account created. There is no mail server, so your email was confirmed automatically. You can log in now.");
        } else {
          setNote("Account created. Check your email for the confirmation link.");
        }
        setMode("login");
      } else {
        await post("/api/auth/login", { email, password });
        onLogin();                                    // App reloads "who am I" and shows the projects
      }
    } catch (err) {
      setError(err.message);                          // the server's message, e.g. "Wrong email or password."
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <div className="login-intro">
        <Shield />
        <h1>API Security Scanner</h1>
        <p className="muted">
          Checks your API for broken authentication, SQL injection, broken access control and missing rate
          limiting, on every push. Scans only run on your side, never against APIs you do not control.
        </p>
        {demo && (
          <p className="demo-note">
            Demo mode: log in as <code>{demo.email}</code> with the password shown in the demo window.
          </p>
        )}
      </div>
      <form className="card login-card" onSubmit={submit}>
        <div className="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "login"} className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>Log in</button>
          <button type="button" role="tab" aria-selected={mode === "register"} className={mode === "register" ? "active" : ""} onClick={() => setMode("register")}>Create account</button>
        </div>
        <label htmlFor="email">Email</label>
        <input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <label htmlFor="password">Password</label>
        <input id="password" type="password" autoComplete={mode === "login" ? "current-password" : "new-password"}
               minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} required />
        {mode === "register" && <p className="muted small">At least 8 characters.</p>}
        <button type="submit" disabled={busy}>{mode === "login" ? "Log in" : "Create account"}</button>
        {note && <p className="ok">{note}</p>}
        <ErrorText error={error} />
      </form>
    </div>
  );
}
