// The project list and the "New project" form.
import { useEffect, useState } from "react";
import { api, post } from "../api.js";
import { CopyBox, ErrorText, Pill, formatTime } from "../components.jsx";

/** Shown once, right after creating a project or rotating its token. */
export function TokenPanel({ token, workflow }) {
  // PowerShell commands that scan the demo API from this PC and upload the result here.
  const local = `$env:SCANNER_TOKEN="${token}"\npython -m scanner --config demo_apis/apiscan.yml --platform ${window.location.origin}`;
  return (
    <div className="token-panel">
      <p className="ok"><b>Copy this token now.</b> It is shown only once; only a hash of it is stored.</p>
      <CopyBox text={token} />
      <h3>Scan from your PC (PowerShell)</h3>
      <CopyBox text={local} multiline />
      {workflow && (
        <>
          <h3>Or scan on every push with GitHub Actions</h3>
          <p className="muted small">
            Save the token as the repository secret <code>API_SCANNER_TOKEN</code>, then add this file as
            <code> .github/workflows/api-security.yml</code>:
          </p>
          <CopyBox text={workflow} multiline />
        </>
      )}
    </div>
  );
}

/** Create a project; the reply contains its token, shown once. */
function NewProject({ onCreated }) {
  const [name, setName] = useState("");
  const [repo, setRepo] = useState("");
  const [created, setCreated] = useState(null);      // the new project, including its one-time token
  const [error, setError] = useState("");

  async function create(e) {
    e.preventDefault();
    setError("");
    try {
      setCreated(await post("/api/projects", { name, repo }));
      setName(""); setRepo("");
      onCreated();                                    // reload the list below
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <section className="card">
      <h2>New project</h2>
      <form className="row" onSubmit={create}>
        <div><label htmlFor="pname">Name</label><input id="pname" value={name} onChange={(e) => setName(e.target.value)} placeholder="My API" /></div>
        <div><label htmlFor="prepo">GitHub repository (optional)</label><input id="prepo" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="user/my-api" /></div>
        <div className="row-end"><button type="submit">Create project</button></div>
      </form>
      <ErrorText error={error} />
      {created && <TokenPanel token={created.token} workflow={created.workflow} />}
    </section>
  );
}

/** The page: new-project form plus every project with its latest result. */
export default function Projects() {
  const [projects, setProjects] = useState(null);    // null while loading
  const [error, setError] = useState("");
  const load = () => api("/api/projects").then(setProjects).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  return (
    <>
      <NewProject onCreated={load} />
      <section className="card">
        <h2>Projects</h2>
        <ErrorText error={error} />
        {projects && !projects.length && <p className="muted">No projects yet. Create one above to get a scanner token.</p>}
        <div className="project-list">
          {projects?.map((p) => (
            <a key={p.id} className="project-row" href={`#/project/${p.id}`}>
              <div>
                <div className="project-name">{p.name}</div>
                <div className="muted small">{p.repo || "no repository"} · token {p.token_prefix}…</div>
              </div>
              {p.last_run ? (
                <div className="project-last">
                  <Pill severity={p.last_run.high ? "high" : "pass"}>{p.last_run.high} high</Pill>
                  <Pill severity="medium">{p.last_run.medium} medium</Pill>
                  <span className="muted small">{formatTime(p.last_run.at)}</span>
                </div>
              ) : <span className="muted small">no scans yet</span>}
            </a>
          ))}
        </div>
      </section>
    </>
  );
}
