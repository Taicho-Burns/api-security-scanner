// One project: the Overview, All scans and Agent mode tabs.
import { useEffect, useState } from "react";
import { api, post } from "../api.js";
import { navigate } from "../router.js";
import {
  CopyBox, ErrorText, FindingCard, HistoryChart, Pill, SeverityDonut, StatTiles, formatTime,
} from "../components.jsx";
import { TokenPanel } from "./Projects.jsx";

const SEVERITY_ORDER = ["high", "medium", "low", "pass", "info"];
const JOB_STATUS_STYLE = { queued: "info", running: "medium", done: "pass", failed: "high" };
const isPending = (job) => job.status === "queued" || job.status === "running";

/** Loads the project's scan runs; `reload` fetches them again (e.g. after a scan). */
function useRuns(projectId) {
  const [runs, setRuns] = useState(null);
  const [error, setError] = useState("");
  const load = () => api(`/api/projects/${projectId}/runs`).then(setRuns).catch((e) => setError(e.message));
  useEffect(() => { load(); }, [projectId]);
  return { runs, error, reload: load };
}

/** All findings of one run, most severe first. */
function RunFindings({ runId }) {
  const [run, setRun] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => { api(`/api/runs/${runId}`).then(setRun).catch((e) => setError(e.message)); }, [runId]);
  if (error) return <ErrorText error={error} />;
  if (!run) return <p className="muted">Loading findings…</p>;
  const findings = [...run.findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return findings.map((f, i) => <FindingCard key={i} f={f} />);
}

// ------------------------------------------------------------------ demo: run a scan
/**
 * Demo mode only: start a scan with one click. It queues an ordinary agent
 * job; the demo agent running in the demo window picks it up within a second.
 */
function DemoScan({ projectId, targets, onFinished }) {
  const [target, setTarget] = useState("");
  const [job, setJob] = useState(null);       // the job started from this card, while we watch it
  const [error, setError] = useState("");

  // Check the job's status every second until it is done or failed.
  useEffect(() => {
    if (!job || !isPending(job)) return undefined;
    const timer = setInterval(async () => {
      try {
        const current = (await api(`/api/projects/${projectId}/jobs`)).find((j) => j.id === job.id);
        if (!current) return;
        setJob(current);
        if (current.status === "done") onFinished();   // reload the runs: the new scan appears below
      } catch (e) {
        setError(e.message);
      }
    }, 1000);
    return () => clearInterval(timer);                 // stop polling when the job ends or the page closes
  }, [job?.id, job?.status, projectId]);

  async function scan(url) {
    setError("");
    try { setJob(await post(`/api/projects/${projectId}/jobs`, { target: url })); }
    catch (err) { setError(err.message); }             // e.g. a public host that is not verified
  }

  const busy = job && isPending(job);
  const status = !job ? null
    : job.status === "queued" ? `Waiting for the demo agent… (${job.target})`
    : job.status === "running" ? `Scanning ${job.target}…`
    : job.status === "done" ? `Done: scan of ${job.target} finished. The results are below.`
    : `Failed: ${job.error || "the scan could not be completed"}`;

  return (
    <section className="card demo-scan">
      <h2>Run a scan</h2>
      <p className="muted">
        In demo mode an agent runs inside the demo window, so a scan is one click. Scans of the same API are
        spaced about 10 seconds apart, because the secure API's rate limiter (one of the things being tested)
        would otherwise still be counting the previous scan.
      </p>
      <div className="quick">
        {targets.map((t) => (
          <button key={t.url} onClick={() => scan(t.url)} disabled={busy}>
            Scan the {t.label} <span className="btn-sub">{t.url}</span>
          </button>
        ))}
      </div>
      <form className="row" onSubmit={(e) => { e.preventDefault(); scan(target); }}>
        <div>
          <label htmlFor="demo-target">Or another address on this PC</label>
          <input id="demo-target" value={target} onChange={(e) => setTarget(e.target.value)}
                 placeholder="http://127.0.0.1:8000" />
        </div>
        <div className="row-end"><button type="submit" className="ghost" disabled={busy || !target}>Scan</button></div>
      </form>
      {status && (
        <p className={`scan-status ${job.status}`} role="status">
          <Pill severity={JOB_STATUS_STYLE[job.status]}>{job.status}</Pill> {status}
        </p>
      )}
      <ErrorText error={error} />
    </section>
  );
}

// ------------------------------------------------------------------ overview tab
function Overview({ projectId, runs, demo, onScanFinished }) {
  const demoScan = demo && <DemoScan projectId={projectId} targets={demo.targets} onFinished={onScanFinished} />;
  if (!runs.length) {
    return (
      <>
        {demoScan}
        <section className="card">
          <h2>No scans yet</h2>
          <p className="muted">Run the scanner with this project's token (from your PC or GitHub Actions), or queue a
            scan for an agent in the <a href={`#/project/${projectId}/agent`}>Agent mode</a> tab.</p>
        </section>
      </>
    );
  }
  const latest = runs[0];                              // runs come newest first
  return (
    <>
      {demoScan}
      <section className="card">
        <div className="card-head">
          <h2>Latest scan</h2>
          <span className="muted small">
            #{latest.id} · {latest.mode === "ci" ? "CI mode" : "agent mode"} · {latest.target}
            {latest.commit && <> · {latest.branch}@{latest.commit}</>} · {formatTime(latest.at)}
          </span>
        </div>
        <StatTiles run={latest} />
        <div className="grid2">
          <div><h3>This scan</h3><SeverityDonut run={latest} /></div>
          <div><h3>Findings over time</h3><HistoryChart runs={runs} /></div>
        </div>
      </section>
      <section className="card">
        <h2>Findings in scan #{latest.id}</h2>
        {/* key: a new latest scan replaces the list instead of keeping the old one */}
        <RunFindings key={latest.id} runId={latest.id} />
      </section>
    </>
  );
}

// ------------------------------------------------------------------ all scans tab
function Runs({ runs }) {
  const [open, setOpen] = useState(null);             // the run whose findings are shown
  if (!runs.length) return <section className="card"><p className="muted">No scans yet.</p></section>;
  return (
    <section className="card">
      <h2>All scans</h2>
      <div className="table-wrap">
        <table>
          <thead><tr><th>#</th><th>When</th><th>Mode</th><th>Target</th><th>Commit</th><th>High</th><th>Medium</th><th>Low</th><th>Passed</th></tr></thead>
          <tbody>
            {runs.map((r) => (
              // Clicking a row opens its findings; clicking it again closes them.
              <tr key={r.id} className={`clickable ${open === r.id ? "selected" : ""}`} onClick={() => setOpen(open === r.id ? null : r.id)}>
                <td>{r.id}</td><td className="muted">{formatTime(r.at)}</td><td>{r.mode}</td>
                <td><code>{r.target}</code></td><td className="muted">{r.commit || "—"}</td>
                <td><Pill severity={r.high ? "high" : "info"}>{r.high}</Pill></td>
                <td><Pill severity={r.medium ? "medium" : "info"}>{r.medium}</Pill></td>
                <td><Pill severity={r.low ? "low" : "info"}>{r.low}</Pill></td>
                <td><Pill severity="pass">{r.passed}</Pill></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && <div className="run-detail"><h3>Findings in scan #{open}</h3><RunFindings key={open} runId={open} /></div>}
    </section>
  );
}

// ------------------------------------------------------------------ agent mode tab
/** Step 1: claim a domain and prove ownership with a DNS TXT record. */
function Domains({ projectId, demo }) {
  const [domains, setDomains] = useState([]);
  const [host, setHost] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState({});         // domain id -> result of the last Verify
  const load = () => api(`/api/projects/${projectId}/domains`).then(setDomains).catch((e) => setError(e.message));
  useEffect(() => { load(); }, [projectId]);

  async function add(e) {
    e.preventDefault();
    setError("");
    try { await post(`/api/projects/${projectId}/domains`, { host }); setHost(""); load(); }
    catch (err) { setError(err.message); }
  }
  async function verify(id) {
    setError("");
    try {
      const res = await post(`/api/domains/${id}/verify`);
      setMessage((m) => ({ ...m, [id]: res.verified ? "Verified." : `Not verified: ${res.detail}` }));
      load();
    } catch (err) {
      setError(err.message);
    }
  }
  // Demo mode: publish or delete the TXT record in the simulated DNS, then
  // run the normal verification, so the result is exactly what real DNS would give.
  async function simulate(id, present) {
    setError("");
    try { await post(`/api/demo/domains/${id}/dns`, { present }); await verify(id); }
    catch (err) { setError(err.message); }
  }

  return (
    <section className="card">
      <h2>1. Prove you own the domain</h2>
      <p className="muted">Add a DNS TXT record with the value below at your domain provider, then press Verify.
        Only the domain's owner can do this. The record is checked again before every scan.</p>
      {demo && (
        <p className="demo-note">
          Demo mode: there is no real DNS here, so the demo button adds the TXT record to a simulated DNS for
          you. Try a name such as <code>api.demo.example</code>. Removing the record again shows what happens
          when a domain changes hands: access is revoked at the next check.
        </p>
      )}
      <form className="row" onSubmit={add}>
        <div><label htmlFor="host">Domain</label><input id="host" value={host} onChange={(e) => setHost(e.target.value)} placeholder={demo ? "api.demo.example" : "api.example.com"} /></div>
        <div className="row-end"><button type="submit">Add domain</button></div>
      </form>
      <ErrorText error={error} />
      {domains.map((d) => (
        <div key={d.id} className="domain">
          <div className="domain-head">
            <code>{d.host}</code>
            <Pill severity={d.verified ? "pass" : "info"}>{d.verified ? "verified" : "not verified"}</Pill>
            <button className="ghost small" onClick={() => verify(d.id)}>Verify now</button>
            {demo && (d.simulated
              ? <button className="ghost small" onClick={() => simulate(d.id, false)}>Remove the TXT record (demo)</button>
              : <button className="small" onClick={() => simulate(d.id, true)}>Add the TXT record for me (demo)</button>)}
          </div>
          <div className="kv"><span>TXT name</span><CopyBox text={d.txt_name} /></div>
          <div className="kv"><span>TXT value</span><CopyBox text={d.txt_value} /></div>
          <div className="muted small">Last checked: {formatTime(d.last_checked_at)}{message[d.id] && <> · {message[d.id]}</>}</div>
        </div>
      ))}
    </section>
  );
}

/** Step 2: agent keys, plus the command that starts an agent. */
function AgentKeys({ projectId, refresh, demo }) {
  const [keys, setKeys] = useState([]);
  const [name, setName] = useState("");
  const [newKey, setNewKey] = useState("");           // shown once, right after creating it
  const [error, setError] = useState("");
  const load = () => api(`/api/projects/${projectId}/agent-keys`).then(setKeys).catch((e) => setError(e.message));
  useEffect(() => { load(); }, [projectId, refresh]);   // `refresh` changes when a job finishes ("last seen")

  async function create(e) {
    e.preventDefault();
    setError("");
    try {
      const res = await post(`/api/projects/${projectId}/agent-keys`, { name });
      setNewKey(res.agent_key); setName(""); load();
    } catch (err) {
      setError(err.message);
    }
  }
  async function revoke(id) {
    setError("");
    try { await post(`/api/agent-keys/${id}/revoke`); load(); }
    catch (err) { setError(err.message); }
  }

  // The config path is the demo's; in your own project it is your apiscan.yml.
  const run = `$env:AGENT_KEY="${newKey}"\npython -m agent --platform ${window.location.origin} --config demo_apis/apiscan.yml`;
  return (
    <section className="card">
      <h2>2. Run an agent on your machine</h2>
      <p className="muted">The agent asks this dashboard for jobs over HTTPS and scans from your own machine, so no
        firewall port has to be opened and the scan traffic comes from your own network.</p>
      {demo && (
        <p className="demo-note">
          Demo mode: an agent is already running inside the demo window (the key named "demo-agent"), so you
          do not need to start one. Queue a scan below and watch it run. (If you revoke its key, restart the
          demo to get it back.)
        </p>
      )}
      <form className="row" onSubmit={create}>
        <div><label htmlFor="kname">Agent name</label><input id="kname" value={name} onChange={(e) => setName(e.target.value)} placeholder="office-server" /></div>
        <div className="row-end"><button type="submit">Create agent key</button></div>
      </form>
      <ErrorText error={error} />
      {newKey && (
        <div className="token-panel">
          <p className="ok"><b>Copy this key now.</b> It is shown only once.</p>
          <CopyBox text={newKey} />
          <h3>Start the agent (PowerShell)</h3>
          <CopyBox text={run} multiline />
          <p className="muted small">In your own project, use your own apiscan.yml instead of demo_apis/apiscan.yml.</p>
        </div>
      )}
      {keys.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Key</th><th>Last seen</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td><td><code>{k.prefix}…</code></td><td className="muted">{formatTime(k.last_seen_at)}</td>
                  <td><Pill severity={k.revoked ? "high" : "pass"}>{k.revoked ? "revoked" : "active"}</Pill></td>
                  <td>{!k.revoked && <button className="ghost small" onClick={() => revoke(k.id)}>Revoke</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/** Step 3: queue scans for the agents and follow their status. */
function Jobs({ projectId, onFinished, demo }) {
  const [jobs, setJobs] = useState([]);
  const [target, setTarget] = useState("");
  const [error, setError] = useState("");
  const load = () => api(`/api/projects/${projectId}/jobs`).then(setJobs).catch((e) => setError(e.message));
  useEffect(() => { load(); }, [projectId]);

  // While a job is waiting or running, refresh regularly so the status
  // changes on screen without reloading the page; stop when nothing is pending.
  // The demo agent is fast, so the demo refreshes more often.
  const pending = jobs.some(isPending);
  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(() => {
      api(`/api/projects/${projectId}/jobs`).then((next) => {
        setJobs(next);
        if (!next.some(isPending)) onFinished();       // the last pending job just finished
      }).catch((e) => setError(e.message));
    }, demo ? 1500 : 3000);
    return () => clearInterval(timer);
  }, [pending, projectId]);

  async function queue(e) {
    e.preventDefault();
    setError("");
    try { await post(`/api/projects/${projectId}/jobs`, { target }); load(); }
    catch (err) { setError(err.message); }
  }

  return (
    <section className="card">
      <h2>3. Queue a scan</h2>
      <p className="muted">Public targets must be on a verified domain. Local targets (localhost, private network) are
        scanned on the agent's own machine.</p>
      <form className="row" onSubmit={queue}>
        <div><label htmlFor="target">Target URL</label><input id="target" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://api.example.com or http://127.0.0.1:8000" /></div>
        <div className="row-end"><button type="submit">Queue scan</button></div>
      </form>
      <ErrorText error={error} />
      {jobs.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Job</th><th>Target</th><th>Status</th><th>Queued</th><th>Finished</th></tr></thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td>#{j.id}</td><td><code>{j.target}</code></td>
                  <td>
                    <Pill severity={JOB_STATUS_STYLE[j.status]}>{j.status}</Pill>
                    {j.error && <div className="muted small job-error">{j.error}</div>}
                  </td>
                  <td className="muted">{formatTime(j.created_at)}</td><td className="muted">{formatTime(j.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ page
export default function Project({ id, tab, demo }) {
  const [project, setProject] = useState(null);       // null = loading, false = not found
  const [rotated, setRotated] = useState("");         // a new token, shown once after "New token"
  const [error, setError] = useState("");
  const [jobsFinished, setJobsFinished] = useState(0);  // bumped when a job ends, to refresh agent keys
  const { runs, error: runsError, reload } = useRuns(id);
  const onScanFinished = () => { reload(); setJobsFinished((n) => n + 1); };

  useEffect(() => {
    api("/api/projects").then((all) => setProject(all.find((p) => p.id === id) || false))
      .catch((e) => setError(e.message));
  }, [id]);

  async function rotate() {
    if (!window.confirm("Create a new token? The old one stops working immediately.")) return;
    try { setRotated((await post(`/api/projects/${id}/rotate-token`)).token); }
    catch (err) { setError(err.message); }
  }

  if (project === false) return <p className="error">Project not found.</p>;
  if (!project || !runs) return <><ErrorText error={error || runsError} /><p className="muted">Loading…</p></>;

  const tabs = [["overview", "Overview"], ["runs", "All scans"], ["agent", "Agent mode"]];
  return (
    <>
      <a className="back" href="#/">← All projects</a>
      <div className="project-title">
        <div>
          <h1>{project.name}</h1>
          <p className="muted small">{project.repo || "no repository"} · token {project.token_prefix}…</p>
        </div>
        <button className="ghost small" onClick={rotate}>New token</button>
      </div>
      <ErrorText error={error} />
      {rotated && <section className="card"><TokenPanel token={rotated} /></section>}
      <div className="tabs" role="tablist">
        {tabs.map(([key, label]) => (
          <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? "active" : ""}
                  onClick={() => navigate(`/project/${id}${key === "overview" ? "" : "/" + key}`)}>{label}</button>
        ))}
      </div>
      {tab === "overview" && <Overview projectId={id} runs={runs} demo={demo} onScanFinished={onScanFinished} />}
      {tab === "runs" && <Runs runs={runs} />}
      {tab === "agent" && (
        <>
          <Domains projectId={id} demo={demo} />
          <AgentKeys projectId={id} refresh={jobsFinished} demo={demo} />
          <Jobs projectId={id} onFinished={onScanFinished} demo={demo} />
        </>
      )}
    </>
  );
}
