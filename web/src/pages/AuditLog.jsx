// The audit log page: every security-relevant event for the user's projects.
import { useEffect, useState } from "react";
import { api } from "../api.js";
import { ErrorText, Pill, formatTime } from "../components.jsx";

// Which pill colour each audit status gets.
const STATUS_STYLE = { ok: "pass", failed: "high", refused: "high", blocked: "high", revoked: "medium" };

export default function AuditLog() {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => { api("/api/audit").then(setRows).catch((e) => setError(e.message)); }, []);

  return (
    <section className="card">
      <h2>Audit log</h2>
      <p className="muted">Every sign-in, token, verification, job and upload for your projects, newest first.</p>
      <ErrorText error={error} />
      {rows && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Action</th><th>Status</th><th>Target</th><th>IP</th><th>Detail</th></tr></thead>
            <tbody>
              {rows.map((r, i) => (
                // The audit rows have no id in the reply, and the list never changes order, so the index is fine as a key.
                <tr key={i}>
                  <td className="muted nowrap">{formatTime(r.at)}</td>
                  <td><code>{r.action}</code></td>
                  <td><Pill severity={STATUS_STYLE[r.status] || "info"}>{r.status}</Pill></td>
                  <td><code>{r.target}</code></td>
                  <td className="muted">{r.ip}</td>
                  <td className="muted">{r.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
