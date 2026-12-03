// Small building blocks shared by several pages: pills, copy boxes, charts, finding cards.
import { useState } from "react";
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";

// The same colours as the CSS variables in styles.css (charts need them as values).
export const SEVERITY_COLORS = {
  high: "#ef5a4f", medium: "#e9962f", low: "#4aa8d4", pass: "#35b77d", info: "#7d8b99",
};
// Respect the operating system's "reduce motion" accessibility setting.
const ANIMATE = !(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
const TOOLTIP_STYLE = { background: "#151c25", border: "1px solid #2b3846", borderRadius: 8, color: "#e6edf3" };

/** The shield logo, drawn as an inline SVG (no image file needed). */
export function Shield() {
  return (
    <svg className="shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <path d="M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5l8-3z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  );
}

/** A small coloured label, e.g. HIGH or PASS. */
export function Pill({ severity, children }) {
  return <span className={`pill ${severity}`}>{children ?? severity}</span>;
}

/** An error message, or nothing when there is no error. role="alert" makes screen readers announce it. */
export function ErrorText({ error }) {
  return error ? <p className="error" role="alert">{error}</p> : null;
}

/** Show a UTC time from the server ("...Z") in the viewer's own time zone. */
export function formatTime(iso) {
  return iso ? new Date(iso).toLocaleString() : "—";
}

/** Copy text to the clipboard; falls back to selecting it if the browser refuses. */
export function CopyBox({ text, label = "Copy", multiline = false }) {
  const [copied, setCopied] = useState(false);
  async function copy(e) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);   // the button says "Copied" for 1.5 seconds
    } catch {
      // Clipboard access can be refused (e.g. on plain http in some browsers):
      // select the text instead, so Ctrl+C still works.
      const box = e.currentTarget.parentElement.querySelector(".copytext");
      window.getSelection().selectAllChildren(box);
    }
  }
  return (
    <div className={`copybox ${multiline ? "multi" : ""}`}>
      <code className="copytext">{text}</code>
      <button className="ghost small" onClick={copy}>{copied ? "Copied" : label}</button>
    </div>
  );
}

/** The four big numbers at the top of the overview. */
export function StatTiles({ run }) {
  const tiles = [["high", run.high], ["medium", run.medium], ["low", run.low], ["pass", run.passed]];
  return (
    <div className="tiles">
      {tiles.map(([sev, n]) => (
        <div key={sev} className={`tile ${sev}`}>
          <div className="tile-n">{n}</div>
          <div className="tile-l">{sev === "pass" ? "passed" : sev}</div>
        </div>
      ))}
    </div>
  );
}

/** Ring chart of one scan's results by severity. */
export function SeverityDonut({ run }) {
  const data = [
    { name: "high", value: run.high }, { name: "medium", value: run.medium },
    { name: "low", value: run.low }, { name: "pass", value: run.passed },
  ].filter((d) => d.value > 0);   // zero-sized slices would only add gaps
  if (!data.length) return <p className="muted">No results in this run.</p>;
  return (
    <ResponsiveContainer width="100%" height={190}>
      <PieChart>
        {/* paddingAngle draws gaps between slices; with a single slice it would
            leave an unwanted gap in the ring, so it is only used for 2+ slices. */}
        <Pie data={data} dataKey="value" nameKey="name" innerRadius={52} outerRadius={80}
             paddingAngle={data.length > 1 ? 2 : 0} stroke="none" isAnimationActive={false}>
          {data.map((d) => <Cell key={d.name} fill={SEVERITY_COLORS[d.name]} />)}
        </Pie>
        <Tooltip contentStyle={TOOLTIP_STYLE} itemStyle={{ color: "#e6edf3" }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

/** Stacked bars of findings per run, oldest on the left, so improvement reads left to right. */
export function HistoryChart({ runs }) {
  // runs arrive newest first; take the 20 newest and put the oldest on the left.
  const data = [...runs].slice(0, 20).reverse().map((r) => ({
    name: `#${r.id}`, high: r.high, medium: r.medium, low: r.low,
  }));
  if (!data.length) return null;
  return (
    <ResponsiveContainer width="100%" height={210}>
      <BarChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#263241" vertical={false} />
        <XAxis dataKey="name" stroke="#8a99a8" fontSize={11} tickLine={false} />
        <YAxis allowDecimals={false} stroke="#8a99a8" fontSize={11} tickLine={false} />
        <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(255,255,255,0.04)" }} />
        {/* Keep the legend in severity order instead of alphabetical order. */}
        <Legend wrapperStyle={{ fontSize: 12 }} itemSorter={(item) => ["high", "medium", "low"].indexOf(item.value)} />
        <Bar dataKey="high" stackId="a" fill={SEVERITY_COLORS.high} isAnimationActive={ANIMATE} animationDuration={500} />
        <Bar dataKey="medium" stackId="a" fill={SEVERITY_COLORS.medium} isAnimationActive={ANIMATE} animationDuration={500} />
        <Bar dataKey="low" stackId="a" fill={SEVERITY_COLORS.low} radius={[3, 3, 0, 0]} isAnimationActive={ANIMATE} animationDuration={500} />
      </BarChart>
    </ResponsiveContainer>
  );
}

/** One finding: severity, title, endpoint, explanation, fix and evidence. */
export function FindingCard({ f }) {
  return (
    <div className={`finding sev-${f.severity}`}>
      <div className="finding-head">
        <Pill severity={f.severity} />
        <strong>{f.title}</strong>
        {f.endpoint && <code className="endpoint">{f.endpoint}</code>}
      </div>
      <div className="muted small">{f.check} · {f.owasp} · confidence: {f.confidence}</div>
      <p>{f.detail}</p>
      {f.fix && <p className="fix"><b>Fix:</b> {f.fix}</p>}
      {f.evidence?.length > 0 && <pre className="evidence">{f.evidence.join("\n")}</pre>}
    </div>
  );
}
