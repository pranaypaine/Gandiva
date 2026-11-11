import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, CampaignDetail as Detail, Finding, Triage, severityRank } from "../api";
import SeverityDonut from "./SeverityDonut";

const TRIAGE_OPTIONS: { value: Triage; label: string }[] = [
  { value: "new", label: "New" },
  { value: "acknowledged", label: "Ack" },
  { value: "false-positive", label: "False +" },
  { value: "fixed", label: "Fixed" },
];

function describeEvent(raw: string): string {
  try {
    const e = JSON.parse(raw);
    const k = e.kind || {};
    switch (k.type) {
      case "AgentStarted":
        return `▶ ${e.target} · ${k.agent} started`;
      case "AgentFinished":
        return `✓ ${e.target} · ${k.agent} finished (${k.findings_so_far} findings)`;
      case "FindingAdded":
        return `! ${e.target} · finding: ${k.finding?.title ?? "?"}`;
      case "TargetCompleted":
        return `✓ ${e.target} · completed`;
      case "TargetFailed":
        return `✗ ${e.target} · failed: ${k.reason}`;
      default:
        return raw;
    }
  } catch {
    return raw;
  }
}

function FindingCard({
  campaignId,
  finding,
  onTriaged,
}: {
  campaignId: string;
  finding: Finding;
  onTriaged: (id: string, t: Triage) => void;
}) {
  const [saving, setSaving] = useState(false);
  const triaged = finding.triage === "fixed" || finding.triage === "false-positive";

  async function setTriage(t: Triage) {
    setSaving(true);
    onTriaged(finding.id, t); // optimistic
    try {
      await api.triage(campaignId, finding.id, t);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className={`finding ${triaged ? "triaged" : ""}`}>
      <h3>
        <span className={`badge sev-${finding.severity}`}>{finding.severity}</span>
        {finding.title}
        <span className="pill">CVSS {finding.cvss.toFixed(1)}</span>
      </h3>
      <div className="kv">
        <strong>Target:</strong> {finding.target} &nbsp;·&nbsp; <strong>Category:</strong>{" "}
        {finding.category}
        {finding.cve.length > 0 && (
          <>
            {" "}
            &nbsp;·&nbsp; <strong>CVE:</strong> {finding.cve.join(", ")}
          </>
        )}
      </div>
      <div className="evidence">{finding.evidence}</div>
      {finding.reproduction.length > 0 && (
        <ol>
          {finding.reproduction.map((step, i) => (
            <li key={i}>{step}</li>
          ))}
        </ol>
      )}
      {finding.remediation && <div className="remediation">{finding.remediation}</div>}
      <div className="triage-controls">
        {TRIAGE_OPTIONS.map((opt) => (
          <button
            key={opt.value}
            className={finding.triage === opt.value ? "active" : ""}
            disabled={saving}
            onClick={() => setTriage(opt.value)}
          >
            {opt.label}
          </button>
        ))}
      </div>
    </div>
  );
}

export default function CampaignDetail() {
  const { id } = useParams<{ id: string }>();
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const logRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    if (!id) return;
    try {
      setDetail(await api.getCampaign(id));
    } catch (err) {
      setError(String(err));
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  // Live event stream while the campaign runs.
  useEffect(() => {
    if (!id) return;
    const src = new EventSource(`/campaigns/${id}/events`);
    src.onmessage = (e) => {
      setLog((prev) => [...prev.slice(-400), describeEvent(e.data)]);
      if (
        e.data.includes("FindingAdded") ||
        e.data.includes("TargetCompleted") ||
        e.data.includes("TargetFailed")
      ) {
        load();
      }
    };
    src.onerror = () => src.close();
    return () => src.close();
  }, [id, load]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [log]);

  if (error) return <div className="error-banner">{error}</div>;
  if (!detail) return <div className="empty">Loading…</div>;

  const findings = [...detail.findings].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity),
  );
  const open = findings.filter(
    (f) => f.triage !== "fixed" && f.triage !== "false-positive",
  ).length;
  const critHigh = findings.filter(
    (f) => f.severity === "Critical" || f.severity === "High",
  ).length;

  function applyTriage(findingId: string, t: Triage) {
    setDetail((prev) =>
      prev
        ? {
            ...prev,
            findings: prev.findings.map((f) =>
              f.id === findingId ? { ...f, triage: t } : f,
            ),
          }
        : prev,
    );
  }

  return (
    <>
      <Link to="/" className="back">
        ← back to campaigns
      </Link>
      <h1>{detail.targets_spec}</h1>

      <div className="card">
        <div className="kv">
          <strong>Scope:</strong> {detail.scope_spec} &nbsp;·&nbsp;{" "}
          <strong>Status:</strong>{" "}
          <span className={`status status-${detail.status}`}>{detail.status}</span>
        </div>
        <div className="exports" style={{ marginTop: 10 }}>
          <strong style={{ fontSize: 13 }}>Export: </strong>
          <a href={`/campaigns/${detail.id}/executive.md`}>Executive .md</a>
          <a href={`/campaigns/${detail.id}/report.md`}>Technical .md</a>
          <a href={`/campaigns/${detail.id}/export.csv`}>Findings .csv</a>
        </div>
      </div>

      <div className="stat-tiles">
        <div className="stat-tile">
          <div className="num">{findings.length}</div>
          <div className="lbl">Total findings</div>
        </div>
        <div className="stat-tile">
          <div className="num">{open}</div>
          <div className="lbl">Open (untriaged)</div>
        </div>
        <div className="stat-tile">
          <div className="num">{critHigh}</div>
          <div className="lbl">Critical + High</div>
        </div>
        <div className="stat-tile">
          <div className="num">{detail.targets.length}</div>
          <div className="lbl">Targets scanned</div>
        </div>
      </div>

      <h2>Severity breakdown</h2>
      <div className="card">
        <SeverityDonut counts={detail.severity_counts} />
      </div>

      <h2>Live log</h2>
      <div className="log" ref={logRef}>
        {log.length === 0 ? "Waiting for events…" : log.join("\n")}
      </div>

      {detail.targets.length > 0 && (
        <>
          <h2>Targets</h2>
          <table>
            <thead>
              <tr>
                <th>Target</th>
                <th>Status</th>
                <th>Findings</th>
              </tr>
            </thead>
            <tbody>
              {detail.targets.map((t) => (
                <tr key={t.target}>
                  <td>{t.target}</td>
                  <td>
                    {t.error ? (
                      <span className="status status-failed">failed: {t.error}</span>
                    ) : (
                      <span className="status status-completed">ok</span>
                    )}
                  </td>
                  <td>{t.finding_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2>Findings ({findings.length})</h2>
      {findings.length === 0 && <div className="empty">No findings yet.</div>}
      {findings.map((f) => (
        <FindingCard
          key={f.id}
          campaignId={detail.id}
          finding={f}
          onTriaged={applyTriage}
        />
      ))}
    </>
  );
}
