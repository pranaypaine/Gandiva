import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, CampaignSummary } from "../api";

function NewCampaignForm({ onCreated }: { onCreated: (id: string) => void }) {
  const [targets, setTargets] = useState("http://127.0.0.1:3000");
  const [scope, setScope] = useState("127.0.0.1");
  const [concurrency, setConcurrency] = useState(5);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { id } = await api.createCampaign({
        targets,
        scope,
        max_concurrency: concurrency,
      });
      onCreated(id);
    } catch (err) {
      setError(String(err));
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h2>New Engagement</h2>
      {error && <div className="error-banner">{error}</div>}
      <div className="grid cols-2">
        <div>
          <label>Targets (comma-separated hosts / URLs / CIDR)</label>
          <input value={targets} onChange={(e) => setTargets(e.target.value)} required />
        </div>
        <div>
          <label>Scope (hard allow-list)</label>
          <input value={scope} onChange={(e) => setScope(e.target.value)} required />
        </div>
      </div>
      <div className="grid cols-2" style={{ marginTop: 12 }}>
        <div>
          <label>Max concurrency</label>
          <input
            type="number"
            min={1}
            max={50}
            value={concurrency}
            onChange={(e) => setConcurrency(Number(e.target.value))}
          />
        </div>
        <div style={{ display: "flex", alignItems: "flex-end" }}>
          <button className="primary" disabled={busy} type="submit">
            {busy ? "Launching…" : "Launch scan"}
          </button>
        </div>
      </div>
    </form>
  );
}

export default function Dashboard() {
  const [campaigns, setCampaigns] = useState<CampaignSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  async function load() {
    try {
      setCampaigns(await api.listCampaigns());
    } catch (err) {
      setError(String(err));
    }
  }

  useEffect(() => {
    load();
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, []);

  return (
    <>
      <NewCampaignForm onCreated={(id) => navigate(`/campaigns/${id}`)} />

      <h2>Campaigns</h2>
      {error && <div className="error-banner">{error}</div>}
      {campaigns === null && <div className="empty">Loading…</div>}
      {campaigns && campaigns.length === 0 && (
        <div className="empty">No campaigns yet. Launch one above.</div>
      )}
      <div className="row-list">
        {campaigns?.map((c) => (
          <div
            key={c.id}
            className="campaign-row"
            onClick={() => navigate(`/campaigns/${c.id}`)}
          >
            <div>
              <div className="target">{c.targets_spec}</div>
              <div className="meta">
                scope {c.scope_spec} · {new Date(c.created_at).toLocaleString()}
              </div>
            </div>
            <div className="spacer" />
            <span className="pill">
              {c.open_count}/{c.finding_count} open
            </span>
            <span className={`status status-${c.status}`}>{c.status}</span>
          </div>
        ))}
      </div>
    </>
  );
}
