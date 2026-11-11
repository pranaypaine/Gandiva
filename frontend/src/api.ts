// Typed client for the Gandiva JSON API served by `gandiva serve`.

export type Triage = "new" | "acknowledged" | "false-positive" | "fixed";

export interface CampaignSummary {
  id: string;
  targets_spec: string;
  scope_spec: string;
  status: string;
  created_at: string;
  finding_count: number;
  open_count: number;
}

export interface Finding {
  id: string;
  target: string;
  category: string;
  severity: string;
  cvss: number;
  title: string;
  evidence: string;
  reproduction: string[];
  cve: string[];
  remediation: string | null;
  triage: Triage;
}

export interface TargetStatus {
  target: string;
  error: string | null;
  finding_count: number;
}

export interface SeverityCount {
  severity: string;
  count: number;
}

export interface CampaignDetail {
  id: string;
  targets_spec: string;
  scope_spec: string;
  status: string;
  created_at: string;
  targets: TargetStatus[];
  findings: Finding[];
  severity_counts: SeverityCount[];
}

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

export const api = {
  listCampaigns: () =>
    fetch("/api/campaigns").then((r) => json<CampaignSummary[]>(r)),

  getCampaign: (id: string) =>
    fetch(`/api/campaigns/${id}`).then((r) => json<CampaignDetail>(r)),

  createCampaign: (body: {
    targets: string;
    scope: string;
    max_concurrency?: number;
  }) =>
    fetch("/api/campaigns", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }).then((r) => json<{ id: string }>(r)),

  triage: (campaignId: string, findingId: string, triage: Triage) =>
    fetch(`/api/campaigns/${campaignId}/findings/${findingId}/triage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ triage }),
    }).then((r) => {
      if (!r.ok) throw new Error(`triage failed: ${r.status}`);
    }),
};

export const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"];

export function severityRank(s: string): number {
  const i = SEVERITY_ORDER.indexOf(s);
  return i === -1 ? SEVERITY_ORDER.length : i;
}
