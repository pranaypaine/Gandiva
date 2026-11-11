import { SeverityCount, SEVERITY_ORDER, severityRank } from "../api";

const COLORS: Record<string, string> = {
  Critical: "#ff4d4f",
  High: "#ff8c42",
  Medium: "#ffd166",
  Low: "#4f9cf9",
  Info: "#8a9bb3",
};

// A dependency-free SVG donut of findings by severity, with a legend.
export default function SeverityDonut({ counts }: { counts: SeverityCount[] }) {
  const ordered = [...counts].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity),
  );
  const total = ordered.reduce((sum, c) => sum + c.count, 0);

  if (total === 0) {
    return <div className="empty">No findings to chart.</div>;
  }

  const radius = 60;
  const stroke = 22;
  const circ = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="chart-wrap">
      <svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Findings by severity">
        <g transform="translate(80,80) rotate(-90)">
          {ordered.map((c) => {
            const frac = c.count / total;
            const dash = frac * circ;
            const el = (
              <circle
                key={c.severity}
                r={radius}
                cx="0"
                cy="0"
                fill="none"
                stroke={COLORS[c.severity] || "#8a9bb3"}
                strokeWidth={stroke}
                strokeDasharray={`${dash} ${circ - dash}`}
                strokeDashoffset={-offset}
              />
            );
            offset += dash;
            return el;
          })}
        </g>
        <text x="80" y="76" textAnchor="middle" fontSize="26" fontWeight="700" fill="var(--text)">
          {total}
        </text>
        <text x="80" y="96" textAnchor="middle" fontSize="11" fill="var(--text-dim)">
          findings
        </text>
      </svg>
      <div className="legend">
        {SEVERITY_ORDER.map((sev) => {
          const found = ordered.find((c) => c.severity === sev);
          if (!found) return null;
          return (
            <div className="item" key={sev}>
              <span className="swatch" style={{ background: COLORS[sev] }} />
              {sev}: <strong>{found.count}</strong>
            </div>
          );
        })}
      </div>
    </div>
  );
}
