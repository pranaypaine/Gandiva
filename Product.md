![Gandiva Logo](./images/logo.png)

> A mythological weapon that had the ability to throw infinite arrows.
> A weaponized system that can penetrate into systems.

---

# Gandiva — AI Agent-Driven Penetration Testing

**Give Gandiva a domain. It finds vulnerabilities, exploits them, maps the attack path, and remediates — end to end, autonomously.**

---

## Overview

Traditional penetration testing is slow, expensive, and point-in-time. Security teams wait weeks for a report that describes what was vulnerable — not what was actually exploitable, and never with the speed that modern attack surfaces demand.

Gandiva is an autonomous AI pentesting platform. Point it at a domain or target scope, and a fleet of AI agents takes over: enumerating the attack surface, discovering vulnerabilities, chaining exploits in a controlled environment, building a full attack path, and generating actionable remediation reports. When access is granted, Gandiva can apply fixes directly.

Like the mythological bow that could fire infinite arrows without exhausting its quiver, Gandiva operates continuously — probing, adapting, and escalating until the full exposure of a target is understood.

---

## The Problem

| Challenge | Impact |
|---|---|
| Manual pentests are expensive and infrequent | Vulnerabilities persist for months between assessments |
| Testers find vulnerabilities but rarely chain them | True blast radius of an exploit is underestimated |
| Reports describe issues but not exploitability | Engineering teams de-prioritize findings they can't reproduce |
| Remediation is disconnected from testing | Fix cycles are long and unverified |
| Attack surface grows faster than teams can assess | Cloud assets, APIs, and services go untested |

---

## How It Works

Gandiva operates as an orchestrated team of specialized AI agents that collaborate across the full penetration testing lifecycle.

### Phase 1 — Reconnaissance & Surface Mapping
Given a domain or CIDR range, Gandiva autonomously:
- Enumerates subdomains, open ports, and exposed services
- Fingerprints technologies, frameworks, and versions
- Identifies APIs, authentication endpoints, and admin surfaces
- Maps cloud assets, S3 buckets, exposed storage, and misconfigured services

### Phase 2 — Vulnerability Discovery
AI agents continuously probe the discovered surface:
- Web application scanning (SQLi, XSS, SSRF, XXE, IDOR, auth bypass, and more)
- Infrastructure and network vulnerability detection (CVE matching, misconfiguration analysis)
- API security testing (broken object-level auth, excessive data exposure, injection flaws)
- Secrets and credential exposure scanning (keys in headers, responses, and JavaScript)

### Phase 3 — Exploitation in a Controlled Environment
Unlike passive scanners, Gandiva attempts live exploitation under strict controlled conditions:
- Confirms true exploitability — eliminating false positives
- Executes exploit chains autonomously, adapting tactics based on what succeeds
- Operates within defined scope and blast-radius constraints at all times
- All actions are logged with full forensic fidelity

### Phase 4 — Attack Path Construction
After exploitation, Gandiva assembles a complete attack graph:
- Shows the full chain from initial foothold to maximum impact
- Highlights pivot points, privilege escalation paths, and lateral movement vectors
- Visualizes which vulnerabilities are individually minor but catastrophic when chained
- Prioritizes findings by real-world exploitability, not theoretical severity

### Phase 5 — Reporting
Gandiva generates two report tiers automatically:

**Executive Report** — Business-language summary of exposure, risk rating, and strategic recommendations.

**Technical Report** — Full finding details including:
- Reproduction steps and proof-of-concept evidence
- Attack path diagram with node-by-node breakdown
- CVE references and CVSS scoring
- Remediation guidance with code-level specifics where applicable

### Phase 6 — Autonomous Remediation *(optional, requires access grant)*
When credentials or deployment access are provided:
- Applies configuration fixes (firewall rules, header hardening, permission corrections)
- Patches known CVEs via package updates in supported environments
- Validates that remediation was successful by re-running the exploit chain
- Produces a remediation verification report

---

## Architecture

```
                          ┌─────────────────────┐
                          │   Gandiva Orchestrator│
                          │   (Planner Agent)    │
                          └────────┬────────────┘
                                   │
          ┌──────────┬─────────────┼──────────────┬──────────────┐
          ▼          ▼             ▼               ▼              ▼
   ┌──────────┐ ┌─────────┐ ┌──────────┐  ┌───────────┐  ┌──────────────┐
   │  Recon   │ │  Vuln   │ │ Exploit  │  │ AttackPath│  │ Remediation  │
   │  Agent   │ │ Scanner │ │  Agent   │  │  Builder  │  │    Agent     │
   └──────────┘ └─────────┘ └──────────┘  └───────────┘  └──────────────┘
          │          │             │               │              │
          └──────────┴─────────────┴───────────────┴──────────────┘
                                   │
                          ┌────────▼────────┐
                          │  Findings Store  │
                          │  & Report Engine │
                          └─────────────────┘
```

**Target types supported:** Web applications, APIs, cloud infrastructure (AWS, GCP, Azure), internal networks (via agent deployment), containerized environments, and Active Directory.

---

## Key Capabilities

| Capability | Description |
|---|---|
| **Autonomous Recon** | Full surface enumeration from a single domain — subdomains, ports, services, cloud assets |
| **Live Exploitation** | Confirms real exploitability with controlled proof-of-concept execution |
| **Attack Path Mapping** | Constructs end-to-end exploit chains showing true blast radius |
| **Adaptive Tactics** | Agents adjust techniques dynamically based on target responses |
| **Dual-Tier Reporting** | Executive summaries and deep-dive technical reports generated automatically |
| **Autonomous Remediation** | Applies and verifies fixes directly when deployment access is granted |
| **Scope Enforcement** | Hard scope boundaries prevent any out-of-scope interaction |
| **Continuous Pentesting** | Scheduled campaigns detect regressions and new exposures as infrastructure changes |

---

## Use Cases

### Security & Red Teams
Replace point-in-time engagements with continuous autonomous assessment. Use Gandiva to cover breadth at scale while human experts focus on high-complexity scenarios.

### DevSecOps & Engineering
Integrate Gandiva into the SDLC. Run scoped assessments against staging environments before every major release and gate deployments on pentest results.

### Compliance & GRC
Satisfy penetration testing requirements for PCI DSS, SOC 2, ISO 27001, and HIPAA with automated, evidence-backed reports mapped to each control.

### Bug Bounty Programs
Enumerate and validate your own attack surface before external researchers do. Triage internally and submit only confirmed, high-impact findings.

### MSSPs & Consultancies
Deliver consistent, scalable pentest engagements. Reduce time-to-report from weeks to hours while maintaining the depth clients expect.

---

## Vulnerability Coverage

Gandiva's agents cover the full **OWASP Top 10** and beyond:

| Category | Examples |
|---|---|
| Injection | SQLi, NoSQLi, Command injection, SSTI, XXE |
| Broken Authentication | Credential stuffing, session fixation, JWT attacks |
| Sensitive Data Exposure | Secrets in responses, misconfigured storage, insecure transport |
| Broken Access Control | IDOR, privilege escalation, path traversal, BOLA |
| Security Misconfiguration | Default credentials, open admin panels, permissive CORS, verbose errors |
| XSS & Client-Side | Reflected, stored, and DOM-based XSS; clickjacking |
| SSRF | Internal service access, cloud metadata endpoint probing |
| Infrastructure | Open ports, unpatched CVEs, weak cipher suites, exposed management interfaces |
| API Security | OWASP API Top 10, broken object-level auth, mass assignment |
| Supply Chain | Exposed CI/CD, dependency confusion, secrets in repositories |

---

## Differentiators

| | Gandiva | Manual Pentest | Vulnerability Scanners |
|---|---|---|---|
| Autonomous end-to-end execution | ✅ | ❌ | ❌ |
| Live exploitation (not just detection) | ✅ | ✅ | ❌ |
| Attack path chaining | ✅ | ✅ | ❌ |
| Adaptive AI-driven tactics | ✅ | ✅ | ❌ |
| Autonomous remediation | ✅ | ❌ | ❌ |
| Continuous / always-on | ✅ | ❌ | Partial |
| Time to first finding | Minutes | Days–Weeks | Minutes |
| Cost per engagement | Low | High | Low |
| Compliance-ready reports | ✅ | Manual | Partial |

---

## Getting Started

```bash
# Install the Gandiva CLI
pip install gandiva

# Authenticate
gandiva auth login

# Start a pentest engagement against a target domain
gandiva engage --target example.com --scope "*.example.com" --mode full

# Monitor progress and stream findings
gandiva engage status --watch

# Generate reports when complete
gandiva report generate --format pdf,html --output ./reports/
```

Or launch engagements from the Gandiva web dashboard with visual scope definition, real-time attack graph updates, and team collaboration on findings.

---

## Deployment Options

| Mode | Description |
|---|---|
| **SaaS** | Fully managed cloud deployment. Engage external targets immediately. |
| **Self-Hosted** | Deploy Gandiva in your own infrastructure for internal network assessments. |
| **Hybrid** | Cloud orchestration with on-premises agent nodes for internal + external coverage. |
| **Air-Gapped** | Fully isolated deployment for classified or regulated environments *(2027)* |

---

## Roadmap

- **Q3 2026** — Active Directory attack path simulation (Kerberoasting, ACL abuse, DCSync)
- **Q3 2026** — Container and Kubernetes attack modules (escape, lateral movement, secret extraction)
- **Q4 2026** — Natural language engagement scoping ("test our payment API for auth issues")
- **Q4 2026** — Verified remediation workflows with CI/CD pipeline integration
- **2027** — Air-gapped on-premises deployment for regulated and classified environments

---

## Contact

For early access, enterprise trials, or partnership inquiries, reach out at **security@gandiva.ai**.




