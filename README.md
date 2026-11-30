# B2B, Security & Regulatory Intelligence MCP Server

[![b2b-security-regulatory-intel-mcp MCP server](https://glama.ai/mcp/servers/cadehockley-dot/b2b-security-regulatory-intel-mcp/badges/score.svg)](https://glama.ai/mcp/servers/cadehockley-dot/b2b-security-regulatory-intel-mcp)

Zero-dependency Python Model Context Protocol (MCP) server bridging AI agents (Claude Desktop, Cursor, Windsurf, Cline, n8n) directly to **9 live public Apify Store Actors** by [`the_magic_dragon`](https://apify.com/the_magic_dragon).

- **Docs & SEO Hub (`llms.txt` / `sitemap.xml`):** https://cadehockley-dot.github.io/b2b-security-regulatory-intel-mcp/
- **Official MCP Registry ID:** `io.github.cadehockley-dot/b2b-security-regulatory-intel-mcp` (`ghcr.io/cadehockley-dot/b2b-security-regulatory-intel-mcp:1.2.1`)

> **Hosted MCP Option (No Local Docker/Python Needed):**
> Connect directly via Apify's hosted MCP gateway:
> `https://mcp.apify.com/?actors=the_magic_dragon/b2b-email-deliverability-mcp,the_magic_dragon/web-security-tls-headers-mcp,the_magic_dragon/sec-edgar-filings-mcp,the_magic_dragon/au-domain-entity-rdap-mcp,the_magic_dragon/au-asx-gov-filings-mcp,the_magic_dragon/b2b-tech-stack-cms-detector-mcp,the_magic_dragon/github-oss-lead-intel-mcp,the_magic_dragon/saas-robots-sitemap-llms-audit-mcp,the_magic_dragon/pypi-npm-package-health-mcp`

---

## Available Tools & Live Apify Store Actors

| MCP Tool Name | Live Apify Actor Page | Pay-per-Event Pricing | What It Does |
|---|---|---|---|
| `audit_email_deliverability` | [B2B Email Deliverability & DNS Security Audit](https://apify.com/the_magic_dragon/b2b-email-deliverability-mcp) | `US$0.004` / valid domain | MX provider detection, true recursive RFC 7208 SPF lookups (10-lookup ceiling), DKIM selectors, DMARC alignment, MTA-STS, TLS-RPT, and BIMI scoring (`0–100`). |
| `audit_web_security_tls` | [Web Security, TLS Certificate & HTTP Headers Audit](https://apify.com/the_magic_dragon/web-security-tls-headers-mcp) | `US$0.004` / valid host | SNI TLS protocol/cipher & certificate expiry, HSTS/CSP/XFO/XCTO/Referrer-Policy/Permissions-Policy headers, `security.txt`, and DNS CAA posture (`A+`–`F`). |
| `fetch_sec_edgar_filings` | [SEC EDGAR Corporate Filings & 8-K Items](https://apify.com/the_magic_dragon/sec-edgar-filings-mcp) | `US$0.005` / filing item | Ticker/CIK resolution and rate-limited US 10-K, 10-Q, and 8-K filings with mapped Item descriptions and Archive document URLs. |
| `enrich_au_domain_rdap` | [AU Domain Entity & RDAP Intelligence](https://apify.com/the_magic_dragon/au-domain-entity-rdap-mcp) | `US$0.006` / valid domain | Official IANA/auDA RDAP lookups + MX/NS/SPF DNS fingerprints for `.au` and global domains. |
| `fetch_au_asx_gov_filings` | [AU ASX Filings & Gov Tenders/Datasets](https://apify.com/the_magic_dragon/au-asx-gov-filings-mcp) | `US$0.005` / item | ASX company announcements (`asx_announcements`) and Australian WA/QLD/Federal CKAN procurement datasets (`gov_tenders_datasets`). |
| `fingerprint_b2b_tech_stack` | [B2B Tech Stack, CMS & Growth Signals Detector](https://apify.com/the_magic_dragon/b2b-tech-stack-cms-detector-mcp) | `US$0.005` / valid site | Single-GET fingerprinting across CMS/frameworks, CRM/marketing tags, payments, CDN/hosting, ATS hiring signals, and public contacts. |
| `enrich_github_oss_repo` | [GitHub OSS Lead Intelligence & Repo Health](https://apify.com/the_magic_dragon/github-oss-lead-intel-mcp) | `US$0.005` / valid repo | GitHub repository health score (`0–100`), commercial GTM signals, owner/org metadata, latest release, and language breakdown. |
| `audit_saas_ai_crawlability` | [SaaS robots.txt, Sitemap & llms.txt AI Crawl Audit](https://apify.com/the_magic_dragon/saas-robots-sitemap-llms-audit-mcp) | `US$0.004` / valid site | AI bot policy matrix (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`), XML/gzip sitemaps, and `/llms.txt` readiness score (`0–100`). |
| `analyze_pypi_npm_package` | [PyPI & npm Package Health & Supply-Chain Risk](https://apify.com/the_magic_dragon/pypi-npm-package-health-mcp) | `US$0.004` / valid pkg | Real-time PyPI/npm freshness, deprecation/yanked checks, maintainer bus-factor, license hygiene, downloads, and health score (`0–100`). |

*Malformed or invalid inputs emit structured diagnostic errors and are not billed an event charge. All 9 Actors include automatic **Apify Store discounts** for Starter (`BRONZE`, 15–16% off), Scale (`SILVER`, 30% off), and Business/Enterprise (`GOLD+`, 45–46% off) tiers, plus pre-configured **public Apify Tasks** on [`apify.com/the_magic_dragon`](https://apify.com/the_magic_dragon).*

---

## Quick Start

### Option 1: Hosted Apify MCP (Zero Setup)

```json
{
  "mcpServers": {
    "b2b-security-regulatory-intel": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=the_magic_dragon/b2b-email-deliverability-mcp,the_magic_dragon/web-security-tls-headers-mcp,the_magic_dragon/sec-edgar-filings-mcp,the_magic_dragon/au-domain-entity-rdap-mcp,the_magic_dragon/au-asx-gov-filings-mcp,the_magic_dragon/b2b-tech-stack-cms-detector-mcp,the_magic_dragon/github-oss-lead-intel-mcp,the_magic_dragon/saas-robots-sitemap-llms-audit-mcp,the_magic_dragon/pypi-npm-package-health-mcp",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

### Option 2: Run This Stdio Bridge Locally (Python 3.12+ Stdlib Only)

```json
{
  "mcpServers": {
    "b2b-security-regulatory-intel": {
      "command": "python3",
      "args": ["/absolute/path/to/server.py"],
      "env": {
        "APIFY_TOKEN": "YOUR_APIFY_API_TOKEN"
      }
    }
  }
}
```

### Option 3: Docker

```bash
docker build -t b2b-security-regulatory-intel-mcp .
docker run -i --rm -e APIFY_TOKEN="YOUR_APIFY_API_TOKEN" b2b-security-regulatory-intel-mcp
```

---

## Importable n8n Workflows

Three ready-to-import n8n workflow JSON files calling your live Apify Store Actors are included in `./n8n/` (replace `<APIFY_API_TOKEN>` and `<SLACK_WEBHOOK_URL>` with your credentials in n8n after importing):

1. **[B2B Lead Qualification & Deliverability Gate](./n8n/n8n_b2b_lead_qualification_deliverability.json)** — `Webhook` -> `b2b-tech-stack-cms-detector-mcp` -> `b2b-email-deliverability-mcp` -> `au-domain-entity-rdap-mcp` -> qualified lead router.
2. **[SEC 8-K & ASX Material Alerts](./n8n/n8n_sec_asx_material_alerts.json)** — `Schedule Trigger (4h)` -> parallel `sec-edgar-filings-mcp` + `au-asx-gov-filings-mcp` -> `IF` material event filter -> Slack/Webhook alert.
3. **[DevTools OSS, `llms.txt` & PyPI/npm Risk Audit](./n8n/n8n_devtools_oss_ai_supply_chain_audit.json)** — `Webhook` -> `github-oss-lead-intel-mcp` -> `saas-robots-sitemap-llms-audit-mcp` -> `pypi-npm-package-health-mcp` -> high-intent GTM / deprecation Slack alert.

---

## License

MIT — see [LICENSE](./LICENSE). Listed on [Glama MCP Servers](https://glama.ai/mcp/servers/cadehockley-dot/b2b-security-regulatory-intel-mcp).
