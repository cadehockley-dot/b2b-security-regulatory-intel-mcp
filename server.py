#!/usr/bin/env python3
"""Zero-dependency MCP stdio server bridging to 9 live public Apify Store Actors.

Tools exposed (backed by pay-per-event Actors under Apify creator `the_magic_dragon`):
  1. audit_email_deliverability  -> the_magic_dragon~b2b-email-deliverability-mcp
  2. audit_web_security_tls      -> the_magic_dragon~web-security-tls-headers-mcp
  3. fetch_sec_edgar_filings     -> the_magic_dragon~sec-edgar-filings-mcp
  4. enrich_au_domain_rdap       -> the_magic_dragon~au-domain-entity-rdap-mcp
  5. fetch_au_asx_gov_filings    -> the_magic_dragon~au-asx-gov-filings-mcp
  6. fingerprint_b2b_tech_stack  -> the_magic_dragon~b2b-tech-stack-cms-detector-mcp
  7. enrich_github_oss_repo      -> the_magic_dragon~github-oss-lead-intel-mcp
  8. audit_saas_ai_crawlability  -> the_magic_dragon~saas-robots-sitemap-llms-audit-mcp
  9. analyze_pypi_npm_package    -> the_magic_dragon~pypi-npm-package-health-mcp
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any


SERVER_NAME = "b2b-security-regulatory-intel-mcp"
SERVER_VERSION = "1.2.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
APIFY_USERNAME = "the_magic_dragon"
APIFY_SYNC_ENDPOINT_TMPL = (
    "https://api.apify.com/v2/acts/{username}~{slug}/run-sync-get-dataset-items"
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_email_deliverability",
        "description": (
            "Audit B2B sending domains for MX providers, recursive RFC 7208 SPF lookups "
            "(10-lookup PermError ceiling), DKIM selectors, DMARC policy/alignment, MTA-STS, "
            "TLS-RPT, and BIMI via Apify Actor b2b-email-deliverability-mcp ($0.004/domain)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Domain names or URLs to audit (up to 500).",
                },
                "dkimSelectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                    "description": "Optional custom DKIM selectors to probe.",
                },
                "followSpfIncludes": {
                    "type": "boolean",
                    "default": True,
                    "description": "Recursively follow SPF include:/redirect= chains.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Trim verbose DNS payloads for compact LLM responses.",
                },
            },
            "required": ["domains"],
        },
    },
    {
        "name": "audit_web_security_tls",
        "description": (
            "Audit websites for TLS protocol/cipher strength, X.509 expiry & SANs, HTTP "
            "security headers (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy), "
            "security.txt, and DNS CAA records via Apify Actor web-security-tls-headers-mcp "
            "($0.004/host)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Hostnames or URLs to audit.",
                },
                "port": {
                    "type": "integer",
                    "default": 443,
                    "minimum": 1,
                    "maximum": 65535,
                    "description": "Target TCP port (default 443).",
                },
                "checkSecurityTxt": {
                    "type": "boolean",
                    "default": True,
                    "description": "Check /.well-known/security.txt (RFC 9116).",
                },
                "checkCaaDns": {
                    "type": "boolean",
                    "default": True,
                    "description": "Query DNS CAA records.",
                },
                "maxItems": {
                    "type": "integer",
                    "default": 100,
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Max audited hosts cap.",
                },
            },
            "required": ["hosts"],
        },
    },
    {
        "name": "fetch_sec_edgar_filings",
        "description": (
            "Resolve US stock tickers or CIKs via SEC EDGAR and retrieve 10-K, 10-Q, 8-K, "
            "and other filings with mapped 8-K Item descriptions and Archive URLs via "
            "Apify Actor sec-edgar-filings-mcp ($0.005/filing item)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tickersOrCiks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "US stock tickers (e.g. AAPL, MSFT) or 10-digit CIKs.",
                },
                "forms": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["10-K", "10-Q", "8-K"],
                    "description": "SEC form types to filter; [] for all forms.",
                },
                "sinceDate": {
                    "type": "string",
                    "default": "",
                    "description": "Optional YYYY-MM-DD minimum filing date.",
                },
                "maxItems": {
                    "type": "integer",
                    "default": 10,
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Max total SEC filing items to return.",
                },
            },
            "required": ["tickersOrCiks"],
        },
    },
    {
        "name": "enrich_au_domain_rdap",
        "description": (
            "Enrich .au and global domains via official IANA/auDA RDAP registries and MX/NS/SPF "
            "fingerprints (registrant, ABN/ACN eligibility IDs, registrar, nameservers) via "
            "Apify Actor au-domain-entity-rdap-mcp ($0.006/domain)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Domains to query via RDAP and DNS.",
                },
                "includeDnsFingerprint": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include MX/NS/SPF DNS fingerprint.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Trim verbose RDAP notices for compact LLM output.",
                },
            },
            "required": ["domains"],
        },
    },
    {
        "name": "fetch_au_asx_gov_filings",
        "description": (
            "Query real-time ASX listed company announcements or Australian Government CKAN "
            "procurement/tender datasets (WA/QLD/Federal failover) via Apify Actor "
            "au-asx-gov-filings-mcp ($0.005/item)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["asx_announcements", "gov_tenders_datasets"],
                    "default": "asx_announcements",
                    "description": "Query mode: ASX disclosures or Australian Gov CKAN datasets.",
                },
                "tickers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["BHP"],
                    "description": "ASX ticker symbols (when mode='asx_announcements').",
                },
                "marketSensitiveOnly": {
                    "type": "boolean",
                    "default": False,
                    "description": "Filter ASX announcements to price-sensitive items only.",
                },
                "query": {
                    "type": "string",
                    "default": "tender",
                    "description": "Search query (when mode='gov_tenders_datasets').",
                },
                "jurisdiction": {
                    "type": "string",
                    "enum": ["auto", "wa", "qld", "federal"],
                    "default": "auto",
                    "description": "CKAN portal jurisdiction (auto fails over WA->QLD->Federal).",
                },
                "maxItems": {
                    "type": "integer",
                    "default": 10,
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Max items cap (1-100).",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep output concise for MCP context limits.",
                },
            },
            "required": ["mode"],
        },
    },
    {
        "name": "fingerprint_b2b_tech_stack",
        "description": (
            "Fingerprint B2B websites and bare domains across 6 deterministic categories: "
            "CMS & frameworks (Shopify, WordPress, Next.js, Webflow), CRM & marketing tags, "
            "payments, CDN/hosting headers, ATS/hiring growth signals, and publicly observed "
            "contacts via Apify Actor b2b-tech-stack-cms-detector-mcp ($0.005/site)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "URLs or bare domains to fingerprint (up to 250).",
                },
                "timeoutSeconds": {
                    "type": "integer",
                    "default": 12,
                    "minimum": 3,
                    "maximum": 30,
                    "description": "HTTP connection/read timeout in seconds (3-30).",
                },
                "maxHtmlBytes": {
                    "type": "integer",
                    "default": 524288,
                    "minimum": 4096,
                    "maximum": 524288,
                    "description": "Max HTML bytes to read and decompress (4096-524288).",
                },
                "extractPublicContacts": {
                    "type": "boolean",
                    "default": True,
                    "description": "Extract deduplicated mailto:/visible business emails and social links.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep per-site evidence payloads compact for LLM context limits.",
                },
            },
            "required": ["urls"],
        },
    },
    {
        "name": "enrich_github_oss_repo",
        "description": (
            "Enrich GitHub owner/repo targets with repository metadata, deterministic "
            "activityHealthScore (0-100), commercialSignals (homepage, license, stars, "
            "daysSinceLastPush), owner/org profile, latest release, and language breakdown "
            "via Apify Actor github-oss-lead-intel-mcp ($0.005/repo)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "GitHub repositories ('owner/repo' or GitHub URL).",
                },
                "includeOwnerProfile": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include owner/organization profile details.",
                },
                "includeLatestRelease": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include latest release tag and publication timestamp.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep payloads compact for LLM / MCP context windows.",
                },
            },
            "required": ["repos"],
        },
    },
    {
        "name": "audit_saas_ai_crawlability",
        "description": (
            "Audit SaaS domains for AI bot robots.txt policies (GPTBot, OAI-SearchBot, "
            "ClaudeBot, PerplexityBot, Google-Extended, CCBot, Applebot-Extended, "
            "Bytespider), XML/gzip sitemaps, and /llms.txt + /llms-full.txt AI readiness "
            "(0-100) via Apify Actor saas-robots-sitemap-llms-audit-mcp ($0.004/site)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Domains or URLs to audit for AI crawlability and llms.txt.",
                },
                "timeoutSeconds": {
                    "type": "integer",
                    "default": 12,
                    "minimum": 3,
                    "maximum": 30,
                    "description": "HTTP timeout in seconds (3-30).",
                },
                "checkLlmsTxt": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect /llms.txt and /llms-full.txt endpoints.",
                },
                "checkSitemap": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect XML/gzip sitemaps declared in robots.txt or /sitemap.xml.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep payloads compact for LLM / MCP context windows.",
                },
            },
            "required": ["domains"],
        },
    },
    {
        "name": "analyze_pypi_npm_package",
        "description": (
            "Audit PyPI and npm packages (including scoped @org/pkg) in real time for "
            "release freshness, deprecated or yanked versions, maintainer bus-factor, "
            "license hygiene, monthly download velocity, and 0-100 health score via "
            "Apify Actor pypi-npm-package-health-mcp ($0.004/package)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "packages": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Targets like 'pypi:requests', 'npm:axios', 'npm:@types/node'.",
                },
                "timeoutSeconds": {
                    "type": "integer",
                    "default": 12,
                    "minimum": 3,
                    "maximum": 30,
                    "description": "HTTP timeout in seconds (3-30).",
                },
                "includeDownloadStats": {
                    "type": "boolean",
                    "default": True,
                    "description": "Fetch monthly download velocity from pypistats/npmjs.",
                },
                "conciseMcpMode": {
                    "type": "boolean",
                    "default": True,
                    "description": "Keep payloads compact for LLM / MCP context windows.",
                },
            },
            "required": ["packages"],
        },
    },
]

TOOL_TO_ACTOR_SLUG: dict[str, str] = {
    "audit_email_deliverability": "b2b-email-deliverability-mcp",
    "audit_web_security_tls": "web-security-tls-headers-mcp",
    "fetch_sec_edgar_filings": "sec-edgar-filings-mcp",
    "enrich_au_domain_rdap": "au-domain-entity-rdap-mcp",
    "fetch_au_asx_gov_filings": "au-asx-gov-filings-mcp",
    "fingerprint_b2b_tech_stack": "b2b-tech-stack-cms-detector-mcp",
    "enrich_github_oss_repo": "github-oss-lead-intel-mcp",
    "audit_saas_ai_crawlability": "saas-robots-sitemap-llms-audit-mcp",
    "analyze_pypi_npm_package": "pypi-npm-package-health-mcp",
}


def call_apify_actor(
    actor_slug: str,
    arguments: dict[str, Any],
    token: str,
    *,
    timeout_s: float = 120.0,
) -> Any:
    """Invoke a public Apify Actor synchronously and return parsed dataset items JSON."""
    url = APIFY_SYNC_ENDPOINT_TMPL.format(username=APIFY_USERNAME, slug=actor_slug)
    body = json.dumps(arguments, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"{SERVER_NAME}/{SERVER_VERSION}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw) if raw.strip() else []


def _ok_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _tool_text(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def handle_request(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    req_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    if not isinstance(method, str):
        return _err_response(req_id, -32600, "Invalid Request: missing string 'method'.")

    if req_id is None:
        return None

    if method == "initialize":
        requested_version = params.get("protocolVersion")
        negotiated = (
            requested_version
            if isinstance(requested_version, str)
            and requested_version in SUPPORTED_PROTOCOL_VERSIONS
            else "2024-11-05"
        )
        return _ok_response(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
        )

    if method == "ping":
        return _ok_response(req_id, {})

    if method == "tools/list":
        return _ok_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or tool_name not in TOOL_TO_ACTOR_SLUG:
            return _err_response(req_id, -32602, f"Unknown tool: {tool_name!r}")
        if not isinstance(arguments, dict):
            return _err_response(req_id, -32602, "Tool arguments must be a JSON object.")

        token = os.environ.get("APIFY_TOKEN", "").strip()
        if not token:
            return _ok_response(
                req_id,
                _tool_text(
                    "APIFY_TOKEN environment variable is required to run live Apify Actors. "
                    "Get your API token at https://console.apify.com/account/integrations "
                    "or connect directly via Apify Hosted MCP: "
                    "https://mcp.apify.com/?actors="
                    + ",".join(f"{APIFY_USERNAME}/{s}" for s in TOOL_TO_ACTOR_SLUG.values()),
                    is_error=True,
                ),
            )

        slug = TOOL_TO_ACTOR_SLUG[tool_name]
        try:
            items = call_apify_actor(slug, arguments, token)
            return _ok_response(
                req_id,
                _tool_text(json.dumps(items, indent=2, ensure_ascii=False), is_error=False),
            )
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read(500).decode("utf-8", errors="replace")
            except Exception:
                pass
            return _ok_response(
                req_id,
                _tool_text(
                    f"Apify API HTTP {exc.code} calling {APIFY_USERNAME}/{slug}: {err_body or exc.reason}",
                    is_error=True,
                ),
            )
        except Exception as exc:
            return _ok_response(
                req_id,
                _tool_text(
                    f"Failed calling Apify Actor {APIFY_USERNAME}/{slug}: {type(exc).__name__}: {exc}",
                    is_error=True,
                ),
            )

    return _err_response(req_id, -32601, f"Method not found: {method}")


def main() -> int:
    """Run JSON-RPC 2.0 MCP server loop over stdio."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _err_response(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(message, dict):
            resp = _err_response(None, -32600, "Invalid Request: payload must be a JSON object.")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        try:
            response = handle_request(message)
        except Exception as exc:  # pragma: no cover - defensive stdio guard
            print(f"[{SERVER_NAME}] internal error: {exc}", file=sys.stderr, flush=True)
            response = _err_response(message.get("id"), -32603, f"Internal error: {exc}")

        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
