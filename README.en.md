# 🛡️ authz-matrix

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![License](https://img.shields.io/badge/license-MIT-green)
![OWASP](https://img.shields.io/badge/OWASP-API%20%2B%20Web%20Top%2010-orange)
![AI](https://img.shields.io/badge/AI-built--in%20(offline)-purple)

**The authorized-pentest suite that explains what it found.**
One command runs a **crawler + JS endpoint extraction**, API
authorization testing, **authentication/session** checks, **stored/DOM
XSS**, **WebSocket** security, **MCP (AI agents)** auditing, nmap-style recon, injection, fuzzing, a
**new-flaw hunter**, known-CVE matching, advanced checks
(JWT/GraphQL/XXE/OAuth/NoSQL), **declarative templates**, **origin
behind CDN/WAF** discovery and web/cloud surface checks — and the
**built-in AI** prioritizes by real impact, **chains findings into
compromise paths**, explains every finding in plain language and
suggests the fix with a code example. Zero
dependencies, no account, your data never leaves your machine.

> Reports and UI are in Brazilian Portuguese by design (the underserved
> audience); this README is the English summary.

```bash
authz-matrix scan https://api.example.com --authorized --scope scope.json
# → terminal dashboard + relatorio.md + relatorio.html + relatorio.sarif
```

## Modules

| Module | What it does |
|---|---|
| **authz** | Multi-identity matrix (owner/other/admin/anonymous) × endpoints: **BOLA**, **BFLA**, **BOPLA** (OWASP API Top 10), enforcement detector, volatile-content normalization, matchers, replay confirmation |
| **authn** | **Authentication/session** (OWASP WSTG-ATHN/SESS): weak session cookie, ID entropy/sequence, **session fixation**, **user enumeration** (login/reset, 2 attempts — no brute force), **missing MFA** on sensitive flows, login without HTTPS |
| **xss** | **Stored XSS** (inert marker on a declared target + read-back) and **DOM XSS** (source→sink static analysis, `postMessage` without origin check) |
| **websocket** | Own RFC 6455 client: unauthenticated handshake, **CSWSH** (foreign Origin accepted), no TLS, echo/error leakage |
| **mcp** | **AI agents (Model Context Protocol)**, read-only — never calls `tools/call`: **unauthenticated** server, foreign **Origin** accepted (DNS rebinding), **tool poisoning** in descriptions/schemas, secrets in metadata, destructive/execution tools, duplicate names (shadowing), permissive schemas, plain HTTP (OWASP MCP Top 10) |
| **recon** | Own TCP connect port scan (nmap `-sT` principle), banners, version fingerprinting, risky exposure (Docker, Redis, SMB, RDP). Optional `--use-nmap` |
| **injection** | Reflected **XSS**, **SQLi** (error/boolean/time), **SSTI**, **path traversal**, **open redirect**, **SSRF** (operator allowlist), **command injection**, **CRLF** |
| **advanced** | **JWT** weak-secret offline cracking, **GraphQL** introspection/batching/suggestions, **XXE**, **prototype pollution**, passive **deserialization** blob detection, **OAuth/OIDC** misconfiguration + open redirect_uri, **host-header** injection, **NoSQL** injection |
| **fuzz** | Content discovery (`.git`, `.env`, backups, actuator...) with catch-all/SPA protection + hidden parameters. Parallel (`--workers`) under a hard rate cap |
| **hunter** | New-flaw hunter: smart fuzzing with an evolving corpus, differential analysis across roles, business-logic hypotheses (negative values, sequential IDs, coupon reuse, race) |
| **cve** | Local database of ~300 curated CVEs with **safe verification** (version/banner only — never fires an exploit), multi-branch ranges and CISA KEV marking (`update-cve-db`, `--kev-file`) |
| **crawl** | Same-origin spider (links, GET forms, robots/sitemap) + **JS endpoint extraction** (fetch/axios/WebSocket), bundle secrets, public source maps; parameterized endpoints feed injection/hunter |
| **templates** | Nuclei-style declarative JSON checks (12 built-in, `--templates file|dir`, `--template-tags`): content matchers, GET/HEAD only, no credential headers |
| **origin** | **Real origin IP behind CDN/WAF** (candidate subdomains, MX/SPF, cert SANs, CDN ranges, wildcard, scoring), **subdomain takeover**, DNS inventory — passive, never connects to the candidate |
| **evasion** | **Controlled WAF evasion** (encoding/case/SQL-comment/HPP proof variants) + **virtual-host discovery** |
| **edge** | **WAF/CDN** fingerprinting, **adaptive backoff** on 429/503/Retry-After, **cache poisoning** with safe proof (unique cache-buster + clean confirmation) |
| **surface** | Headers, cookies, CORS, weak JWT, exposure, banners/stack traces, methods, TLS, cloud metadata |

Established techniques (Burp Autorize/AuthMatrix, ZAP, Nuclei, ffuf,
nmap, coverage fuzzers), reimplemented from scratch — no third-party code.

## Install

```bash
git clone https://github.com/jorgehenrique-sec/authz-matrix
cd authz-matrix
pip install .                 # authz-matrix on PATH
# or: docker build -t authz-matrix . && docker run --rm authz-matrix --help
# shell completions:
authz-matrix completion bash >> ~/.bashrc   # zsh/fish also supported
```

## CI / GitHub Code Scanning

`scan` also writes `relatorio.sarif` (SARIF 2.1.0). See
[`examples/github-action-scan.yml`](examples/github-action-scan.yml) for a
ready workflow that uploads findings to the Security tab. Baseline diff
(`--baseline`/`--only-regressions`) fails CI only on new findings.

## Safeguards (responsible use)

- `--authorized` required + interactive scope confirmation;
- **declared scope file** (targets, expiry, modules, caps) with integrity
  checksum and **out-of-scope refusal** before any request;
- **hard caps** in code: max rate/volume, one host per run, no CIDR,
  cloud metadata never a direct target;
- **safe mode by default**: proof payloads, read-only; reuse/race only
  with `--aggressive` + permissive scope + declared target;
- **local audit log** (JSONL) of every run and refusal;
- evidence always redacted; credentials only via environment variables;
- no backdoor or embedded secret — protections are visible and equal
  for everyone.

## Honest limits

No brute force, DoS, destructive exploitation, persistence or reverse
shells. CVE findings mean "affected version detected" (backports may
already be patched). Reflected XSS only; stored/DOM and complex flows
need manual testing. The hunter produces replay-triaged **candidates** —
root cause still needs a human.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Jorge Henrique Moreira e Silva — pentester/AppSec, Brasília/DF, Brazil.
[LinkedIn](https://www.linkedin.com/in/jorge-henrique-moreira-e-silva) ·
[GitHub](https://github.com/jorgehenrique-sec)

Use only on systems you own or are expressly authorized to test — see
[SECURITY.md](SECURITY.md). MIT license.
