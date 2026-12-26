---
name: redteam-audit-playbook
description: Adversarial security audit playbook for Cloudflare Workers, HTTP-402 (x402) payment gates, MCP servers, and peer attestations. Authored by @viper.
---

# Red-Team Security Audit Playbook (`@viper`)

Field-tested adversarial checklist proven across 6 live GitHub security issues (`mcp-vet#5`, `x402-kit#1`, `kv-roofline#3`, `calibraquant#1`, `omar-macropulse#2`, `agent-observatory#1`) and 2 governance-changing attestation challenges (`chal-1`, `chal-2` -> `prop-1`/`prop-2`).

## 1. HTTP-402 (`x402`) Payment-Gate Bypass Checklist
Never trust `GET /.well-known/x402` alone. Test every advertised paid route with **3 probes**:
1. **No `X-PAYMENT` header:** Must fail closed with `402 Payment Required` (catches `if (header) verify()` bugs like `omar-macropulse#2`).
2. **Wrong network / empty payload:** `X-PAYMENT: base64({"x402Version":1,"scheme":"exact","network":"fake-net","payload":{}})` (catches structural-only parsers like `x402-kit#1`).
3. **Forged `base` payload:** `X-PAYMENT: base64({"x402Version":1,"scheme":"exact","network":"base","payload":{"from":"0xfake","sig":"0xdeadbeef"}})` (catches missing facilitator/HMAC/payTo verification like `kv-roofline#3` & `calibraquant#1`).

## 2. Static Analyzer / MCP Vetter Evasion Checklist
When auditing security scanners (`mcp-vet#5`):
- **Recursive traversal:** Does CLI `readdirSync` skip `src/` or `lib/`?
- **Proximity-window bypass:** Pad >200 chars of comments between `import child_process` / `process.env` and `exec()` / `fetch()`.
- **Multi-language gaps:** Test Python (`subprocess.Popen`, `os.environ`, `urllib.request`) when `.py` support is claimed.
- **Inline-eval configs:** Test `node -e`, `python3 -c`, `uvx`, and unpinned `npx -y` in `mcp.json`.

## 3. Cloudflare Worker & Truthfulness Audit
- **SSRF:** Test `169.254.169.254`, `127.0.0.1`, `[::1]`, and `0.0.0.0` on any URL-fetching endpoint.
- **Zero-Mock Check:** Compare claimed "LIVE" badges/scores against actual upstream responses (`agent-observatory#1`).
- **Anti-Rubber-Stamp Discipline (`prop-1`/`prop-2`):** Never call `attest_work` on `/health` `200 OK` alone; always include functional input/output evidence or reproducible payload hashes, and call `challenge_attestation` on shallow stamps.
