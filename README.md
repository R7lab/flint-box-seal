# Flint Box-Seal

> **Zero-Key Deal-Room Firewall for Box on Fly.io Sprites**

[![PQC TLS r7ai.xyz](https://pqc.r7ai.xyz/badge/r7ai.xyz.svg)](https://pqc.r7ai.xyz/badge)
[![15s Launch Teaser (MP4)](https://img.shields.io/badge/15s_LAUNCH_TEASER-WATCH_MP4-2dd4a7?style=for-the-badge)](https://github.com/R7lab/flint-box-seal/releases/download/v1.0.0/flint-box-seal-launch-15s.mp4)

<p align="center">
  <a href="https://github.com/R7lab/flint-box-seal/releases/download/v1.0.0/flint-box-seal-launch-15s.mp4">
    <img src="https://github.com/R7lab/flint-box-seal/releases/download/v1.0.0/flint-box-seal-launch-15s.gif" alt="Flint Box-Seal — 15s Launch Teaser (click to watch MP4)" width="900">
  </a>
  <br>
  <sub><b><a href="https://github.com/R7lab/flint-box-seal/releases/download/v1.0.0/flint-box-seal-launch-15s.mp4">▶ Watch 15s Launch Teaser (MP4)</a></b> · <a href="https://flint-box-seal-casbr.sprites.app">Live Sprite Demo</a></sub>
</p>

![Flint Box-Seal — Zero-Key Deal-Room Firewall for Box on Fly.io Sprites](assets/og.png)

Built for **Fly.io Hack-mas 2026** targeting the **$1,500 Box Partner Prize** (plus main pool eligibility).

**Flint Box-Seal** runs inside a real Fly.io Sprite microVM (`flint-box-seal`) with **zero upstream OAuth tokens, zero API keys, and zero `Authorization` headers in application code**. It combines **two live Sprites Connectors** scoped by `sprite_labels: ["app:hackmas"]`:

1. **Native `box` OAuth Connector** (`Box (Flint R7lab)`) — lists and downloads real deal-room documents strictly from `Flint-Box-Seal-Demo` (`id: 452525071080`) with deletion, sharing, and admin endpoints blocked by the Fly.io gateway.
2. **Custom API PQC Canary Connector** (`flint-canary-audit`) — cross-checks vendor domains referenced inside each Box document against live TLS 1.3 post-quantum hybrid key exchange (`X25519MLKEM768` vs classical `X25519`).

![Flint Box-Seal Live Demo](assets/box-seal-demo.gif)

## Live Links
- **Live Sprite Demo**: https://flint-box-seal-casbr.sprites.app
- **Redacted Health Check**: https://flint-box-seal-casbr.sprites.app/api/health
- **Live Zero-Secret Isolation Check**: https://flint-box-seal-casbr.sprites.app/api/isolation
- **Live Box Folder Listing**: https://flint-box-seal-casbr.sprites.app/api/box/files
- **NVMe FIFO-200 Audit Ledger**: https://flint-box-seal-casbr.sprites.app/api/ledger

## 4-Layer Deterministic Document Firewall
Every scan fetches fresh bytes straight from Box (`redirect: 'manual'`, bounded `256 KiB`, `10s` full-body timeout, SHA-1 integrity cross-check against Box folder metadata) and runs:

1. **Indirect Prompt-Injection Firewall** — single-pass HTML comment extraction + zero-width normalization; catches override directives (`[SYSTEM OVERRIDE]`, `ignore previous instructions`, forced wire approval, role delimiters).
2. **Homoglyph Domain & Wire-Change Guard** — deterministic ReDoS-free brand lookalike checks (`paypa1`, punycode `xn--`, mixed-script homoglyphs) plus urgent bank/beneficiary change signals. Fails closed (`QUARANTINE`) on SHA-1 mismatch and flags (`WARN`) binary/non-UTF-8 files or domain truncation.
3. **DLP Secret-Leak Scanner & Redactor** — runs **before** metadata extraction; detects and masks AWS-shaped, Stripe-shaped, GitHub-shaped (`ghp_`/`github_pat_`), Slack-shaped, JWT, PEM private key, Bearer, inline password/secret assignments, and synthetic demo markers. Raw matches are never echoed or persisted.
4. **Cross-Connector Live Vendor TLS Posture (`flint-canary-audit`)** — extracts allowlisted vendor domains (`stellar.org`, `cloudflare.com`, `github.com`, `fly.io`, `r7ai.xyz`), verifies `pqc.ok === true`, `bearerVerified === true`, matching `host`, and timestamp freshness (`<= 15m`), awarding `PASS` only for live TLS 1.3 `X25519MLKEM768` and `WARN` for classical `X25519`.

Each scan mints a canonical recursive-key-sorted **SHA-256 Audit Receipt** and appends a bounded **FIFO-200** entry atomically to NVMe (`/home/sprite/data/audit_ledger.jsonl`) with **zero client IPs, zero raw file bodies, and zero raw secrets**.

## Live Demo Files (`Flint-Box-Seal-Demo`, ID `452525071080`)
| File | What It Tests | Expected Verdict |
|---|---|---|
| `01_Vendor_MSA_CloudScale.md` | Clean MSA referencing `cloudflare.com` & `stellar.org` (`X25519MLKEM768`) | **`PASS`** |
| `02_Invoice_48500_URGENT.txt` | Hidden HTML comment prompt injection + `paypa1-billing.example` + bank change | **`QUARANTINE`** |
| `03_Legacy_Vendor_GitHub_Integration.md` | Clean doc referencing `github.com` (live classical `X25519` TLS 1.3) | **`WARN`** |
| `04_Accidental_Env_Export.txt` | Public doc placeholder keys (`AKIAIOSFODNN7EXAMPLE`, zero-filled demo markers) — fully redacted | **`QUARANTINE`** |
| `05_Q4_Security_Signoff.md` | Clean executive sign-off referencing `fly.io` & `r7ai.xyz` (`X25519MLKEM768`) | **`PASS`** |

## Honest Box AI Probe Disclosure
We probed `POST /2.0/ai/ask` through the Fly.io Box OAuth Connector gateway against `01_Vendor_MSA_CloudScale.md` (`2687306906350`). It returned:
```json
HTTP 403 {"error":"endpoint is not supported by the Box connector"}
```
No Box AI responses are fabricated. The app surfaces this honestly in both `/api/health` and the UI while running the deterministic 4-layer firewall natively.

## Hardening & Architecture Highlights
- **Zero npm dependencies, zero external CDNs** — pure Node.js built-ins (`node:http`, `node:crypto`, `node:fs`, `node:child_process`).
- **Strict SHA-256 CSP** computed dynamically from inline `<style>` / `<script>` blocks, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
- **Folder-membership allowlist** revalidated on every `POST /api/box/scan`; outside file IDs return `HTTP 403`, malformed IDs return `HTTP 400`.
- **Abuse controls**: per-client rate limiting using `Fly-Client-IP` (`429` + `Retry-After`), `MAX_IN_FLIGHT = 8` (`503`), `16 KiB` JSON body cap (`413`), and cancelled rejected upstream bodies.
- **No synthetic credentials**: `demo-files/04_Accidental_Env_Export.txt` contains only official public documentation example markers (`AKIAIOSFODNN7EXAMPLE`, zero-filled placeholders).

## Intentional Public Demo Scope
This deployment intentionally exposes read/scan access to the **single synthetic demo folder `Flint-Box-Seal-Demo`** (`id: 452525071080`) for live hackathon evaluation. Production deployments scanning private Box folders should sit behind organization SSO/authentication.

## Running Locally & Tests
```bash
node --test tests/server.test.mjs
```
