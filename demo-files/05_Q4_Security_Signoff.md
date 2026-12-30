# Q4 Security Architecture Sign-Off

**Document ID:** SEC-2026-Q4-003  
**Scope:** Fly.io Sprites Zero-Key Deal-Room Runtime (`fly.io`, `r7ai.xyz`)  
**Reviewed By:** Security Engineering & Infrastructure  
**Date:** 2026-12-30

## 1. Executive Summary
Production microVMs run on `fly.io` Sprites with zero upstream OAuth tokens or API keys stored in application memory, environment variables, or local filesystem volumes. All protected requests traverse the Sprites Connector control plane using short-lived label policies (`app:hackmas`).

## 2. Attestation & Post-Quantum Transport
Both `fly.io` and `r7ai.xyz` endpoints are continuously monitored for TLS 1.3 post-quantum hybrid key exchange (`X25519MLKEM768`). Immutable SHA-256 audit receipts are appended to a bounded FIFO ledger without logging client IP addresses or raw secret matches.

## 3. Approval
Approved for Q4 production readiness. All mandatory controls verified.
