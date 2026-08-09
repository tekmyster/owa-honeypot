# Changelog

## Unreleased

- Raised the minimum Flask version to 3.1.3 so new installations cannot resolve
  to releases affected by the cache/session security advisories fixed upstream.
- Added a dependency-policy regression test for the supported Flask range.

## 1.2.0 - 2026-08-08

- Added server-validated OWA session cookies and persistent SQLite correlation state.
- Added HMAC-based actor IDs and random per-request IDs.
- Added normalized URI families, interaction classes, and active-URI counters.
- Added trusted-proxy validation before accepting forwarded client addresses.
- Added session and actor request, credential-attempt, and URI-count telemetry.
- Added local confidence reasons and downstream `edl_candidate` telemetry.
- Added a coherent Exchange 2016 CU9 and IIS 8.5 legacy persona.
- Added distinct OWA/ECP forms behavior and EWS, ActiveSync, PowerShell, and RPC
  authentication challenges.
- Added ActiveSync OPTIONS protocol advertisement.
- Logged unauthenticated endpoint probes before returning their challenges.
- Excluded Autodiscover so it remains separately routed to the production mail
  platform.
- Stopped counting blank OWA form submissions as credential attempts.
- Preserved raw username, password, and request-body evidence.
- Closed SQLite connections deterministically after each state transaction.
- Bounded request-body capture to one MiB by default.
- Added T-Pot-compatible JSONL output and optional Elastic delivery.
- Changed the default internal listener port to `8088`.
- Added unit tests, GitHub Actions validation, container packaging, release notes,
  security guidance, and operator troubleshooting.

## 1.1.0 - 2025-05-16

- Added structured JSON logging and optional Elasticsearch delivery.
- Added the Flask application factory and common OWA/Exchange decoy routes.
- Added IIS and ASP.NET response-header emulation.
