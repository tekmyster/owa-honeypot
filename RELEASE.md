# Tekmyster OWA Honeypot 1.2.0

Release date: 8 August 2026<br>
Release channel: Stable sensor release<br>
Semantic version: `1.2.0`

## Release changes

This release brings the public repository in line with the deployed T-Pot
sensor. It adds persistent session and actor correlation, trusted-proxy source
attribution, URI classification, credential-attempt counters, candidate
scoring telemetry, and normalized JSONL output.

The OWA sensor remains separate from enforcement. It supplies evidence to a
downstream cumulative scorer, which owns the 80-point threshold, allowlists,
firewall EDL publication, stale-source handling, and 30-day jail lifecycle.

## Upgrade notes

1. Persist the directory containing `TPOT_LOG_PATH`,
   `SESSION_STATE_PATH`, and `CORRELATION_KEY_PATH`.
2. Configure the exact direct reverse-proxy addresses in
   `TRUSTED_PROXY_NETWORKS`.
3. Terminate TLS before the application so browsers return the Secure session
   cookie.
4. Validate JSONL ingestion and field mappings before enabling downstream
   enforcement.
5. Retain the previous container image and state snapshot for rollback.

Deleting the SQLite state resets local counters and invalidates existing
session cookies. Replacing the correlation key changes future actor IDs.
