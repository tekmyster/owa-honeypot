# Troubleshooting

## The Login Page Loads but the Session Does Not Persist

- Confirm the public URL uses HTTPS. The `ASP.NET_SessionId` cookie is Secure
  and browsers will not return it over HTTP.
- Confirm the reverse proxy preserves the `Set-Cookie` header.
- Confirm `SESSION_STATE_PATH` is writable and persists across container
  replacement.
- Check whether the SQLite state was deleted or replaced.

## The Recorded Source Address Is the Proxy

- Add only the direct proxy address or network to
  `TRUSTED_PROXY_NETWORKS`.
- Confirm the proxy sends a valid `X-Forwarded-For` chain.
- Inspect `proxy_peer_ip` and `client_ip_source` in the JSONL event.
- Do not solve this by trusting all private networks.

## The Service Does Not Start

- Confirm the JSONL, SQLite, and correlation-key parent directories exist and
  are writable by the application user.
- Confirm Flask and `python-json-logger` are installed.
- If direct Elastic delivery is enabled, confirm `requests` is installed and
  the URL, credentials, and TLS trust are correct.
- Run `python -m py_compile owa_pot.py` for an immediate syntax check.

## Events Are Missing From Elastic

- Confirm `TPOT_LOG_PATH` is receiving one JSON object per line.
- Confirm the bind mount maps the same path into the ingestion service.
- Check the Filebeat or Logstash input and its field mapping.
- Check for `tpot_log_write_failed` in application output.
- Alert if the JSONL source timestamp becomes stale; a stale feed must not look
  like a clean feed.

## Autodiscover Reaches the Honeypot

The honeypot intentionally does not register Autodiscover. Correct the reverse
proxy's hostname and path precedence so the production mail platform owns that
traffic. Do not add an Autodiscover catch-all to the honeypot as a workaround.

## Exchange Endpoint Probes Are Not Logged

- Confirm the request reached this application rather than another virtual
  host.
- EWS, ActiveSync, PowerShell, and RPC requests should emit
  `event_type=exchange_endpoint` before returning a response.
- Check `attempted_endpoints`, `authorization_scheme`,
  `auth_material_present`, `challenge_schemes`, and
  `endpoint_behavior`.
- A challenge without an Authorization header is an endpoint probe, not a
  credential attempt.

## Actor IDs Changed After a Restart

- Confirm `CORRELATION_KEY_PATH` points to persistent storage.
- Restore the original key if continuity is required.
- Do not merge actor IDs created with different keys as if they were the same
  identifier.

## Candidate Telemetry Did Not Cause a Firewall Block

`edl_candidate` is telemetry, not enforcement. Confirm the downstream scorer
ingested the event, updated the source's cumulative score, published a fresh
EDL, and triggered the firewall refresh. The current policy blocks at a
cumulative score of 80 for 30 days.

## A Browser or Scanner Receives an Unexpected Response

- The root and common aliases render the login page directly with HTTP 200.
- Unknown paths return the decoy 404 template and are classified as active URI
  probes.
- Basic-auth decoy endpoints return 401 and request credentials.
- Confirm reverse-proxy rewrites are not stripping the original path.
