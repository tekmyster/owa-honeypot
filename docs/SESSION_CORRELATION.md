# Session correlation and scoring

The honeypot records enough state to connect a burst or a slow sequence of OWA probes without relying only on a browser cookie.

## Correlation model

- `request_id` is a random identifier for one request.
- `session_id` is a random 32-hex identifier stored in `ASP.NET_SessionId`. The cookie is `Secure`, `HttpOnly`, `SameSite=Lax`, and is accepted only while it exists in the server-side SQLite state.
- `actor_id` is an HMAC over the observed client IP, user agent, and host. The secret key is stored separately from the event log.
- Session and actor counters track request count, submitted-credential attempts, and unique active URI count.
- URI values are normalized before counting so high-cardinality numeric and token-like path components do not inflate the score.

The actor identifier is correlation telemetry, not an identity claim. NAT, user-agent changes, proxy changes, and distributed traffic can split or combine apparent actors.

## Source IP trust

`X-Forwarded-For` and `X-Real-IP` are accepted only when the socket peer belongs to `TRUSTED_PROXY_NETWORKS`. The default trusts loopback only. Configure the exact reverse-proxy addresses or networks at deployment time; do not trust every RFC1918 network by default.

Events include `proxy_peer_ip` and `client_ip_source` so attribution decisions can be audited.

## Event fields

Each JSONL event includes:

- correlation: `request_id`, `session_id`, `actor_id`, `session_new`, and `correlation_basis`;
- counters: session and actor request, credential-attempt, and active-URI counts;
- request classification: `normalized_uri`, `uri_family`, `active_uri`, and `interaction_class`;
- scoring telemetry: `malicious_confidence`, `score_reasons`, and `edl_candidate`;
- evidence: source and proxy addresses, method, path, headers, submitted username/password, and raw body.

This repository intentionally retains submitted credential material because it is a honeypot evidence source. Protect the event store as operational security data and set retention according to the deployment policy.

## Scoring boundary

The in-process score describes the current correlated OWA interaction. It does not edit a firewall or impose a jail. A downstream scorer should combine this feed with other honeypots by source IP, maintain the lifetime/cumulative score, and apply the enforcement policy. In the current integration, a cumulative score of 80 or more results in a 30-day jail.

Recommended low-noise treatment:

- landing pages, static assets, health checks, and EDL service requests do not independently justify a block;
- active endpoint probes raise confidence;
- multiple distinct active URIs raise confidence further;
- credential attempts accumulate, with three attempts producing an `edl_candidate` signal;
- the downstream scorer remains authoritative for the final 80-point decision and jail duration.

## Persistent paths

Keep these files on persistent storage shared with the container:

```dotenv
TPOT_LOG_PATH=/var/log/owa-honeypot/owa-honeypot.jsonl
SESSION_STATE_PATH=/var/log/owa-honeypot/owapot-state.sqlite3
CORRELATION_KEY_PATH=/var/log/owa-honeypot/.owapot-correlation-key
```

Changing or deleting the HMAC key changes future `actor_id` values. Deleting the SQLite file invalidates existing session cookies and resets local counters; it does not remove events already shipped to the downstream scorer.
