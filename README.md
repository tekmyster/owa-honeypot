# Tekmyster OWA Honeypot

An Outlook Web Access decoy for T-Pot, container deployments, and structured security telemetry.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](requirements.txt)
[![Release: 1.2.0](https://img.shields.io/badge/release-1.2.0-blue.svg)](RELEASE.md)
[![Tests](https://github.com/tekmyster/owa-honeypot/actions/workflows/test.yml/badge.svg)](https://github.com/tekmyster/owa-honeypot/actions/workflows/test.yml)

Tekmyster OWA Honeypot presents a realistic Outlook Web Access login surface, records submitted credentials and request evidence, and emits normalized JSONL events for Elastic/T-Pot ingestion. Server-validated sessions, HMAC-based actor correlation, URI classification, and persistent counters let downstream scoring connect both fast scans and slow attackers.

The decoy is intentionally designed to receive hostile Internet traffic. It is not an email server, authentication service, or replacement for Exchange.

## Project Status

**Status: Operational sensor — 1.2.0**

The current release is deployed and validated in a T-Pot integration using a TLS-terminating reverse proxy, persistent JSONL/state storage, Elastic ingestion, and downstream firewall EDL enforcement.

The default persona intentionally presents Exchange Server 2016 CU9 build
`15.1.1466.3` on IIS 8.5. It is obsolete by design so legacy Exchange probes
are drawn into the monitored path, while the application, reverse proxy,
network controls, and downstream scorer remain separate detection layers. See
[Legacy Exchange persona](docs/LEGACY_EXCHANGE_PERSONA.md).

Validated:

- OWA landing and login flow, including desktop and mobile layout handling.
- Form and HTTP Basic credential evidence capture.
- T-Pot-compatible JSONL output and optional direct Elastic shipping.
- Trusted-proxy source attribution.
- Endpoint-specific OWA, ECP, EWS, ActiveSync, PowerShell, and RPC behavior.
- Stable Exchange build and frontend/backend identity headers.
- Secure, server-validated session cookies and persistent actor/session counters.
- Three-attempt and three-active-URI candidate telemetry.
- Raw credential and request-body retention.
- Container startup and isolated correlation smoke tests.

Deployment-specific firewall automation, cumulative cross-honeypot scoring, allowlists, stale-source monitoring, and jail expiration are intentionally outside this application. The downstream enforcement service remains authoritative.

## Why This Project Exists

A normal web server log can show individual requests but often loses the thread between a landing-page visit, endpoint discovery, and later credential attempts. This project adds correlation and classification at the decoy so those events can be evaluated together without turning the honeypot into the firewall controller.

Any system running this project should be isolated from production workloads. The decoy should have no path to real mailboxes, directories, credentials, administrative networks, or trusted application data.

## Key Features

- Deliberately legacy IIS/ASP.NET and Exchange 2016 CU9 response behavior.
- OWA forms authentication and ECP-to-OWA forms redirects.
- EWS, ActiveSync, PowerShell, and RPC-specific authentication challenges.
- ActiveSync OPTIONS protocol and command advertisement.
- Autodiscover intentionally excluded so it can remain owned by the production
  mail platform.
- Raw form, Basic-auth, header, query, and request-body evidence.
- One JSON object per line for Filebeat, Logstash, and T-Pot.
- Optional direct Elasticsearch delivery.
- Random per-request and server-validated session identifiers.
- HMAC-derived actor correlation using source address, user agent, and host.
- SQLite-backed session, request, credential-attempt, and active-URI counters.
- Normalized URI families and interaction classes.
- Trusted-proxy-aware parsing of `X-Forwarded-For` and `X-Real-IP`.
- Scoring reasons and `edl_candidate` telemetry for an external enforcement pipeline.
- Secure, HttpOnly, SameSite=Lax `ASP.NET_SessionId` cookies.
- Persistent correlation key and state paths suitable for bind mounts.

## Architecture

```text
Internet
   |
TLS reverse proxy
   |
Tekmyster OWA Honeypot
   |-- JSONL evidence
   |-- SQLite correlation state
   `-- optional direct Elastic delivery
             |
       downstream scorer
             |
       firewall EDL / jail
```

The application observes and classifies. It does not edit firewall policy. See [Session correlation and scoring](docs/SESSION_CORRELATION.md) for the event contract.

## Installation

### Source installation

```bash
git clone https://github.com/tekmyster/owa-honeypot.git
cd owa-honeypot
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Load the environment file with your service manager or container runtime, then start the application:

```bash
python owa_pot.py
```

The default listener is `0.0.0.0:8088`.

### Container installation

```bash
docker build -t tekmyster-owa-honeypot:1.2.0 .
docker run -d \
  --name owa-honeypot \
  --restart unless-stopped \
  -p 127.0.0.1:8088:8088 \
  --env-file .env \
  -v owa-honeypot-data:/var/log/owa-honeypot \
  tekmyster-owa-honeypot:1.2.0
```

Publish the reverse proxy, not the Flask development listener, to the Internet. Terminate TLS at the proxy because the session cookie is intentionally marked `Secure`.

For an offline T-Pot build, pre-stage the required Python wheels or use an approved internal package source. Do not add credentials or private registry tokens to the image.

## Configuration

Start with [.env.example](.env.example).

Important settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8088` | Internal Flask listener port. |
| `EXCHANGE_BUILD` | `15.1.1466.3` | Advertised legacy Exchange build. |
| `IIS_SERVER` | `Microsoft-IIS/8.5` | Advertised IIS server header. |
| `EXCHANGE_FRONTEND_SERVER` | `MAIL01` | Stable frontend identity. |
| `EXCHANGE_BACKEND_SERVER` | `MAIL01` | Stable backend identity. |
| `EXCHANGE_AUTH_REALM` | `owa` | Basic-auth challenge realm. |
| `TPOT_LOG_PATH` | `/var/log/owa-honeypot/owa-honeypot.jsonl` | Persistent JSONL event stream. |
| `SESSION_STATE_PATH` | Beside the JSONL file | SQLite correlation state. |
| `CORRELATION_KEY_PATH` | Beside the JSONL file | Persistent HMAC key used for actor IDs. |
| `TRUSTED_PROXY_NETWORKS` | `127.0.0.0/8` | Comma-separated direct proxy networks. |
| `SESSION_IDLE_SECONDS` | `1800` | Idle lifetime for a session. |
| `SESSION_ABSOLUTE_SECONDS` | `86400` | Maximum session lifetime. |
| `MAX_BODY_BYTES` | `1048576` | Maximum captured request-body size. |
| `REMOTE_ELK_ENABLE` | `false` | Enables direct Elasticsearch delivery. |

Only add addresses that directly proxy traffic to this application to `TRUSTED_PROXY_NETWORKS`. Do not trust all private address space by default.

The honeypot does not register an Autodiscover endpoint. Keep the reverse-proxy
rules for the production Autodiscover hostname and path ahead of any generic
OWA routing.

## Data and Scoring

Events retain submitted usernames, passwords, and raw request bodies by design. This is honeypot evidence, not authentication data used by a real service. Never submit real credentials during testing.

The application emits local confidence fields and an `edl_candidate` signal. The downstream cumulative scorer owns the final policy. In the current integration, a total score of 80 or more produces a 30-day jail, including when an attacker accumulates evidence slowly across multiple honeypots.

## Operations

- Persist the directory containing the JSONL log, SQLite database, and correlation key.
- Back up the correlation key if stable actor IDs across rebuilds matter.
- Monitor JSONL freshness and alert when the source becomes stale.
- Keep the reverse proxy and ingestion path health-monitored.
- Restrict container egress to the destinations required for logging and time synchronization.
- Review [TROUBLESHOOTING.md](TROUBLESHOOTING.md) before a cutover or rollback.
- Review [SECURITY.md](SECURITY.md) for the deployment boundary and vulnerability-reporting guidance.
- Validate the endpoint persona against
  [docs/LEGACY_EXCHANGE_PERSONA.md](docs/LEGACY_EXCHANGE_PERSONA.md).

## Screenshots

| View | Image |
| --- | --- |
| Console output | ![Console Output](docs/OWA_honeypot_0.png) |
| Base screen | ![Base Screen](docs/OWA_honeypot_1.png) |
| Incorrect credentials | ![Incorrect Credentials](docs/OWA_honeypot_2.png) |
| Blank password | ![No Password](docs/OWA_honeypot_3.png) |
| Blank username | ![No Username](docs/OWA_honeypot_4.png) |
| JSON output | ![Log Output](docs/OWA_honeypot_5.png) |

## Distribution Contents

This repository contains the honeypot runtime, OWA templates and static assets, container configuration, tests, and operator documentation. It intentionally excludes captured credentials, event logs, SQLite state, HMAC keys, environment files, internal network details, deployment evidence, and firewall credentials.

## Upstream and Trademark Notice

This repository is derived from [joda32/owa-honeypot](https://github.com/joda32/owa-honeypot) and retains the Apache License 2.0. See [NOTICE](NOTICE) for attribution.

Tekmyster OWA Honeypot is an independent security-research project. It is not affiliated with, endorsed by, or sponsored by Microsoft. Microsoft, Outlook, Exchange, Outlook Web Access, Windows, and related names may be trademarks of Microsoft Corporation.

## License

Apache License 2.0. See [LICENSE](LICENSE).
