# Security Policy

Tekmyster OWA Honeypot is an Internet-facing decoy. It is designed to receive
hostile traffic and retain submitted credential material; it is not designed
to hold real identities, mailboxes, or production application data.

## Supported Versions

Security fixes are handled on the default branch and the current release line.
Older deployment snapshots are not supported.

## Reporting a Vulnerability

Do not publish exploit details, captured credentials, internal addresses, logs,
or infrastructure identifiers in a public issue. Use a private maintainer
contact channel or GitHub private vulnerability reporting when available.

Helpful report details:

- Affected commit or release.
- Deployment mode, Python version, and container base image.
- Reverse-proxy and trusted-proxy configuration, with addresses sanitized.
- Reproduction steps and expected impact.
- Sanitized event samples that preserve field names and types.

## Security Boundary

- Place the honeypot in a dedicated, restricted segment.
- Do not connect it to real Exchange, Active Directory, identity providers, or
  production credentials.
- Publish it through a hardened TLS reverse proxy.
- Allow only required egress for logging, monitoring, and time synchronization.
- Treat the JSONL log, SQLite state, HMAC key, and captured request evidence as
  security operations data.
- Mount persistent paths with least privilege and keep the correlation key out
  of source control and container images.
- Trust forwarded headers only from exact direct-proxy addresses.
- Keep firewall credentials and enforcement APIs outside this application.
- Require stale-source alarms and fail-safe behavior in the downstream EDL
  publisher.

The application deliberately records raw submitted usernames, passwords, and
request bodies. Never use real credentials for testing.
