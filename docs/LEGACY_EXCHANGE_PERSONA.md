# Legacy Exchange Persona

## Purpose

The public service intentionally appears to be an outdated on-premises
Exchange deployment so scanners and human operators direct legacy Exchange
probes into monitored controls. The goal is a coherent decoy, not a vulnerable
Exchange installation.

The default persona is:

- Exchange Server 2016 CU9 base build `15.1.1466.3`.
- Windows Server 2012 R2-era IIS 8.5.
- Stable frontend and backend identifiers supplied through environment
  variables.
- A Linux reverse proxy or WAF terminating the public TCP/TLS connection and
  forwarding to the apparent IIS/Exchange application.

This explains a Linux network fingerprint at the edge while preserving
IIS/ASP.NET and Exchange behavior at the application layer.

## Endpoint Behavior

| Endpoint | Behavior |
| --- | --- |
| `/owa` and `/owa/` | Redirect to the captured OWA forms-login page. |
| `/owa/auth.owa` | Render and process the OWA forms-login interaction. |
| `/ecp/` | Redirect to OWA forms authentication with an ECP return URL. |
| `/EWS/Exchange.asmx` and EWS descendants | Challenge with Negotiate, NTLM, and Basic. |
| `/Microsoft-Server-ActiveSync` | Advertise ActiveSync versions and commands to OPTIONS; challenge other requests with Basic. |
| `/PowerShell/` | Challenge with Basic, Negotiate, and NTLM. |
| `/rpc/` and `/RpcWithCert/` | Challenge with Negotiate and NTLM. |

Every challenge is logged before the response is returned. Supplying an
Authorization header creates a credential-attempt observation; merely
receiving a 401 challenge does not.

Blank OWA form posts remain observable but do not increment the credential
counter. A username, password, Basic value, NTLM token, or Negotiate token does.

## Autodiscover Ownership

Autodiscover is intentionally absent from this application because it is owned
by the production mail platform. Reverse-proxy routing must select that
platform before any generic OWA route. The honeypot must not claim the
Autodiscover hostname or path.

## Stable Response Identity

Configure these values once per deployed persona and retain them across
restarts:

```dotenv
EXCHANGE_BUILD=15.1.1466.3
IIS_SERVER=Microsoft-IIS/8.5
EXCHANGE_FRONTEND_SERVER=MAIL01
EXCHANGE_BACKEND_SERVER=MAIL01
EXCHANGE_AUTH_REALM=owa
```

Responses include the stable Exchange/IIS identity plus a unique
`request-id`. The server-validated `ASP.NET_SessionId` remains stable for the
configured session lifetime.

## Intentional Exclusions

- No real Exchange, directory, mailbox, or administrative backend.
- No exploit emulation that executes attacker-supplied code.
- No Autodiscover route.
- No synthetic authenticated mailbox or administration experience in version
  1.2. That work is deferred to a separate project and release.
- No changes to the captured OWA page or its embedded binary assets.

## References

- [Exchange Server build numbers and release dates](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates)
- [Installing IIS 8.5 on Windows Server 2012 R2](https://learn.microsoft.com/en-us/iis/install/installing-iis-85/installing-iis-85-on-windows-server-2012-r2)
- [EWS applications and the Exchange architecture](https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/ews-applications-and-the-exchange-architecture)
- [Handling Exchange ActiveSync HTTP OPTIONS requests](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-ashttp/bc92056f-5c48-4775-9f0d-b16b86998e55)
