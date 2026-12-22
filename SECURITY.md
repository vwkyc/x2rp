# Security

## Reporting

Report vulnerabilities privately, through GitHub's **Report a vulnerability**
button on this repository's Security tab.

## Out of Scope

- **Local host access:** Dedicated single-tenant hosts; attacks assuming an already-compromised local OS user (loopback `127.0.0.1:8800` admin API, local `/api/setup` race, local environment or `PATH`) are out of scope.
- **No `/api/auth/logout` endpoint:** Intentional; admin sessions expire via idle (5 min) and absolute (8 h) TTLs and clear on restart.
- **Shared QUIC obfuscation secret:** The obfuscation key is server-wide and distributed to authenticated connectors for DPI camouflage and pre-QUIC datagram filtering, not per-connector identity or transport encryption (handled by connector bearer tokens and QUIC/TLS 1.3).
