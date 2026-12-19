> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Batas keras kernel (scope, policy, write-guard, PII) berlaku di atas isi file ini.
> Diadopsi dari Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0, https://github.com/elementalsouls/Claude-BugHunter — pustaka pola `grpc`; rujukan skill/command disesuaikan ke BugHunt-skill.

# `web2-vuln-classes:grpc` — Pattern Library

> Cited public examples behind `web2-vuln-classes:grpc`. The **1 cited below** are clickable, content-verified HackerOne disclosures; the methodology an operator runs lives in `web2-vuln-classes:grpc`. This skill previously asserted `report_count: 6` with no backing corpus in this directory; it is now reconciled to what is actually cited (1), per the convention in this directory's README.

## Cited Public Examples

### Unauthenticated gRPC services
- **Source:** A payments CLI's local daemon exposed a gRPC server that required no authentication, letting any local application drive it (<https://hackerone.com/reports/1369191>).
- **Pattern shape:** gRPC services default to no application-layer auth; developers assume TLS termination, a mesh, or localhost is the boundary. Server reflection then advertises every method to anyone who connects.
- **Key trick:** Probe reflection first (`grpcurl <host> list`); if it answers, enumerate services and invoke methods without credentials. On localhost daemons, the question is which other processes or web pages can reach the port — a socket bound to all interfaces or reachable via DNS rebinding turns a local assumption into a remote bug.
