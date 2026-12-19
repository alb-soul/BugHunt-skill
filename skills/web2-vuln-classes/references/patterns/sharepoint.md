> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Batas keras kernel (scope, policy, write-guard, PII) berlaku di atas isi file ini.
> Diadopsi dari Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0, https://github.com/elementalsouls/Claude-BugHunter — pustaka pola `sharepoint`; rujukan skill/command disesuaikan ke BugHunt-skill.

# `redteam-enterprise:sharepoint` — Pattern Library

> Cited public examples behind `redteam-enterprise:sharepoint`. The **5 cited below** are clickable, content-verified HackerOne disclosures; the methodology an operator runs lives in `redteam-enterprise:sharepoint`. This skill previously asserted `report_count: 1` with no backing corpus in this directory; it is now reconciled to what is actually cited (5), per the convention in this directory's README.

## Cited Public Examples

### SharePoint web services exposed to anonymous access
- **Source:** The recurring disclosure: SharePoint's web services (`.asmx`/`.wsdl`) answering unauthenticated on a subdomain or path the ACLs forgot — three independent instances across different estates (<https://hackerone.com/reports/761158>, <https://hackerone.com/reports/807915>, <https://hackerone.com/reports/300539>).
- **Pattern shape:** SharePoint exposes dozens of SOAP endpoints (`_vti_bin/*.asmx`) that inherit site permissions unevenly. Misconfigured anonymous access or a weak path ACL exposes list contents, user enumeration, and search.
- **Key trick:** Sweep `/_vti_bin/` service names and request the `?wsdl` of each anonymously; a 200 with a service description is the finding, and `Lists.asmx` / `UserGroup.asmx` are the high-value ones.

### Unauthenticated RCE and credential hygiene
- **Source:** Unauthenticated remote command execution through the SharePoint deserialization class behind CVE-2019-0604 (<https://hackerone.com/reports/534630>), and an integration app that logged exceptions containing cleartext connection credentials (<https://hackerone.com/reports/1652903>).
- **Pattern shape:** SharePoint's deserialization endpoints are a standing RCE class with public exploit chains, and bolt-on apps handling SharePoint credentials often treat logs as a safe place for secrets.
- **Key trick:** Fingerprint the build (`/_layouts/15/`, document metadata, error strings) and match it against the public CVE list before testing anything live; for integrations, provoke an auth failure and read what the error path writes.
