# PROBES — Matriks Probe Anti-Miss (dari skill `hunt-checklist`)

Salin satu seksi di bawah ini ke `PROBES.md` di direktori target **per unit
surface** (satu endpoint / satu host / satu fitur). Isi baris dari matriks
§2 `hunt-checklist` (M1–M17) yang applicable. Unit dinyatakan exhausted hanya
bila semua baris applicable berstatus HIT/DEAD/N-A; baris `AUTH-BLOCKED` tetap
terbuka sampai sesi tersedia.

## <unit surface> — <tanggal>
ACCESS_MODE: <RICH|PARTIAL|UNAUTH> | scope: <in-scope|out-of-scope> | baseline: random-path = <kode/isi ringkas>

- [IDOR-1] ganti ID→akun lain | DEAD (403 konsisten, bukti: req-001.log) | YYYY-MM-DD
- [XSS-2] stored di nama | HIT (PoC: poc-xss-nama_<ts>.png) → triage | YYYY-MM-DD
- [SSRF-3] param url= | N-A (tak ada param URL di surface ini) | YYYY-MM-DD
- [INJ-CLIENT] XSS/HTMLi/DOM/postMessage/prototype/CSS | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [INJ-SERVER] SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI/deser/smuggling | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [IV-12] 12 sumbu input-validation pada input utama (type/coercion/boundary/size/struktur/array/encoding/whitespace/duplikat/nama-field/Content-Type/mass-assign) | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [BIZLOGIC] price/qty/coupon/workflow-skip/race pada flow anonim | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [REDOS] validator/param panjang berulang (bounded 1–2 req) | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [SATELIT-IDOR] route oracle verb Allow pada path ini | HIT/DEAD/N-A | YYYY-MM-DD
- [SATELIT-IV] sumbu input-validation (type/coercion) pada input utama | HIT/DEAD/N-A | YYYY-MM-DD
- [SATELIT-URL] quick SSRF+redirect (bila ada param URL) | HIT/DEAD/N-A | YYYY-MM-DD
- [ERROR-FF] force error + feature/flag/beta/debug/experimental per app | HIT/DEAD/N-A + bukti | YYYY-MM-DD
- [BYPASS-401/403] 7 kategori (path/encoding, method, header, parameter, protocol, auth context, tech/WAF) | BYPASSED/FAILED/AUTH-BLOCKED/NOT TESTED + bukti | YYYY-MM-DD
- [BTF x/12] flow <nama>: BTF-6 forged-state · BTF-7 cross-account · BTF-12 unauth + 1 negative space | HIT/DEAD/N-A + bukti | YYYY-MM-DD

Kode status: **HIT** (terbukti + PoC) · **DEAD** (terbukti negatif + bukti) ·
**N-A** (tidak applicable + alasan 1 baris) · **AUTH-BLOCKED** (butuh sesi;
tidak dihitung closed) · **OPEN** (belum dites).
Dilarang: PARTIAL tanpa tanggal follow-up; HIT tanpa file bukti.
Baris `SATELIT` wajib saat mode `fokus <kelas>` (hunt-core §0G, AGENTS.md).

## Coverage matrix (per asset/endpoint)

| Asset/Endpoint | ✅ Fully | 🔄 Partial | Bypass 401/403 (result) | ⏳ Needs deeper | ⚠️ Residual risk |
|---|---|---|---|---|---|
| <host/path> | <kelas tuntas> | <kelas berjalan> | BYPASSED / FAILED / AUTH-BLOCKED / NOT TESTED | <kelas belum> | <alasan + next probe> |

Status hidup: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk. Update minimal tiap 5 siklus (hunt-core §0D/§0I-6).
