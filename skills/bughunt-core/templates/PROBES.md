# PROBES — Matriks Probe Anti-Miss (dari skill `hunt-checklist`)

Salin satu seksi di bawah ini ke `PROBES.md` di direktori target **per unit
surface** (satu endpoint / satu host / satu fitur). Isi baris dari matriks
§2 `hunt-checklist` (M1–M17) yang applicable.

Status:
- `OPEN` / `PARTIAL` → masih bisa dikerjakan (gate akan menahan klaim selesai).
- `HIT` → terbukti + PoC. `DEAD` → negatif + bukti. `N-A` → tidak applicable + alasan.
- `AUTH-BLOCKED` → residual: butuh akun yang tidak diizinkan PROGRAM-RULES.
  BUKAN "sudah diuji"; tidak memaksa loop, tetapi wajib dicatat di residual risk.

Aturan keras:
- Route 401/403 tidak boleh DEAD sebelum sweep path (`mutate_path.py`) dijalankan.
  Tulis `MUT <n>/<N> seed=<seed>` di baris itu; minimum N=40.
- "Exhausted" hanya sah bila baris applicable tertutup DAN `NOVELTY:` pass
  dijalankan (hunt-core §0D-2). Tanpa itu status unit = OPEN.

## <unit surface> — <tanggal>
ACCESS_MODE: <RICH|PARTIAL|UNAUTH> | scope: <in-scope|out-of-scope> | baseline: random-path = <kode/isi ringkas>

- [IDOR-1] ganti ID→akun lain | OPEN | YYYY-MM-DD
- [XSS-2] stored di nama | OPEN | YYYY-MM-DD
- [SSRF-3] param url= | OPEN | YYYY-MM-DD
- [INJ-CLIENT] XSS/HTMLi/DOM/postMessage/prototype/CSS | OPEN | YYYY-MM-DD
- [INJ-SERVER] SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI/deser/smuggling | OPEN | YYYY-MM-DD
- [IV-12] 12 sumbu input-validation pada input utama | OPEN | YYYY-MM-DD
- [BIZLOGIC] price/qty/coupon/workflow-skip/race pada flow anonim | OPEN | YYYY-MM-DD
- [REDOS] validator/param panjang berulang (bounded 1–2 req) | OPEN | YYYY-MM-DD
- [SATELIT-IDOR] route oracle verb Allow pada path ini | OPEN | YYYY-MM-DD
- [SATELIT-IV] sumbu input-validation (type/coercion) pada input utama | OPEN | YYYY-MM-DD
- [SATELIT-URL] quick SSRF+redirect (bila ada param URL) | OPEN | YYYY-MM-DD
- [ERROR-FF] force error + feature/flag/beta/debug/experimental | OPEN | YYYY-MM-DD
- [BYPASS-401/403] 7 kategori + sweep MUT (path/encoding, method, header, parameter, protocol, auth context, tech/WAF) | OPEN (wajib MUT n/40) | YYYY-MM-DD
- [BTF x/12] flow <nama>: BTF-6 forged-state · BTF-7 cross-account · BTF-12 unauth + 1 negative space | OPEN | YYYY-MM-DD

## Coverage matrix (per asset/endpoint)

| Asset/Endpoint | ✅ Fully | 🔄 Partial | Bypass 401/403 (result) | ⏳ Needs deeper | ⚠️ Residual risk |
|---|---|---|---|---|---|
| <host/path> | <kelas tuntas> | <kelas berjalan> | BYPASSED / FAILED / AUTH-BLOCKED / MUT n/N | <kelas belum> | <alasan + next probe> |

Status hidup: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk. Update minimal tiap 5 siklus (hunt-core §0D/§0I-6).

## Contoh baris terisi (referensi format — fenced, tidak dihitung audit)

```text
- [XSS-2] stored di nama | HIT (PoC: poc-xss-nama_20261201.png) → triage | 2026-12-01
- [IDOR-1] ganti ID→akun lain | DEAD (403 konsisten; MUT 40/40 seed=7f3a) | 2026-12-01
- [SSRF-3] param url= | N-A (tidak ada param URL di surface ini) | 2026-12-01
- [BYPASS-401/403] /api/ws/kunden | HIT (AUTH-BYPASS: %61pi → 200 + PII) | 2026-12-01
NOVELTY: 20/20 seed=7f3a
- [NOV-01] HTTP sibling /api/ws/* tanpa middleware auth | HIT (200 JSON) | 2026-12-01
```
