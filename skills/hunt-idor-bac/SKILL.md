---
name: hunt-idor-bac
description: "IDOR / Broken Access Control / BOLA-BFLA — enumerate object IDs, compare two sessions, test read vs write, nested/batch/GraphQL objects, tenant isolation, method and field tampering. Use on every endpoint with an ID, slug, filename, tenant, role, or object reference, and before claiming an API is authorized."
---

# HUNT-IDOR-BAC — object-level & function-level authorization

> **Fase:** Phase 2 (map object) → Phase 3 (H+V, BOLA/BFLA) → Phase 4 (proof).
> **Gate:** data user lain **read-only**; write lintas akun hanya dengan 2 akun
> sendiri + marker `poc-` (skills/bughunt-core/methods/validation.md). Jangan mengubah/menghapus data victim.

## 0. Prinsip

- **Authn ≠ authz.** Login berhasil tidak berarti objek/aksi diotorisasi.
- **IDOR butuh dua identitas** (A=attacker, B=victim) atau satu identitas + objek
  publik yang seharusnya privat. Kalau hanya punya satu akun, uji objek yang
  tidak mungkin milik Anda (ID tetangga, UUID dari list/search/export).
- **Beda respons = sinyal, bukan bukti.** Bandingkan status + length + field +
  header; 200 dengan body identik baseline = bukan IDOR.
- **Write lebih berharga dari read**, tetapi write lintas akun wajib hati-hati.

## 1. Enumerasi objek (recon)

Cari semua bentuk referensi objek:

| Bentuk | Contoh | Uji |
|---|---|---|
| Numerik sekuensial | `/api/orders/1001` | ±1, ±10, leading zero, 64-bit |
| UUID | `/users/550e8400-...` | UUIDv1 timestamp, UUID dari list/search |
| Slug/username | `/u/john-doe` | user lain, case, unicode |
| Tenant/org | `?tenant_id=42`, `X-Org-ID` | tenant lain, header vs body |
| File | `/download?file=report-123.pdf` | path traversal, signed URL |
| Nested | `/orgs/1/users/2/invoices/3` | ubah tiap segmen |
| Batch | `ids=1,2,3`, JSON array | tambah ID asing |
| GraphQL | `node(id:)`, aliases | alias IDOR, field suggestion |
| Export/report | `/export?user_id=` | IDOR massal |

Sumber ID: response list/search, pagination `next`, JS bundle, email/notification,
export CSV, GraphQL introspection, error messages, sitemap, Wayback.

## 2. Matriks uji per objek

1. **Read horizontal** — A minta objek B. Cek field PII yang tidak muncul di objek A.
2. **Read vertical** — user biasa minta objek/role admin.
3. **Write horizontal** — A PATCH objek B (nama/email/alamat) dengan 2 akun sendiri.
4. **Delete** — jangan lakukan pada data victim; gunakan objek milik sendiri.
5. **Method swap** — GET 403 → POST/PUT/PATCH/DELETE/HEAD/OPTIONS; `X-HTTP-Method-Override`.
6. **Path/param confusion** — `/users/me` vs `/users/{id}`, `?id=`, body vs query,
   duplicate param, array `id[]=`.
7. **Field-level** — mass assignment `role`, `is_admin`, `tenant_id`, `owner_id`,
   `verified`, `balance` (lihat `input-validation` §3).
8. **Function-level (BFLA)** — endpoint admin/finance/internal dipanggil dengan
   sesi low-priv; route dari JS/robots/actuator.
9. **Tenant isolation** — dua tenant/org; header `X-Tenant`, subdomain, JWT claim.
10. **GraphQL** — alias IDOR, `node`, nested resolver, mutation dengan ID asing.
11. **WebSocket** — subscribe/room/namespace lain (lihat `hunt-websocket`).
12. **Second-order** — objek AIds yang dipakai endpoint lain (invoice → payment).
13. **Re-auth differential per operasi akun** — `changeEmail`/`changePassword`
    minta password, tetapi `addLogin`/`link`/`connect`/`set-password` tidak.
    Endpoint tanpa re-auth = kandidat ATO dengan token/session curian
    (lihat `web2-vuln-classes` §13 Path 6).

## 3. Teknik pembeda respons

```bash
# dua sesi, satu URL
python3 <skills-dir>/account-provisioning/scripts/session_probe.py \
  "https://target/api/orders/1001" \
  --session A=@.private/A.cookies --session B=@.private/B.cookies \
  --preview 200
```

Yang dibandingkan: status, content-length, hash body, field unik (email, phone,
address, internalId), header `Vary`/`Cache-Control`. Jangan hanya melihat 200.

**Baseline:** ambil objek milik A, objek milik B, dan ID acak. Jika ketiganya 200
dengan body sama → SPA fallback, bukan IDOR.

## 4. Bypass 401/403 (ringkas)

- Path: `/api/v1` vs `/API/v1`, `//api`, `/./`, `..;/`, `%2e`, trailing `%20`.
- Method: `POST`/`PATCH`/`OPTIONS`; method override header.
- Header: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Real-IP`.
- Param: `?admin=true`, `?debug=1`, duplicate/array.
- Auth context: tanpa token, token expired, token akun lain, JWT claim edit.
- Detail kategori bypass: `hunt-core` §0I-2, `hunt-checklist` M12, `hunt-parser-bypass`.

## 5. False positive / N-A

- Objek publik by design (katalog, artikel, listing) → bukan IDOR kecuali ada
  field privat yang ikut.
- ID acak yang 200 karena SPA fallback → cek body.
- 403/401 yang konsisten di semua identitas → `DEAD` setelah 2 teknik + kategori bypass
  (bukan `N-A` tanpa bukti).
- `self-only` (A mengubah objek A) → bukan finding kecuali ada consumer yang
  mempercayai state itu.

## 6. Bukti & severity

- Read PII user lain: s/d High (tergantung jenis data + jumlah).
- Write/delete lintas akun: High–Critical.
- Admin function tanpa role: High/Critical.
- Tenant isolation: High jika lintas tenant nyata.
- Sertakan: dua sesi, request+response, field diff, jumlah objek yang bisa
  dienumerasi (bounded), dan kontrol negatif.

## 7. Gate sebelum klaim

- [ ] semua endpoint ber-ID sudah dicoba (minimal read horizontal)
- [ ] dua sesi tersedia (atau alasan `AUTH-BLOCKED`)
- [ ] write hanya pada objek sendiri + marker `poc-`
- [ ] 403/401 sudah lewat kategori bypass
- [ ] hasil di `PROBES.md` (HIT/DEAD/N-A/AUTH-BLOCKED) + bukti

## 8. Status & routing

- **HIT:** objek/fungsi milik identitas lain bisa dibaca/diubah dengan dua sesi
  sendiri; diff respons + field yang bocor.
- **DEAD:** 401/403 konsisten di semua identitas setelah kategori bypass
  (skills/bughunt-core/methods/restricted-bypass.md) — bukan `N-A` tanpa bukti.
- **N-A:** objek publik by design / tidak ada ID objek / self-only tanpa consumer.
- **Routing:** `hunt-checklist` M3, `input-validation` (format/ID confusion),
  `hunt-session` (dua sesi), `triage-validation` sebelum lapor.
