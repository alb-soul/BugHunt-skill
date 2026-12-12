---
name: hunt-business-logic
description: "Business logic & workflow abuse — price/quantity/coupon manipulation, refunds, currency/rounding, trial and referral abuse, state-machine skips, race/limit overrun, idempotency gaps. Use on checkout, wallet, subscription, coupon, refund, credit, inventory, and any multi-step workflow."
---

# HUNT-BUSINESS-LOGIC — uang, state, dan batas

> **Fase:** Phase 2 (map state machine) → Phase 3 (mutasi BTF) → Phase 4 (proof).
> **Gate:** write hanya pada akun test sendiri; jangan mencuri uang/data nyata;
> gunakan nilai kecil dan cleanup. Untuk race, jangan menghabiskan resource.

## 0. Prinsip

- **Ikuti state, bukan UI.** Tulis state machine: state → transition → guard →
  efek. Cari transisi yang bisa dipanggil tanpa guard.
- **Uji batas, bukan hanya nilai normal.** Negatif, nol, pecahan, duplikat,
  urutan terbalik, paralel.
- **BTF inline:** setiap endpoint ber-state dapat mutasi mutasi BTF minimum + negative
  space dalam batch yang sama (skills/bughunt-core/methods/flow-abuse.md, checklist M16).

## 1. Peta state machine

Untuk tiap flow (checkout, refund, langganan, klaim, top-up, transfer, invite):

| Elemen | Yang dicatat |
|---|---|
| State | cart → pending → paid → fulfilled → refunded |
| Transition | endpoint + method + body |
| Guard | auth, role, ownership, limit, time, status |
| Efek | saldo, stok, entitlement, email, poin |
| Idempotency | key? retry? duplicate? |

Cari endpoint transisi di JS, network, mobile app, API docs.

## 2. Matriks uji

### Harga & kuantitas
- `price`, `amount`, `total`, `unit_price` di body/query → ubah, hapus, array.
- Kuantitas `0`, `-1`, `1.5`, `1e9`, `NaN`, string, `[]`.
- Diskon > subtotal; total negatif; pajak/ongkir dimanipulasi.
- Currency swap (IDR→USD), rounding (0.005), pembulatan ke bawah berulang.
- Kupon: stacking, reuse, expired, milik orang lain, case/whitespace, race.

### Workflow skip
- Langsung ke `success`/`fulfilled` tanpa bayar.
- Lompat step verifikasi (email/phone/KYC) lalu akses fitur.
- Replay step lama dengan state baru; parameter `step`, `status`, `next`.
- Cancel setelah refund; refund ganda; partial refund berulang.

### Batas & race
- Limit harian/bulanan: bypass via header, akun kedua, timezone, reset.
- Race: single-packet/parallel pada redeem, transfer, coupon, vote, follow.
- Idempotency: kirim request sama 2×; cek double charge/credit.
- Queue/worker: submit dua job yang saling menimpa.

### Abuse ekonomi
- Trial/free tier berulang (email plus, domain, device, cookie).
- Referral self-invite; kredit referral tanpa transaksi.
- Gift card balance/transfer; poin konversi; cashback.
- Inventory oversell; hold tanpa bayar; cancel setelah ship.

## 3. Teknik eksekusi

- **Baseline** transaksi normal, catat saldo/entitlement sebelum-sesudah.
- **Satu mutasi per request**, lalu bandingkan; jangan gabung 10 mutasi.
- **Race:** gunakan 5–20 request paralel ke endpoint yang sama (bounded), bukan
  1000. Untuk HTTP/2 single-packet, lihat `web2-vuln-classes` §race.
- **Negative space:** apa yang *tidak* divalidasi? (field baru, urutan, method).
- **Cross-account:** hanya dengan 2 akun sendiri; jangan pakai akun victim.

## 4. False positive / N-A

- Diskon yang memang intended (promo publik) → bukan bug.
- Harga di client saja tetapi server memvalidasi ulang → bukan bug.
- Self-only state (cart sendiri, KYC sendiri) → `N-A` kecuali ada consumer.
- Race yang hanya memperlambat diri sendiri → Low/N-A.
- Perbedaan pembulatan yang tidak menghasilkan keuntungan → N/A.

## 5. Severity

- Uang nyata hilang/berlipat → Critical/High.
- Entitlement/paid feature gratis massal → High.
- Limit bypass dengan dampak terbatas → Medium.
- UI-only logic → N/A.

## 6. Bukti

- Sebelum/sesudah saldo, stok, entitlement, email.
- Request+response, timestamp, akun test, marker `poc-`.
- Race: jumlah request, hasil sukses/gagal, delta.
- Cleanup: refund/cancel artefak milik sendiri bila memungkinkan.

## 7. Gate

- [ ] state machine flow utama dipetakan
- [ ] minimal 3 mutasi BTF per endpoint ber-state
- [ ] harga/kuantitas/kupon/refund diuji (bounded)
- [ ] race diuji dengan 5–20 request, bukan flood
- [ ] hasil di `PROBES.md` + bukti

## 8. Status & routing

- **HIT:** delta saldo/stok/entitlement/state yang bisa direproduksi + bukti
  sebelum-sesudah; bukan sekadar UI.
- **DEAD:** server memvalidasi ulang / limit menahan setelah ≥3 mutasi
  (harga, qty, kupon) — catat mutasi + respons.
- **N-A:** promo/diskon memang intended, atau state self-only tanpa consumer.
- **Routing:** `hunt-checklist` M8 + M16 (flow abuse/BTF), `input-validation`
  (numeric/array/mass assignment), `web2-vuln-classes` §race, lalu
  `triage-validation` sebelum lapor.
