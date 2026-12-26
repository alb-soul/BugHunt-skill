# PRIMITIVES — ledger primitif hunt

> Satu baris per HIT/ANOM: **kemampuan yang terbukti**, bukan kesimpulan.
> Primitif tidak pernah dihapus; yang "by design" tetap disimpan sebagai bahan chain.
> Aturan lengkap: `../methods/validation.md` §1–§2. Gate: `probe_audit.py --all`.

## Primitif

Format:
`- [P-01] <host> <kemampuan yang terbukti> | identitas: anon/A/B/stale | rung: R1–R4 | ev: E-<n> | status: OPEN/CLOSED/INGREDIENT`

Contoh (fenced, tidak dihitung audit):
```text
- [P-01] api.example.com anon bisa membuat chat & mendapat UUID | identitas: anon | rung: R2 | ev: E-1 | status: OPEN
```

`OPEN` menahan gate sampai ada `findings/F-xx.md` yang memuat P-xx itu, atau sampai ditutup
`CLOSED` / `INGREDIENT` setelah eskalasi & chain.

## Eskalasi & chain (wajib per primitif)

Format:
`- [ESC-01-<n>] P-01 <anak tangga: siapa/apa/berapa/bertahan/efek samping> | status: HIT/DEAD/N-A/BUTUH-IZIN | ev: E-<n>`

```text
- [ESC-01-1] P-01 baca chat user lain via UUID (identitas B) | status: BUTUH-IZIN | ev: -
```

Status yang dihitung berstatus: `HIT`, `DEAD`, `N-A`, `BUTUH-IZIN`.
