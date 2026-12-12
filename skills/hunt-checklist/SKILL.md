---
name: hunt-checklist
description: "Alias tipis ke lantai kelas v2. Matriks M1–M17 sudah dipindah ke bughunt-core/methods/floor-matrix.md (unit → lantai kelas → skill) dan explore-first.md (MODEL/HYP/ANOM). Muat ini hanya bila routing lama memanggil hunt-checklist; sumber kebenaran ada di bughunt-core."
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Challenge Cloudflare: `../bughunt-core/resources/flaresolverr.md`.

# Hunt Checklist — alias lantai kelas

Skill ini **tidak lagi memuat matriks**. Isinya sekarang:

| Kebutuhan | Baca |
|---|---|
| Paham dulu per unit (`MODEL:` + `[HYP-xx]` dari observasi, `[ANOM-xx]`) | `../bughunt-core/methods/explore-first.md` |
| Tabel "tipe unit → lantai kelas → skill" (M1–M17 dipadatkan) | `../bughunt-core/methods/floor-matrix.md` |
| Gate sebelum klaim exhausted (coverage, open-set, residual) | `../bughunt-core/methods/closeout.md` |
| Indeks HowToHunt per kelas | `../bughunt-core/resources/indeks-howtohunt.md` |
| Routing skill per situasi | `../bughunt-core/methods/routing.md` |

Cara pakai: jalankan `explore-first` dulu, lalu tutup sisa dengan baris applicable di
`floor-matrix`. Matriks penuh tanpa HYP/ANOM = hunt kaku, bukan tuntas.

Atribusi metodologi: [HowToHunt](https://kathan19.gitbook.io/howtohunt) oleh Kathan
Patel (KathanP19) + kontributor komunitas; detail lisensi di
`../bughunt-core/THIRD-PARTY-NOTICE.md`.
