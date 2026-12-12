# Templates — File State Hunting

Salin ke direktori target saat memulai hunt (skills/bughunt-core/methods/closeout.md/§0E/§0F).
Sesi baru harus bisa lanjut hanya dengan membaca file-file ini.

| File | Fungsi | Kapan diupdate |
|---|---|---|
| `surface.txt` | Inventaris host/url/endpoint/param/js/secret + provenance | Saat ingest base & tiap temuan baru |
| `PHASE0-INVENTORY.md` | Living inventory + prioritization matrix + peta hierarkis + coverage + residual risk (overlay `principal-engineer`) | Phase 0 ingest & tiap 5 siklus |
| `NEXT.md` | 5 probe berikutnya, status, butuh user | Tiap 5 siklus |
| `DEADENDS.md` | Hipotesis mati + >=2 tes independen berbukti | Saat hipotesis dinyatakan mati |
| `RADAR.md` | Non-Classic Radar A–F (HIT/DEAD/N-A per baris) | Per surface; baris applicable dilarang kosong |
| `HUNT_LOG.md` | Log kronologis aksi (timestamp \| aksi \| hasil) | Append tiap aksi |
| `RECON-NOTES.md` | Handoff closeout: untested Tier-1 shapes, kelas dengan sisa, exclusion sah, disruptive tail, refusal/blocker (M17) | Saat closeout / sebelum ganti sesi |
| `PROBES.md` | Matriks probe anti-miss per unit surface (M1–M15, termasuk bypass 401/403 + coverage matrix) | Per unit surface; baris SATELIT saat mode fokus |

Aturan gate: "surface exhausted" hanya boleh diklaim bila Surface Completion
Gate (skills/bughunt-core/methods/closeout.md) lolos, dengan bukti dituliskan.
