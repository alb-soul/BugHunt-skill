# PHASE 0 — Inventory & Prioritization Matrix — <target>

> Template canonical: `templates/PHASE0-INVENTORY.md`.
> Isi di root target. Update minimal tiap 5 siklus / tiap ada host-endpoint baru.
> Aturan: `contract.md` (kernel) + `methods/surface.md` (inventaris) + `methods/closeout.md` (coverage).

## Meta

- **Target / program:** <nama program, platform>
- **Scope:** <apex/domain yang diizinkan>
- **Out of scope:** <domain/fitur yang dilarang>
- **Legal basis:** <BBP/VDP/pentest/CSIRT + link policy>
- **Base recon:** <path>
- **Tanggal ingest:** <YYYY-MM-DD>
- **ACCESS_MODE:** <RICH | PARTIAL | UNAUTH>
- **UNAUTH_EXHAUSTED:** <belum | ya — bukti U1..U8>
- **Rate posture:** <req/detik, WAF cooldown, catatan>

## 1. Sumber yang dikonsumsi

| File/sumber | Isi | Jumlah | Catatan |
|---|---|---:|---|
| `subs.txt` | subdomain | <n> | |
| `subs-alive.txt` | host hidup | <n> | |
| `web-services.txt` | web endpoint | <n> | |
| `all-new-endpoints.txt` | endpoint | <n> | |
| `all-urls-params.txt` | URL+param | <n> | |
| `all-secrets.txt` | kandidat secret | <n> | validasi relevansi |
| `_hunt/js/` | JS bundle | <n> | wajib dianalisis |
| CT / Wayback / URLScan | delta | <n> | provenance |

## 2. Inventory domain/subdomain per kategori

### Main / apex
| Host | Status | Tech | App | Prioritas | Catatan |
|---|---|---|---|---|---|
| | | | | | |

### API / gateway
| Host/Path | Auth | Tech | Data | Prioritas | Catatan |
|---|---|---|---|---|---|
| | | | | | |

### Staging / test / dev / preprod / internal-looking
| Host | Status | Tech | Akses | Prioritas | Catatan |
|---|---|---|---|---|---|
| | | | | | |

### Admin / backend / portal
| Host/Path | Status | Auth | Prioritas | Catatan |
|---|---|---|---|---|
| | | | | |

### Auth / identity (SSO, OAuth, SAML, IdP)
| Host/Endpoint | Protokol | Status | Prioritas | Catatan |
|---|---|---|---|---|
| | | | | |

### Data / PII / payment
| Host/Fitur | Data | Auth | Prioritas | Catatan |
|---|---|---|---|---|
| | | | | |

### CDN / static / third-party / cloud
| Host | Vendor | Bucket/Config | Prioritas | Catatan |
|---|---|---|---|---|
| | | | | |

### Legacy / forgotten / redirect-only
| Host | Status | Alasan | Prioritas | Catatan |
|---|---|---|---|---|
| | | | | |

## 3. Endpoint, parameter, JS, dan teknologi

### Endpoint menarik (top)
| Endpoint | Method | Auth | Parameter | Kelas kandidat | Status |
|---|---|---|---|---|---|
| | | | | | |

### Parameter global / hidden
| Param | Muncul di | Tipe | Kandidat kelas | Status |
|---|---|---|---|---|
| | | | | |

### JavaScript & source map
| Bundle/Map | Ukuran | Endpoint ditemukan | Secret/feature flag | Status analisis |
|---|---:|---|---|---|
| | | | | |

### Tech stack
| Layer | Teknologi | Bukti | Catatan |
|---|---|---|---|
| WAF/CDN | | | |
| Frontend | | | |
| Backend | | | |
| Auth | | | |
| Cloud | | | |
| CMS/framework | | | |

## 4. Prioritization matrix

### 🔥 High
| Aset | Kenapa | Status | Next probe |
|---|---|---|---|
| | | | |

### 🔄 Medium
| Aset | Kenapa | Status | Next probe |
|---|---|---|---|
| | | | |

### ⏳ Low (tetap dicek)
| Aset | Kenapa | Status | Next probe |
|---|---|---|---|
| | | | |

## 5. Hierarchical attack surface map

```text
apex
├── kategori
│   ├── host
│   │   ├── app
│   │   │   ├── endpoint utama
│   │   │   │   ├── param
│   │   │   │   └── trust boundary
│   │   │   └── auth flow
│   │   └── catatan
│   └── ...
└── ...
```

## 6. Coverage matrix

Legenda: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority · ⚠️ Residual risk

| Asset/Endpoint | Fully tested | Partially tested | Bypass attempted (result) | Needs deeper look | Residual risk |
|---|---|---|---|---|---|
| | | | | | |

## 7. Findings snapshot

| ID | Judul | Severity | Status | Report/evidence |
|---|---|---|---|---|
| | | | | |

## 8. Newly discovered attack surface

| Item | Tipe | Sumber (provenance) | Baseline | Kelas | Status |
|---|---|---|---|---|---|
| | | | | | |

## 9. Residual risk

- <area yang sudah dicek tapi belum tuntas> — <teknik yang belum dicoba> — <alasan berhenti> — <next probe>
- ...

## 10. Next roads (paralel)

1. <road 1> — kenapa sekarang — expected impact
2. <road 2> — ...
3. <road 3> — ...
