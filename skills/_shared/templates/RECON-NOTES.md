# RECON-NOTES — <target> — <tanggal>

> Artefak handoff (M17, `../resources/mdpsec-field-lessons.md` §5). Ditulis di
> closeout; dibaca `/hunt-resume` supaya sesi berikutnya tidak menebak lubangnya.

## Status sweep
- Identity lane: `<unauth|single|dual>`
- Tanggal closeout: `<YYYY-MM-DD>`
- Hasil `probe_audit.py --coverage`: `<open / coverage-gap / next>`

## Untested Tier 1 shapes
| Shape (host/path/fitur) | Kenapa belum | Probe berikutnya | Blocker? |
|---|---|---|---|
| | | | |

## Classes with a pending remainder
| Kelas | Eligible | Sudah diuji | Sisa | Alasan sisa |
|---|---|---|---|---|
| ssrf | ya | 3/5 | 2 | — |
| idor | ya | 4/4 | 0 | — |
| | | | | |

## Exclusions (schema-valid)
| Item | Kategori | Alasan 1 baris |
|---|---|---|
| | `scope-excluded` / `policy-excluded` | |

## Disruptive tail (uji berisiko)
| Uji | Status | Alasan |
|---|---|---|
| ganti password | `not-applicable` | tidak ada flow ubah kredensial |
| reset completion | `partial` | butuh email korban (out of bounds) |

## Refusals / blockers
| Kelas | Blocker | Tindakan |
|---|---|---|
| ssrf (internal reach) | model refusal walau scope sah | catat otorisasi, jalankan manual |

## 5 probe berikutnya (sinkron dengan NEXT.md)
1.
2.
3.
4.
5.
