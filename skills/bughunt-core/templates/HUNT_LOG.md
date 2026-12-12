# HUNT_LOG — <target>

> Log kronologis (append-only, jangan dirapikan). Satu baris per aksi nyata
> (skills/bughunt-core/methods/closeout.md). Sesi baru cukup membaca file ini + NEXT.md untuk tahu posisi.

Format: `timestamp | aksi/command | hasil ringkas | status`

Status: `ok` · `hit` · `blocked` · `dead` · `needs-auth`

| Waktu (ISO8601) | Aksi | Hasil | Status |
|---|---|---|---|
| 2026-01-01T00:00:00Z | contoh: curl -sI https://app.target.com/login | 200, header X-Powered-By: PHP | ok |
