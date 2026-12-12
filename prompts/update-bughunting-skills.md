---
description: Update pengetahuan bug hunting dari internet — halaman baru HowToHunt gitbook, rilis nuclei-templates terbaru, ~20 item teknik/CVE/temuan terbaru dengan pola payload konkret. Hasil ditulis ber-tanggal ke resources/hunt-news.md. Manual on-demand. Usage: /update-bughunting-skills
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

# /update-bughunting-skills — Update Knowledge Base Hunting

$ARGUMENTS

Jaga knowledge base tetap segar dari sumber publik: HowToHunt (gitbook
KathanP19), rilis `projectdiscovery/nuclei-templates`, dan teknik/CVE/temuan
terbaru dari riset publik. Semua masuk `../skills/bughunt-core/resources/hunt-news.md` (feed
ber-tanggal), supaya hunt berikutnya langsung memakai bypass/teknik terbaru.

## Alur wajib (berurutan)

### 1. Snapshot baseline
Baca `../skills/bughunt-core/resources/hunt-news.md` (batch terakhir tanggal berapa, link apa yang
sudah tercatat). Baca `hunt-checklist` §5 (indeks HowToHunt yang sudah
dipakai internal) sebagai daftar "sudah dikenal".

### 2. HowToHunt gitbook
- Fetch `https://kathan19.gitbook.io/howtohunt` (markdown) + halaman indeks
  topik utama yang di-link di hunt-checklist §5.
- Bandingkan dengan snapshot: halaman BARU atau yang berubah signifikan
  (topik baru, bypass baru) → catat.
- Tiap halaman baru: judul · link · **takeaway 1 baris** · kelas vuln terkait.

### 3. Nuclei templates
- `GET https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest`
  (curl dengan `-H "Accept: application/vnd.github+json"`, ikuti §1D konvensi
  scripting — python bila perlu parse).
- Highlight template baru severity `high`/`critical` + yang relevan web app
  black-box. Catat: id template · severity · kapan dipakai (endpoint/case).
- Sarankan `nuclei -update-templates` bila ada rilis baru.

### 4. Teknik/CVE/temuan terbaru (websearch)
Query minimal: `"bug bounty technique" <bulan tahun>`, `"new vulnerability
class"`, `critical CVE web app exploited`, `HackerOne disclosed high payout
<bulan>`, `PortSwigger research`. Ambil **maks ~20 item** per batch. Tiap
item WAJIB:

```
- [S<nn>] <kelas vuln> — <teknik 1–2 kalimat>
  Payload/bypass: <pola konkret 2–5 baris, siap tempel>
  Penerapan: <contoh endpoint/param sasaran>
  Sumber: <link> (<tanggal>)
```

Prioritas: teknik yang bisa langsung diuji hitam-putih (bypass 403/WAF,
kelas vuln baru, pola IDOR/auth baru) di atas berita umum.

### 5. Tulis batch
Append ke `../skills/bughunt-core/resources/hunt-news.md` dengan header `## YYYY-MM-DD` (UTC) + 3
seksi (HowToHunt · Nuclei · Teknik/CVE). Rangkum perubahan 3–5 baris di chat.

### 6. Merge opsional (butuh persetujuan)
Pola payload/bypass yang sangat berharga → tampilkan **usulan patch ringkas**
ke skill `security-arsenal` / `web2-vuln-classes` (apa yang akan ditambah,
di mana). Tulis ke skill **hanya jika user setuju**; default tersimpan dulu
di `hunt-news.md`.

## Constraints
- Update knowledge lokal saja — **tidak mengirim traffic ke target hunting**.
- Ikuti `../skills/bughunt-core/resources/scripting-conventions.md` (python-first) untuk semua
  fetch/parse.
- Maks ~20 item teknik per batch (detail, bukan daftar judul).
- Jangan taruh payload ofensif masif/exploit mentah — pola deteksi/bypass
  ringkas saja, tetap dalam postur defensive (skills/bughunt-core/contract.md).
- Bahasa Indonesia.
