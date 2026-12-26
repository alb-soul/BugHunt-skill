# CHANGELOG — BugHunt-skill

Semua riwayat perubahan, alasan desain, contoh lapangan ("kasus nyata"), dan catatan
versi hidup di sini — **bukan** di file normatif (`AGENTS.md`, `methods/`). File
normatif hanya berisi aturan imperatif yang berlaku.

## v2.5.0 (STABLE) — aturan ditegakkan mesin, bukan hanya ditulis

Pemicu: hunt "tuntas" padahal tidak. Uji ulang: 7 dari 7 hunt sintetis yang jelas belum selesai
lolos gate v2.4.3, dan sejumlah ledger nyata tersimpan PASS dengan sebagian besar endpoint base
recon tidak pernah disentuh. Akar masalah: gate hanya memeriksa baris yang **ditulis** agent; yang
tidak pernah dicatat tidak terlihat.

- **Teknik ≠ eksploitasi.** Kernel punya tabel klasifikasi aksi (teknik akses / uji kelas bug / aksi
  berisiko / destruktif). WAF bypass dan **IP origin** = teknik akses, boleh kecuali dilarang
  eksplisit. `hunt_policy.py` menolak `WAF_BYPASS`/`MULTI_ACCOUNT`/`PORT_SCAN: tidak` tanpa kutipan
  `POLICY: "…"`; pointer lama "Silence = tidak diizinkan" diperbaiki `hunt_init.py --upgrade`.
- **IP origin** (`origin_probe.py`): buktikan IP milik host itu (cert/title/isi), lalu bandingkan CDN
  vs origin dengan `Host: domain` dan `Host: ip` + `X-Forwarded-Host`. Dinilai dari yang terbuka:
  dashboard admin/data = kandidat dampak tertinggi; IP saja = `INGREDIENT`.
- **Base recon dibaca penuh** (`recon_routes.py ingest/probe/js`): semua file → `ROUTES.tsv` per pola,
  tiap pola punya status; bundle JS diunduh dan dipetakan source/sink/secret/route.
- **Port & layanan** (`port_check.py`): ±46 port, rate rendah; host `NO-HTTP` tidak lagi dianggap mati.
- **Pemeriksaan "yang hilang"** (`hunt_checks.py`, item `CHECK`): surface kosong, base recon/route/JS/
  port/origin belum dikerjakan, host ditutup tanpa bukti, `DEAD`/`N-A` tanpa alasan, primitif `OPEN`,
  temuan `CANDIDATE`.
- **CANDIDATE bukan titik akhir:** harus naik ke `TRIAGED` atau turun dengan `closed_reason:`; hanya
  user yang bisa menerimanya lewat `RESIDUALS.md`.
- **Anti-terowongan:** antrean digilir (2 pendalaman : 1 permukaan lain, maks. 3 per host); status baru
  `PARKED` = digilir, tetap terbuka. Aturan lama `closeout` "jangan pindah permukaan" dihapus.
- **SPA tidak lagi hilang:** halaman catch-all 200 tetap `LIVE` (dulu `SOFT-404`, keluar dari antrean).
- **Claude Code:** hook `Stop` (`adapters/claude/hunt-gate.py`) menahan sesi hunt auto sampai gate PASS;
  diam di sesi non-hunt, `/bughunting`, permintaan berhenti, pertanyaan, dan saat tanpa kemajuan.
  Perekam evidence mendukung PowerShell dan subfolder.
- **CI hidup lagi:** `validate.yml` tidak valid sebagai YAML (judul langkah memuat `: `), sehingga tidak ada
  satu pun tes yang berjalan di GitHub; ekspektasi scaffold yang usang ikut diperbarui.

**Migrasi:** `PASS` lama akan menjadi FAIL. Di folder hunt lama jalankan `hunt_init.py . --upgrade`,
`recon_routes.py ingest .` → `probe .` → `js .`, `port_check.py .`, `origin_probe.py . --all`.

## v2.4.3 — `/bughunting` memuat kernel

`/bughunting` (persona + mode interaktif) sebelumnya hanya menyebut "batas mengikuti kernel"
tanpa memuat `contract.md`, sehingga di mode interaktif agent bisa bekerja tanpa membaca
write-guard, aturan policy, dan standar bukti. Sekarang langkah pertama di semua mode adalah
memuat `bughunt-core/contract.md`; `$ARGUMENTS` diteruskan; probe di direktori hunt tetap
dicatat di ledger.

## v2.4.2 — audit konsistensi v2.4.0–2.4.1 (tanpa perampingan)

Tidak ada konten yang dipangkas. Yang diperbaiki:

- **Bentrok DoS:** dosis-respons (`exploit-completion` #6, `report-writing`) kini tunduk aturan
  DoS `input-and-dos` (1–2 request ke target); kurva dosis dari instance lokal.
- **Bentrok write-guard:** anti-pattern `hunt-spa-api` yang melarang semua write sebagai bukti
  diganti agar mengikuti write-guard kernel (buat objek baru bertanda, jangan timpa milik lain,
  cleanup) — bug yang hanya bisa dibuktikan dengan write tidak lagi dilewati.
- **Anti-menyerah:** batas "≤50 request" rebinding dan "≤20 pasangan" race OTP jadi ukuran batch,
  bukan alasan DEAD (wajib variasi sumbu dulu); `/hunt-chain` langkah 4: B yang lewat 20 menit
  tetap `OPEN`, cluster kering hanya setelah tiap kandidat divariasikan.
- **Scope kredensial:** introspeksi di `/hunt-chain` hanya untuk akun cloud milik program yang
  in-scope; selain itu decode offline.
- **Supply-chain:** gadget CSP via npm dibedakan dari dependency confusion (`hunt-dom` Phase 9).
- **Konsistensi MFA:** P8/P9 juga di ringkasan `server.md`, prioritas uji, `payloads-session`, dan
  hitungan pola (7 → 9) di `mfa-bypass`/`classes-index`.
- **Discoverability:** description `hunt-dom`, `hunt-parser-bypass`, `hunt-ssrf`, `hunt-nodejs`,
  `hunt-source-leak`, `report-writing` memuat teknik baru; `methods/routing.md` punya baris untuk
  validator-vs-konsumen, CSS/CSP/self-XSS, renderer PDF, OTP, nama file upload.
- Rujukan silang menggantikan pengulangan: §6e → `hunt-ssrf` §3 / `mfa-bypass` P8; HYP cek-vs-pakai → kernel THINK (d).

## v2.4.1 — cara kerja Simon Koeck

Keenam write-up <https://simonkoeck.com/writeups> sudah terserap sejak v2.x (teknik). Baca
ulang menghasilkan kebiasaan kerja yang belum tertulis:

- `methods/exploit-completion.md` #6–8: bukti blind dosis-respons + tangga kontrol,
  implementasi acuan sebagai oracle desync/parser, write yang menghapus dirinya + tabel before/after.
- `methods/source-sast.md`: prioritaskan kode pra-auth yang memproses input attacker; grep guard
  yang hilang di seluruh paket; gadget terbukti → `PRIMITIVES.md` → cari jalur lain.
- `methods/explore-first.md`: CSP lintas host, path prefix dengan backend berbeda = unit baru,
  ukuran cookie/token tak wajar → decode.
- `/hunt-chain`: ukur jangkauan (host saudara, introspeksi kredensial read-only, impact per
  identitas server).
- `report-writing`: bagian laporan kualitas tinggi.
- `field-tips-2026-12.md` §11 (termasuk batas: kredensial temuan tidak dipakai untuk write
  tanpa izin program), `hunt-news`.

## v2.4.0 — pelajaran dari write-up mushroom.cat

Sumber: 18 write-up web/bug bounty di <https://mushroom.cat/> (Omar Hasan / MushroomWasp).
Write-up bounty-nya (URL parser → ATO) sudah masuk sejak v2.x; batch ini mengambil pola dari
write-up CTF.

- **Kernel THINK (d) — cek vs pakai:** di mana nilai dicek dan di mana dipakai (parser, tipe,
  urutan sanitasi→normalisasi→potong, DNS, param duplikat). Beda = kandidat bypass.
- **`explore-first`:** HYP juga diturunkan **mundur dari crown jewel**; pasangan cek/pakai
  selalu layak jadi HYP; source map dibaca per modul utuh dan komentar `TODO` dicatat.
- **`input-and-dos`:** header (`Date`, `X-Forwarded-*`, `X-File-Name`, custom) diuji sebagai input.
- **`/hunt-chain`:** tabel primitif Low → pembuka chain (open redirect→`jku`, self-XSS→SOME,
  CSS injection→API key, CSP CDN gadget, nginx prefix, upload NFKC/truncation, race null,
  public key→alg confusion).
- **Teknik baru:** `hunt-dom` Phase 8 (SOME + login CSRF) dan 9 (CSP allowlist gadget) + CSS
  breakout; `hunt-spa-api` route klien `pushState`; `hunt-parser-bypass` §6c nginx
  off-by-slash, §6d sanitasi sebelum NFKC/truncation, §6e check-vs-use (HPP, OTP array,
  `startsWith` + redirect, rebinding); `hunt-ssrf` rebinding `rbndr.us` + §3b `urllib` `data:`
  CRLF (CVE-2025-15282) dan meta `pdfkit-*`; `hunt-nodejs` lodash `imports` key injection;
  `mfa-bypass` P8 OTP array, P9 race storage kosong; `lfi` Phase 4b filter-chain oracle;
  `sqli` header `Date` + DQL/HQL; `hunt-source-leak` S3 `?versions`; `security-arsenal`
  CSP gadget + CSS breakout.
- `field-tips-2026-12.md` §10 + `hunt-news` entri 2026-12-20.

## v2.3.2 — `redteam-enterprise` dipecah dua lapis

Sebelumnya seluruh skill terkunci di balik `REDTEAM_ALLOWED`, sehingga teknik yang wajar di bug
bounty (NTLM info leak, CVE VPN/edge appliance, vCenter, SharePoint, pipeline APK/iOS,
supply-chain recon, exploit research) tidak bisa dimuat saat hunt biasa.

- **Lapis 1 — teknik aset enterprise:** 8 referensi di atas memakai gate kernel biasa, plus
  penyesuaian bug bounty di `SKILL.md` (credential/default-cred/spray tetap tunduk
  `CREDENTIAL_ATTACK_ALLOWED`; PoC berhenti di primitif non-destruktif, tanpa webshell/crash;
  publikasi paket/PR payload supply-chain hanya bila program mengizinkan; saran pivot/lateral
  diabaikan).
- **Lapis 2 — mode red team:** `mindset`, `ir-detection`, `dispatch`, `report-template` serta
  phishing/spray/persistence/lateral tetap wajib RoE + `hunt_policy.py --require-redteam`.
- `methods/routing.md`: baris aset enterprise dan rujukan APK/iOS/supply-chain ke lapis 1.

## v2.3.1 — policy diam ≠ larangan, akun uji ≤3 peran, write-guard bertingkat

Masalah lapangan: agen membatasi diri ke 1 akun uji dan mengarang larangan untuk hal yang tidak
dilarang program. Akar: refactor v2 (`7254314`) meringkas "sebelum aksi berisiko (DoS, multi-akun,
WAF/origin bypass, automation) … policy tidak menyebut → anggap tidak diizinkan" menjadi aturan
umum tanpa daftar aksi; template `PROGRAM-RULES.md` juga menyuruh "policy tidak menyebut →
jangan". Ditambah gate email-bridge (`083ceba`) yang menolak akun **pertama** bila
`MULTI_ACCOUNT_ALLOWED` bukan `ya`, dan write-guard v2 yang menghapus kasus unauth tanpa aset.

- Kernel: yang tidak dilarang program = boleh; default-tolak saat policy diam hanya untuk
  app-layer DoS, credential attack/spray, social engineering, red team. Pembatasan wajib kutipan
  `POLICY:`.
- WAF/CDN/origin bypass (IP origin dari riwayat DNS, Host = IP + `X-Forwarded-Host`, `--resolve`)
  = teknik, bukan aksi berisiko; IP origin yang terbukti melayani host in-scope = aset host itu.
  Jalur origin bypass ditambahkan ke disposisi `WAF-WALL` (`restricted-bypass.md`).
- Akun uji: default sampai 3 peran per target (2 IDOR + 1 RBAC/privilege), `MAX_TEST_ACCOUNTS`
  bisa menaikkan; satu akun hanya bila program melarang eksplisit. Gate email-bridge menghitung
  peran (label) per target, akun pertama selalu boleh; 5 tes baru.
- Write-guard 3 tingkat: akun sendiri → aset sendiri → unauth tanpa aset boleh membuat data
  baru yang tidak menimpa milik pihak lain. Penanda bermakna fleksibel (`poc-<handle>-<ts>`,
  `hunter-test-<ts>`), detail di `methods/validation.md`.
- Template `PROGRAM-RULES.md`: tabel keputusan saat policy diam; default `MULTI_ACCOUNT_ALLOWED: ya`,
  `MAX_TEST_ACCOUNTS: 3`, `DOS_ALLOWED`/`CREDENTIAL_ATTACK_ALLOWED: tidak`.

## v2.3.0 — adopsi Claude-BugHunter (konten, alat, MCP, eval, tooling)

Sumber: https://github.com/elementalsouls/Claude-BugHunter @ `54a615a` (konten CC BY 4.0, kode
MIT — atribusi di `skills/bughunt-core/THIRD-PARTY-NOTICE.md` §1c). Desain: konten masuk sebagai
`references/` di skill yang ada (bukan 58 skill baru) supaya deskripsi skill yang dimuat di setiap
sesi tidak membengkak dan kontrak tetap on-demand.

- **Scope hardening.** `scope_check.py` ditulis ulang dari `engine/scope.py`: menolak authority
  ambigu (backslash, userinfo, curl-glob, `%` di host, control char), kanonisasi IP/IDN (IDNA2008),
  deny URL berlaku lintas skema/port, deny path case-insensitive + `;param` + double-encode, aturan
  CIDR dan `re:`, scope rusak = fail-closed. Uji serang 31 kasus: 16 gagal → 0. `hunt_policy.py`
  menolak `scope.json` berisi aturan tidak valid.
- **Konten.** `web2-vuln-classes`: 41 playbook per-kelas + 49 pustaka pola laporan publik +
  `classes-index.md`. Skill baru `redteam-enterprise` (12 referensi, gerbang `REDTEAM_ALLOWED` +
  `--require-redteam`) dan `offensive-osint`. `report-writing/references/bugcrowd.md`,
  `bug-bounty/references/local-toolkit.md`. Metode baru `exploit-completion.md` dan `regression.md`
  (+ resource versi lengkap, + `intake-grill.md`).
- **Command baru (7):** `/hunt-intake`, `/hunt-scope-import`, `/hunt-chain`, `/hunt-report`,
  `/hunt-intel`, `/hunt-diff`, `/hunt-pickup`.
- **Alat deterministik:** `scope_import.py` (bounty-targets-data / ekspor MCP / teks program →
  `scope.json`; review/other tidak jadi aturan; `authorization_note` tidak pernah dikarang),
  `surface_map.py` (offline: endpoint/param → kelas → skill → probe awal shell-safe),
  `hunt_diff.py` (snapshot + `REGRESSION.md`: host/endpoint baru, flip 403→200, tech drift,
  secret dirotasi — nilai secret tidak pernah disimpan), `corroborate.py` +
  `hunt_verify.py --corroborate` (replay GET read-only, fakta lfi/sqli/open-redirect/xss sebagai
  evidence, bukan promosi), `hunt_memory.py` (ingatan lintas engagement opt-in + metrik tanpa host).
  Template `finding.md` menambah kunci opsional `corroborate`; `PROGRAM-RULES.md` menambah
  `REDTEAM_ALLOWED` (opsional, default `tidak`).
- **MCP `hackerone`** (Python stdlib, read-only) + entri di `install.sh` dan `mcp/examples/`.
- **Eval** `eval/`: ablation skills-on/off (Juice Shop, PortSwigger) + benchmark false-positive;
  `eval/test_harness.py` offline di CI.
- **Tooling:** `scripts/lint_skills.py`, `scripts/scan_identifiers.py` + denylist ber-hash +
  `.githooks/pre-commit`, `scripts/refresh_cve_index.py` (CISA KEV), `.claude-plugin/`
  (plugin + marketplace), CI menjalankan lint, leak guard, eval sanity, dan smoke alat baru.
  `gen_map.py` kini menghitung skill/metode secara dinamis.
- **Tidak diadopsi:** engine agent CBH (pack ini memakai harness + gate sendiri), installer &
  workflow publish/star-history/sponsor, `research/`, docs situs/verification lab, dan skill
  sefondasi yang versi lokalnya lebih baru.
- Tes: 125 → 148 (skills) dan 14 → 58 (repo); `validate_pack` OK; lint 0 error.

## v2.2.1 — contoh MCP pindah ke `mcp/examples/`

- Empat file `mcp.*` di root (`mcp.example.json`, `mcp.claude.json`, `mcp.opencode.json`, `mcp.hermes.yaml`) dipindah ke `mcp/examples/` (`pi.json`, `claude.json`, `opencode.json`, `hermes.yaml`); root kini hanya berisi entry point repo.
- Rujukan diperbarui di README, `INSTALL.md`, `mcp/README.md`, dan hint `install.sh`; tes struktur instalasi memastikan contoh tidak kembali ke root.

## v2.2.0 — instalasi universal berbasis prompt + adapters

- **`INSTALL.md`**: installer berbasis prompt AI. AI mendeteksi harness/path yang benar-benar ada, menyalin `skills/` + `prompts/`, menyisipkan pointer kontrak tanpa menimpa isi lain, lalu memasang adapter/MCP hanya bila relevan. Tidak ada `case` daftar harness yang kaku.
- **`extensions/` → `adapters/`**: `pi/`, `opencode/`, `commandcode/`, `claude/` berisi hook/plugin opsional; core (`skills/`, `prompts/`, `scripts/`, `mcp/`) tidak lagi memuat kode khas harness. `adapters/README.md` mendefinisikan kontrak adapter (gate JSON → continue/block, fail-closed).
- **`install.sh`**: tetap ada sebagai fallback/legacy untuk CI dan instalasi non-AI; path sumber adapter diperbarui. README kini menempatkan instalasi prompt sebagai cara utama, menambah baris DeepSeek Harness, dan memperbarui path perekam evidence.
- **Tes struktur instalasi:** `scripts/tests/test_install_layout.py` menjaga agar adapter tetap di `adapters/`, `INSTALL.md` ada, dan `install.sh` tidak menunjuk path adapter yang hilang. Tes: 128 (115 skills + 13 repo).

## v2.1.1 — tembok akses sempit, WALL, upgrade ledger, tes runner

- **Deteksi tembok akses.** `probe_audit.py` hanya menganggap baris tembok akses bila memuat kode status `401/403/405/406/429` atau tag eksplisit (`[WALL-xx]`/`[BATAS-xx]`, `[BYPASS-401/403]`, `[M12]`, `[RESTRICTED-xx]`). Kata kunci (`token`/`login`/`auth`/`bypass`) saja tidak cukup. Aturan yang sama berlaku di `scan_depth` (syarat MUT). Regresi salinan ledger Route (`--all --next 15`): item BATAS 6 → WALL 2 (sisa keduanya memuat 401); DEPTH 0 → 0; PRIMITIVE 0 → 1 (PRIMITIVES.md belum ada → item `--upgrade`).
- **BATAS → WALL.** Disposisi tembok akses kini `[WALL-xx]` + item audit `WALL` (`hunt_gate`, runner, extensions, templates, kernel). Parser menerima `[BATAS-xx]` lama sebagai alias 1 versi dengan catatan deprecation satu baris di audit. "BATAS" di `methods/validation.md` tetap pertanyaan klaim; slot `BATAS` di FEATURE-CARD tetap batas klaim fitur.
- **Ledger lama tanpa PRIMITIVES.md.** `scan_primitives` kini mengeluarkan satu item `PRIMITIVE` prioritas tinggi yang menunjuk `hunt_init.py <dir> --upgrade`. Flag `--upgrade` membuat file/folder v2 yang belum ada (termasuk `FEATURE-CARD.md` + `RESIDUALS.md`) tanpa menimpa state yang ada. `prompts/hunt-resume.md` memuat langkah upgrade.
- **Tes repo-only tidak lagi ikut terpasang.** `test_hunt_runner.py` dan `test_evidence_recorder.py` (bergantung pada `scripts/` dan `extensions/` di root repo) dipindah ke `scripts/tests/`; CI menjalankan dua suite + simulasi instalasi (`skills/` saja). Tes: 113 → 125 (115 skills + 10 repo); simulasi instalasi 0 FAIL/ERROR.
- **Temuan sampingan:** `extensions/commandcode/hunt-gate.mjs` berisi literal `\n` di array sehingga gagal parse (`node --check`); diperbaiki dan CI kini menjalankan cek sintaks hook tersebut. Tidak ada perubahan perilaku lain pada hook selain rename `WALL`.

## v2.1.0 — fitur ter-render, uji batas inline, diet retrieval

- `methods/feature-map.md` + `templates/FEATURES.md` + `scripts/feature_harvest.py`: kontrol yang dilihat manusia menjadi unit kerja, bukan hanya URL/JS.
- `AUTH-GATED` dipisah dari `AUTH-BLOCKED`: dicatat, tidak diuji di fase anonim, bukan alasan registrasi.
- `restricted-bypass.md` menjadi uji batas inline dan bounded. `MUT 40` bukan default dan tidak lagi syarat `UNAUTH_EXHAUSTED`.
- Gate: `BATAS` wajib `E-<n>` yang cocok; `FEATURE-GAP` untuk app P1/P2 tanpa lensa `rendered`; `NOVELTY` turun menjadi sinyal.
- Tiga ensiklopedia (`web2-vuln-classes`, `security-arsenal`, `bug-bounty`) menjadi indeks pendek + `references/`.
- Hook pi memakai `--all` tanpa batas 3 continuation. Adaptor OpenCode memanggil `hunt_gate.py` yang sama.

## Baseline v1.8.0 (diukur 2026-12-13, sebelum refactor v2)

Alat ukur: `python3 scripts/measure_pack.py` (perkiraan token = karakter / 3.6).
Baseline diukur di branch `refactor/v2` dari `main` @ `0468fbc` (v1.8.0).

### Beban boot `/hunt-full` (file yang dibaca sebelum probe pertama)

| File | Token |
|---|---|
| `AGENTS.md` (kontrak) | 8.878 |
| `prompts/hunt-full.md` | 2.253 |
| `resources/hunt-core.md` | 16.511 |
| `resources/principal-engineer.md` | 5.075 |
| `resources/flow-abuse-and-source-first.md` | 3.091 |
| `resources/explore-first.md` | 2.007 |
| `skills/hunt-checklist/SKILL.md` | 11.135 |
| `skills/bb-methodology/SKILL.md` | 8.626 |
| **Total boot** | **57.576** |

### Ukuran lain

| Metrik | Nilai |
|---|---|
| Kernel (`AGENTS.md`) | 8.878 tok (target v2 ≤ 5.000) |
| `methods/*.md` | belum ada |
| 45 `SKILL.md` | 263.428 tok total |
| 3 terbesar | `web2-vuln-classes` 31.178 · `security-arsenal` 24.128 · `bug-bounty` 22.528 |
| `hunt-checklist` | 11.135 tok |
| `bb-methodology` | 8.626 tok |

### Duplikasi frasa aturan (jumlah file yang memuat)

Definisi: seluruh `.md` prosa paket — `skills/`, `resources/`, `methods/`, `prompts/`,
`README.md`, `AGENTS.md`; mengecualikan `mcp/`, `archive/`, `templates/`, `node_modules`,
`REFACTOR-*`, `RULES-INVENTORY.md`, `CHANGELOG.md`.

| Frasa | File v1.8 |
|---|---|
| `UNAUTH_EXHAUSTED` | 33 |
| `flaresolverr` (case-insensitive) | 24 |
| `7 kategori` (bypass) | 14 |
| `poc-security` (write-guard) | 11 |
| anti-berhenti / voluntary stop / jangan berhenti | 13 |
| `route oracle` | 11 |
| `BTF-6/7/12` | 12 |
| `MUT n/N` / `minimal 40 varian` / `--min-mut` | 9 |
| `NOVELTY` | 8 |
| `baseline calibration` | 9 |

### Sejarah / "Kasus nyata" di file normatif

- 11 kemunculan "Kasus nyata" di seluruh paket; 1 file di L0/L1 (`AGENTS.md`).
- Target v2: 0 di L0/L1; semua contoh lapangan dipindah ke file ini.

### Tes & gate baseline

- `python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"` → **97 tes OK**.
- `python3 scripts/sync_contract.py --check` → OK (tidak drift).
- `python3 scripts/validate_pack.py` → OK; cek baru (anggaran token, duplikasi frasa,
  sejarah di L0/L1) masih **mode laporan** (belum menggagalkan).

### Konflik aturan yang tercatat saat inventaris

Lihat `RULES-INVENTORY.md` §"Ringkasan konflik". Yang paling material:

1. Cadence ledger "tiap 5 siklus" vs "checkpoint ±25 probe" → dipilih **±25 probe** (v1.6).
2. Ambang DEAD route 401/403 "≥2 teknik" (PE §5.2) vs "≥40 varian path" (hunt-core §0I-2,
   checklist M12) → dipilih **≥40 varian + famili lain**.
3. Gate penutup punya tiga versi (AGENTS §12 ringkas, hunt-core §0D 22 checkbox,
   PE §11 11 checkbox) → disatukan di `methods/closeout.md`; `hunt_gate.py` tetap
   penentu PASS mesin.
4. BTF minimum "6/7/12 + negative space" vs "12/12 untuk flow uang/identitas/role"
   → dipertahankan **bertingkat** (lantai universal + kewajiban penuh untuk flow bernilai).

## v2.0.0 — refactor struktur & validasi temuan (rilis kandidat)

### F5 — regresi, ukur akhir, rilis kandidat

**VERSION = 2.0.0.** Branch `refactor/v2` sudah di-merge ke `main` (merge commit
`893af75`, 2026-12-13) dan di-push. Rilis siap dipasang ulang per harness.

**Ukur akhir (alat ukur sama, baseline dihitung ulang dengan `measure_pack.py --root`
worktree v1.8 @ `0468fbc`):**

| Metrik | v1.8 | v2.0.0 |
|---|---|---|
| Boot `/hunt-full` | 57.576 tok | **4.325 tok** (−93%) |
| Kernel `AGENTS.md` | 8.878 tok | **2.467 tok** |
| Total 45 `SKILL.md` | 263.428 tok | **241.355 tok** |
| File metode | — | 12 file, 16.539 tok (terbesar `validation.md` 2.433) |
| `UNAUTH_EXHAUSTED` | 31 file | **1** (pemilik) |
| `flaresolverr` | 21 file | **1** |
| `7 kategori` | 13 file | **1** |
| `poc-security` | 10 file | **1** |
| anti-berhenti | 5 file | **1** |
| `route oracle` | 9 file | **2** (pemilik + kernel) |
| `BTF-6/7/12` | 11 file | **1** |
| `MUT 40` | 8 file | **1** |
| `NOVELTY` | 7 file | **2** (pemilik + kernel) |
| `baseline` | 8 file | **1** |
| "Kasus nyata" | 7 kemunculan | **0** |

**Regresi ledger lama** (salinan `ledger Etoro` v1.8 → `/tmp`, tidak mengubah aslinya;
123 baris PROBES, 212 host):

- `probe_audit.py --all --next 15` → `VERDICT: blocked`, exit 1, alasan:
  `OPEN 14 · DEPTH 9 · COVERAGE-GAP 76 · HOST 49 · UNDERSTAND 3 · NEXT 3`
  (20 `HOST-UNTOUCHED`, 3 `UNDERSTAND`).
- `hunt_gate.py` → `GATE: FAIL`, exit 1: `INCOMPLETE-LEDGER: PRIMITIVES.md`,
  `PREFLIGHT` policy legacy belum `ya/tidak`, serta work tersisa di atas.
- Setelah migrasi (tambah `PRIMITIVES.md`, satu `P-01` tanpa tangga, satu HIT tanpa
  `P-xx`): audit menambah `ESCALATE: 1` + `PRIMITIVE: 1`, gate tetap FAIL dan
  menyebut keduanya. Artinya gate v2 tetap memblokir ledger lama dengan alasan
  yang bisa dikerjakan — bukan PASS palsu.

**Inventaris aturan (RULES-INVENTORY, dihapus setelah rilis):** 210 aturan normatif
diekstrak dari AGENTS/hunt-core/principal-engineer/bb-methodology/hunt-checklist/
flow-abuse/mdpsec/explore-first/triage/prompts; semuanya punya pemilik baru dan
diverifikasi (anchor check: 15 file pemilik, 0 hilang). 15 konflik ditemukan dan
diputuskan:

| # | Konflik | Keputusan |
|---|---|---|
| 1 | "tiap 5 siklus" vs "checkpoint ±25 probe" | **±25 probe** (v1.6, terbaru); "5 siklus" dihapus |
| 2 | DEAD 401/403: "≥2 teknik" (PE) vs "≥40 varian" (hunt-core/M12) | **≥40 varian + famili lain** |
| 3 | Gate penutup 3 versi (AGENTS §12, hunt-core §0D, PE §11) | Satu daftar di `methods/closeout.md`; PASS = `hunt_gate.py` |
| 4 | BTF "6/7/12 + NS" vs "12/12 flow uang" | **Bertingkat**: lantai universal + 12/12 untuk flow bernilai |
| 5 | Q6c escalation "sebelum downgrade" vs "sebelum triage" | **Sebelum triage klaim** |
| 6 | Severity "confirmed/critical" sebelum triage | **Dilarang sampai `TRIAGED`** |
| 7 | "One wrong answer = STOP/KILL" | **Belum bisa diklaim**; hanya `STOP-HARD` memotong |
| 8 | Fuzzing besar: "ratusan/ribuan" vs "≤20 request" | Dua ambang berlaku (single-shot vs terarah vs massal) |
| 9 | Baseline path `opencode-calibration-*` | Diganti `poc-calibration-*` (portabel) |
| 10 | Bukti HIT: jumlah record vs ID per HIT | **ID `E-<n>` + host/path cocok** |
| 11 | `hunt_verify` sampel 5 vs semua | **Semua HIT + findings + sampel DEAD** |
| 12 | Bucket mdpsec vs level klaim v2 | **Level klaim v2** (DIG→REPORTABLE, dll.) |
| 13 | Q5 "5 sumber" vs "≥1 sumber resmi" | Riset 5 sumber; **klaim wajib ≥1 sumber resmi** |
| 14 | Coverage matrix "5 siklus" vs ±25 probe | **±25 probe** |
| 15 | Command legacy 38 file dirujuk | **Arsip** `archive/legacy-commands/` + rujukan diperbarui |

**Ringkasan file:**

- **Baru:** `methods/*.md` (12) · `resources/environment.md` ·
  `resources/indeks-howtohunt.md` · `templates/PRIMITIVES.md` · `templates/finding.md` ·
  `extensions/claude/hunt-evidence.py` + `hunt-evidence.settings.json` ·
  `scripts/measure_pack.py` · `scripts/gen_map.py` · `CHANGELOG.md` ·
  `archive/legacy-commands/` (38) · `archive/refactor-v2/` (dokumen rencana).
- **Stub 1 versi:** `resources/hunt-core.md` · `principal-engineer.md` ·
  `explore-first.md` · `flow-abuse-and-source-first.md` · `sast.md` ·
  `mdpsec-field-lessons.md`.
- **Berubah besar:** `AGENTS.md` (kernel 2.467 tok) · `prompts/*` (hunt-full 405 tok,
  alias tipis) · `bb-methodology` (~2.1k) · `hunt-checklist` (alias ~0.4k) ·
  `bug-bounty` (72k, section duplikat dipangkas + indeks) · `triage-validation`
  (bahasa klaim) · `web2-vuln-classes`/`security-arsenal` (indeks section) ·
  17 skill boilerplate + 16 seksi FlareSolverr dihapus.
- **Skrip:** `probe_audit.py` (PRIMITIVE/ESCALATE + count) · `hunt_gate.py` (ID
  evidence, severity words, PRIMITIVES wajib) · `hunt_verify.py` (semua HIT +
  findings + skema + replay) · `hunt_runner.py` (prompt primitif/eskalasi) ·
  `hunt_init.py` (scaffold PRIMITIVES + findings) · `validate_pack.py` (mode gagal) ·
  `measure_pack.py` · `gen_map.py` · `hunt-evidence.ts` (ID evidence).
- **Tes:** 97 → **115**, semua lolos. `validate_pack` OK, 0 link putus,
  `sync_contract` OK.

**Yang perlu dilakukan user:** tinjau diff, jalankan `./install.sh <harness> --force`
untuk memasang v2, dan putuskan merge ke `main`. Target hunt lama tetap bisa dibaca
lewat stub 1 versi; migrasikan ledger dengan `hunt_init.py --force` (menambah
`PRIMITIVES.md` + `findings/`) lalu isi primitif dari baris HIT.

### F4 — skill spesialis & referensi

**Hasil ukur (setelah F4):**

| Metrik | v1.8 | F2 | F4 |
|---|---|---|---|
| Boot `/hunt-full` | 57.576 | 4.325 | **4.325** |
| Kernel | 8.878 | 2.467 | 2.467 |
| 45 `SKILL.md` | 263.428 | 262.794 | **243.7k** |
| `bb-methodology` | 8.626 | 8.626 | **~2.1k** |
| `hunt-checklist` | 11.135 | 11.135 | **~0.4k** (alias) |
| Frasa aturan di luar pemilik | 9–33 file | 4–15 | **0** (1–2 file = pemilik + kernel) |
| "Kasus nyata" L0/L1 | 1 file | 0 | 0 |

**Yang berubah:**

- Boilerplate "Catatan lokal (opencode)" dihapus dari 17 skill; 16 seksi FlareSolverr
  berulang dihapus. Pengganti: satu baris rujukan di bawah frontmatter
  (`Kontrak, gate & validasi: bughunt-core …`).
- Salinan aturan kontrak (UNAUTH, MUT, write-guard, NOVELTY, anti-berhenti, route
  oracle) dihapus dari skill spesialis dan diganti rujukan ke pemiliknya.
- Indeks section (16 entri) ditambahkan di `web2-vuln-classes`, `security-arsenal`,
  `bug-bounty` — dibaca per section.
- `bb-methodology` dipangkas jadi skill pola pikir (~2.1k): core principle, 5 goals,
  thinking domains + AI analyst, amateur-vs-pro, dua rute, anti-pattern, rotasi 20
  menit. Fase/gate/tool routing (pemilik: kernel + methods) dibuang.
- `hunt-checklist` jadi alias tipis (~0,4k) ke `methods/floor-matrix.md` +
  `explore-first.md`; indeks HowToHunt di `resources/indeks-howtohunt.md`.
- Command legacy 38 file diarsipkan ke `archive/legacy-commands/` (tidak terpasang);
  rujukan diperbarui; `validate_pack` melewati `archive/`.
- `scripts/gen_map.py`: `resources/bughunting-map.md` dibuat otomatis dari frontmatter
  (45 skill + 12 metode + resource + prompt).
- `validate_pack.py` sekarang **mode gagal**: anggaran token kernel ≤5k & metode
  ≤2.5k, frasa kunci hanya di pemilik + kernel, 0 "Kasus nyata" di L0/L1.
- README: struktur v2, catatan instalasi per harness (termasuk patch "muat
  `contract.md` dulu" untuk Claude Code), dokumentasi perekam evidence, perintah
  `gen_map.py`/`measure_pack.py`.

### F3 — validasi temuan v2

**Prinsip baru:** triage menentukan apa yang boleh **DIKLAIM**, bukan apa yang boleh
**DIUJI**. Alur: `HIT/ANOM → P-xx PRIMITIF → ESKALASI & CHAIN → TRIAGE KLAIM →
VERIFIKASI INDEPENDEN + REPLAY → LAPORAN`.

**Yang berubah:**

- `methods/validation.md` (pemilik tunggal): primitif `P-xx` + `PRIMITIVES.md`, tangga
  `ESC-xx-n` berstatus, 5 pertanyaan klaim (BATAS/JALUR SAH/INTENT/KORBAN/KONTROL),
  level klaim `REPORTABLE/CANDIDATE/INGREDIENT/NA/STOP-HARD`, Q1–Q8, bahasa severity
  dikunci sampai `TRIAGED`, re-entry INGREDIENT, verifikasi independen, skema
  `findings/F-xx.md`. Contoh wajib chat anonim → IDOR ada di file ini.
- Template baru: `templates/PRIMITIVES.md`, `templates/finding.md` (front-matter).
- `probe_audit.py`: item `PRIMITIVE` (HIT/ANOM tanpa P-xx) + `ESCALATE` (P-xx tanpa
  tangga berstatus); masuk `--all`, work, antrean `--next` setelah `UNDERSTAND`;
  JSON `primitive_count`/`escalate_count`.
- `hunt_gate.py`: hitung PRIMITIVE/ESCALATE; HIT wajib artifact `poc-` **dan** ID
  evidence `E-<n>` yang ada + host/path cocok; tolak kata
  `confirmed|critical|high|valid` di `findings/*.md`/`FINDINGS.md`/ringkasan sebelum
  `TRIAGED`; `PRIMITIVES.md` masuk file wajib.
- `hunt_verify.py`: default **semua HIT + semua findings + sampel DEAD**; validasi
  skema front-matter (`TRIAGED`/`VERIFIED` wajib boundary, legit_path, intent+sumber,
  victim, controls, rungs, escalation, replay); `--replay` hanya file
  `poc-Fxx-replay.*` berbaris `# READ-ONLY` dan mencatat evidence baru.
- `hunt_runner.py`: prompt untuk item `PRIMITIVE`/`ESCALATE`; path `methods/` diperbaiki.
- `hunt_init.py`: scaffold `PRIMITIVES.md` + folder `findings/`.
- Perekam evidence: OpenCode `hunt-evidence.ts` menulis `id: E-<n>`; baru
  `extensions/claude/hunt-evidence.py` + `hunt-evidence.settings.json` (hook
  `PostToolUse` Bash/WebFetch, hanya bila CWD punya `scope.json`, tak menyentuh
  `CLAUDE.md` global). Cara pasang di README.
- `triage-validation`: "STOP immediately"/"KILL IT"/"KILL FAST RULES" diganti status
  klaim + sinyal prioritas; bucket lama dipetakan ke level klaim v2; Q6c pindah ke
  sebelum triage; dua "Kasus nyata" dipindah ke file ini.

**Tes:** 97 → **115** (`test_hunt_gate`, `test_probe_audit`, `test_hunt_verify`,
`test_validation_v2` untuk primitif/eskalasi/skema/replay/chat-anonim,
`test_evidence_recorder`). Semua lolos.

### F2 — metode

**Hasil ukur (setelah F2):**

| Metrik | v1.8 | F1 | F2 |
|---|---|---|---|
| Boot `/hunt-full` | 57.576 | 49.317 | **4.325** (target ≤15.000) |
| Kernel `AGENTS.md` | 8.878 | 2.467 | 2.467 |
| `methods/*.md` | — | 12 stub | **16.521 total**, terbesar `validation.md` 2.433 (target ≤2.500/file) |
| Total 45 `SKILL.md` | 263.428 | 263.428 | 262.794 |
| "Kasus nyata" di L0/L1 | 1 file | 0 | 0 |

**Yang berubah:**

- 12 file `methods/`: `explore-first` · `surface` · `access` · `restricted-bypass` ·
  `flow-abuse` · `input-and-dos` · `source-sast` · `radar` · `floor-matrix` ·
  `closeout` · `validation` · `routing`. Format seragam: kapan dipakai · langkah ·
  yang dicatat di ledger · gate yang memeriksa · rujukan skill.
- Stub 1 versi (peta bagian lama → pemilik baru): `resources/hunt-core.md`,
  `resources/principal-engineer.md`, `resources/explore-first.md`,
  `resources/flow-abuse-and-source-first.md`, `resources/sast.md`.
- `resources/environment.md`: tool/MCP/wordlist/shell dipindah dari kontrak & hunt-core §1.
- Indeks HowToHunt dipindah dari `hunt-checklist` §5 → `resources/indeks-howtohunt.md`.
- Rujukan path diperbarui di 33 file skill/prompt/README/map + `hunt_init.py`,
  `probe_audit.py`, `hunt_runner.py`; 0 link putus.
- Alasan flow-abuse (tiga mode gagal: follow-the-flow, surface-only, presence check)
  dipindah ke file ini; aturannya di `methods/flow-abuse.md`.
- Aturan tambahan ARTEX (3-gate codeaudit, evidence manifest + retester, 3-step
  auth-gate SPA recon) tetap berlaku sebagai additive → `methods/source-sast.md`
  + `resources/artex-method.md`.

**Catatan perubahan perilaku:** `methods/closeout.md` memuat satu daftar Surface
Completion Gate (dulu tersebar di AGENTS §12, hunt-core §0D, PE §11); penentu PASS tetap
`hunt_gate.py`. Cadence ledger mengikuti ±25 probe (konflik "5 siklus" diputuskan di sini).

### F1 — kernel & prompt

**Hasil ukur (setelah F1, `scripts/measure_pack.py`):**

| Metrik | v1.8 | F1 |
|---|---|---|
| Boot `/hunt-full` | 57.576 | **49.317** (hunt-core/PE/checklist belum dipindah) |
| Kernel `AGENTS.md` | 8.878 | **2.467** (target ≤5.000) |
| `prompts/hunt-full.md` | 2.253 | **405** |
| `methods/*.md` | — | 12 stub (85–90 tok; isi di F2) |
| Total 45 `SKILL.md` | 263.428 | 263.428 (belum disentuh) |
| "Kasus nyata" di L0/L1 | 1 file | **0** |

**Yang berubah:**

- `AGENTS.md` menjadi kernel 7 bagian: aktivasi/mode, Operating Loop 8 langkah, batas
  keras, standar bukti + siklus temuan, tabel gate mesin (termasuk `PRIMITIVE`/`ESCALATE`
  yang diimplementasikan F3), file state, indeks routing 18 baris.
- Keluar dari kernel → `README.md`/`bughunting-map.md` (stack & cara mulai; F4) dan
  `resources/environment.md` (tool bridge, MCP, wordlist, shell).
- Prompt tipis: `hunt-full` 405 tok, `hunt-all`/`hunt-clientside`/`hunt-serverside` alias
  dengan parameter fokus, `bughunting` = persona + interaktif saja, `hunt-resume`/
  `hunt-init`/`hunt-verify` mengikuti alur v2 (kernel, BOOT, gate, verify independen).
- `scripts/validate_pack.py`: hitungan skill cukup di README + peta (kernel tidak lagi
  memuat daftar stack); salinan kernel `contract.md` tidak dihitung sebagai duplikasi.
- `skills/bughunt-core/methods/`: 12 stub (isi menyusul F2).

**Kasus nyata yang dipindah dari file normatif** (dulu di `AGENTS.md` §18–§23 dan
`resources/hunt-core.md`):

1. **Scope diwarisi.** 5 aset in-scope terlewat karena `scope.json` disalin dari sesi lama;
   sesi baru wajib membuka ulang halaman policy dan mendiff scope.
2. **Blokir per host, bukan per path.** Hanya `/snap/` yang diblok, tetapi host ditandai
   "IP allowlist" — API-nya justru terbuka anonim. "Request blocked" AWS WAF ≠ geo-block;
   geo hanya sah dengan pesan geo eksplisit atau uji dari egress lain.
3. **Kontrol negatif.** "Captcha bypass CONFIRMED" ternyata salah: akun fiktif juga mendapat
   pesan sukses identik. Kontrol negatif (akun fiktif/token acak/ID tidak ada) membedakan
   respons generik dari bypass.
4. **Escalation pass.** "Member bisa set custom domain (Low)" ternyata mengalihkan URL webhook
   semua source ke domain pelaku, dan bertahan setelah pelaku dikeluarkan.
5. **Jarak surface vs depth.** `/api/ws/kunden` 401 lalu `/%61pi/ws/kunden` 200 + PII. Re-run
   "hunt full" menyimpulkan exhausted karena tidak ada host/endpoint baru — padahal varian
   encoding path belum diuji. Karena itu `MUT n/N` + open-set pass wajib sebelum exhausted.

**Catatan versi yang dipindah:**

- v1.6: budget "90 menit / 40 probe" dihapus — di lapangan sesi berhenti dengan 225/236 host
  belum disentuh dan antrean berisi item "butuh device/akun/VPN". Diganti checkpoint ±25 probe.
- v1.6 host sweep: ledger nyata menunjukkan hanya 1–20% host pernah disentuh (Bentley 11/1565,
  Swissbankers 11/235, Route 11/88), padahal host `admin-v2-api`, `dev-cms`, `internal-privacyhub`,
  `sentry`, `api-stage`, `claims-stage` ada di daftar. Karena itu `host_sweep.py --merge` wajib.
- v1.8: daftar kelas (U1–U8/M1–M17/playbook/BTF) menjadi **lantai**, bukan batas; siklus
  `OBSERVE → MODEL → HYP → TEST` (`resources/explore-first.md` → `methods/explore-first.md`).

Ringkasan per fase diisi saat fase selesai. File ini juga menampung seluruh
"Kasus nyata" yang sebelumnya tersebar di file normatif.
