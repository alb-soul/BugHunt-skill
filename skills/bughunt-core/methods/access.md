# access — akses, UNAUTH-first, registrasi akun

**Kapan dipakai.** Saat menentukan ACCESS MODE di BOOT, selama fase anonim, dan sebelum
registrasi/akun test. Akun adalah alat bantu **terakhir**, bukan langkah setup.

**Langkah.**

1. **Tentukan ACCESS MODE dari bukti**, tulis baris pertama `NEXT.md`:
   `ACCESS_MODE: UNAUTH | alasan: … | konsekuensi: …`

   | Mode | Kapan | Prioritas |
   |---|---|---|
   | `RICH` | ≥2 akun ter-autentikasi + walk menemukan surface ber-auth nyata | semua kelas; cross-account penuh |
   | `PARTIAL` | 1 akun / walk tipis | kelas cross-account degraded; perkuat single-account + recon statis |
   | `UNAUTH` | tidak ada akun (SMS/KYC/SSO/anti-bot) | bundle/APK secret, exposed API, admin/metrics/GraphQL, supply-chain, subdomain, sweep black-box verb |

   `UNAUTH` bukan kegagalan — itu titik awal wajib. Gagal akses = reprioritaskan, bukan
   berhenti, bukan bubble up (kecuali butuh kredensial khusus yang tak bisa dibuat).
2. **FASE U — habiskan surface anonim sebelum registrasi.** Tiap pilar wajib punya bukti:

   | # | Pilar | Bukti minimum |
   |---|---|---|
   | U1 | Surface inventory | semua host/endpoint/param/JS/subdomain/port di `surface.txt`; tiap host lolos scope; baseline; pemetaan route 7 verb |
   | U2 | Source & pemahaman | semua JS/source map/view-source/config inline/GTM/robots/error/APK dianalisis untuk **logika** (route, role/flag, sink, flow), bukan hanya grep secret; secret diuji validitas + scope; host P1/P2 punya `MODEL:` + ≥3 HYP |
   | U3 | Batas surface | tiap `401/403/405/406/429` di surface anonim diuji batasnya **pada batch yang sama** (`restricted-bypass.md`): ≥2 kategori relevan bounded + kontrol negatif, lalu disposisi `[WALL-xx]` ber-`E-<n>`; sweep 40 varian bukan default |
   | U4 | Misconfig | object storage, debug/actuator/console/`.git`/`.env`/backup, CORS credentialed, cache poison/deception, SSRF/redirect, takeover |
   | U5 | Leak & PII | endpoint/response/error/docs/GraphQL yang mengembalikan data tanpa auth; over-fetching; objek ID tanpa auth |
   | U6 | Unauth action | apply/subscribe/contact/report/upload/reset/enum diuji sebatas write-guard: aset sendiri bila ada; tanpa aset → boleh membuat data baru yang tidak menimpa milik pihak lain; non-destruktif; penanda `poc-`/`hunter-test-` |
   | U7 | Infra/network | DNS/CNAME/takeover, port non-web, CI/CD, mobile/extension statis |
   | U8 | Konvergensi | 2 round ekspansi 0 host/halaman/endpoint publik baru; tiap kontrol publik tercatat di `FEATURES.md` atau `AUTH-GATED`; tiap tembok akses anonim punya disposisi `[WALL-xx]` ber-evidence; open-set pass selesai; 0 lead anonim OPEN; baris khusus auth = `AUTH-BLOCKED` |

3. **FASE U = hunt aktif yang digerakkan pemahaman.** Per unit: OBSERVE → `MODEL:` → ≥3
   HYP berasal-observasi → uji (lihat `explore-first.md`). Tabel kelas di `floor-matrix.md`
   menutup sisa **setelah** HYP — daftar = lantai, bukan batas.
   - Tiap baris applicable di `PROBES.md`: `HIT/DEAD/N-A` + bukti. `DEAD` hanya setelah
     **≥2 teknik / 2 family payload**.
   - Payload presisi dulu (1–2 per hipotesis, bounded); app-layer DoS hanya bila policy
     mengizinkan (`input-and-dos.md`).
   - Injeksi diuji pada semua sink reachable **tanpa** auth (XSS/SQLi/SSTi/SSRF/redirect/
     ReDoS …); business logic pada flow anonim (apply/report/subscribe/reset/claim/upload/
     checkout publik).
   - Klaim surface anonim habis **tidak sah** hanya karena endpoint sudah didaftar — wajib
     cakupan matriks + MODEL/HYP per host P1/P2. Matriks penuh tanpa HYP/ANOM = hunt kaku →
     kembali OBSERVE.
   - **`AUTH-GATED`** = kontrol yang menabrak login sungguhan (redirect ke form login,
     401 dengan challenge nyata). Catat di `FEATURES.md`, jangan diuji di fase anonim, dan
     jangan jadikan alasan registrasi. Kontrol yang *tampak* butuh login tetapi request-nya
     menjawab tanpa cookie adalah surface anonim, bukan `AUTH-GATED`.
4. **Gate registrasi — semua benar sebelum akun dibuat:**
   1. **Mentok anonim tercapai** (definisi `closeout.md` §2a): 2 round ekspansi 0
      host/halaman/endpoint publik baru; tiap kontrol publik tercatat atau `AUTH-GATED`;
      tiap endpoint JS/spec diprobe sekali tanpa cookie; tiap tembok akses punya `[WALL-xx]`
      ber-evidence; 0 lead anonim OPEN. Tulis `UNAUTH_EXHAUSTED: ya — bukti U1..U8` di
      `NEXT.md`. Gate ini **tidak** mensyaratkan `MUT 40/40` pada setiap 403.
   2. Ada kelas yang **struktural mustahil** tanpa sesi → tulis
      `AKUN_DIBUTUHKAN_KARENA: <alasan>`.
   3. Program tidak melarang akun test (policy diam = boleh); bila melarang eksplisit →
      jangan registrasi, catat `needs-auth-manual` + kutipan `POLICY:`.
   4. Tidak ada blokir keras (SMS/KYC/undangan/admin-only) yang membuat registrasi sia-sia.
   5. Hanya akun self-service (email/password); akun berbayar/admin butuh izin user.
5. **Larangan.** Registrasi di fase setup/Phase 0 atau "supaya bisa crawl" · mengulang
   registrasi gagal (429/captcha/domain diblokir) >1× per cooldown · memakai akun sebagai
   alasan berhenti menghunt surface anonim OPEN. **Boleh tanpa akun:** menguji flow
   registrasi/login/reset sebagai attack surface (enum, OTP, rate-limit, manipulasi respons,
   verifikasi bypass).
6. **Provisioning akun** (last resort, setelah gate): `email_list` (reuse) →
   `email_new_address({label,target,targetDir})` → registrasi → isi nama/field dengan
   marker `poc` → `email_wait` (filter; default 120s) → `email_extract` (link + OTP) →
   verifikasi → sesi. Multi-akun default sampai 3 peran (`attacker`/`victim` untuk IDOR, peran
   ke-3 untuk RBAC/privilege); dibatasi satu akun hanya bila program melarang eksplisit.
   Timeout → kirim ulang **sekali**; gagal → `needs-auth-manual`, pivot. INBOX read-only
   (tanpa send/delete); jangan spam registrasi/resend; patuhi rate-limit.
7. **AUTH-BLOCKED = residual**, bukan "closed" dan bukan blocker sesi. Sah hanya dengan
   `AUTH-EXHAUSTED:` (provider email + endpoint signup/login/reset yang dicoba + hasil) atau
   `POLICY:` kutipan aturan. Residual yang diterima user dicatat di `RESIDUALS.md`
   (`ACCEPTED-BY-USER:` + `ACCEPTED: PROBES.md:<line>`).

**Yang dicatat di ledger.** Baris `ACCESS_MODE` + `UNAUTH_EXHAUSTED`/`AKUN_DIBUTUHKAN_KARENA`
di `NEXT.md`; status U1–U8 + baris `AUTH-BLOCKED` di `PROBES.md`; akun test (address→target)
di notes sesi (redact).

**Gate yang memeriksa.** `probe_audit.py --all` (OPEN/UNDERSTAND/QUEUE-STARVED),
`hunt_gate.py` (residual `AUTH-BLOCKED` wajib punya `AUTH-EXHAUSTED:`/`POLICY:`/`RESIDUALS.md`).

**Rujukan skill.** `restricted-bypass.md` · `surface.md` · `resources/email-bridge.md` ·
skill `account-provisioning` · `hunt-session` · `hunt-oauth-oidc` · `web2-vuln-classes` (M2).
