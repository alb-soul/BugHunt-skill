# tech-playbooks — set probe minimal per produk (v1.6)

> **Kapan dipakai:** setiap host yang kolom `tech` di `hosts.tsv` terisi
> (`host_sweep.py`). Jalankan set minimal produk itu **sebelum** wordlist
> generik. Kegagalan nyata yang ditutup: host ADFS hanya dicek `/robots.txt` +
> OIDC generik, padahal `/adfs/ls/IdpInitiatedSignOn.aspx` (lolos rule WAF lewat
> variasi case) membocorkan daftar relying party internal.
>
> **Aturan:** semua probe di sini read-only/anonim, patuh `scope.json` +
> `PROGRAM-RULES.md` (UA/header/rps via `hunt_net.py`). Credential spray,
> brute force, dan eksploit RCE aktif TIDAK termasuk — hanya deteksi + bukti
> minimal sesuai §0H. Versi/CVE: catat versi dari bukti (header, asset hash,
> endpoint versi), cocokkan advisory resmi, lalu buktikan dengan probe
> non-destruktif; tanpa bukti = `scanner lead, unproven`.
>
> Format baris ledger: `- [TP-<kunci>-NN] <host> <probe> | HIT/DEAD/N-A (bukti) | tanggal`.
> Host dianggap "playbook selesai" bila semua baris produknya berstatus.

## Identitas & SSO

### `adfs` — Microsoft AD FS
- Metadata: `/FederationMetadata/2007-06/FederationMetadata.xml`, `/adfs/services/trust/mex`, `/adfs/.well-known/openid-configuration` → daftar endpoint, sertifikat, claim.
- Halaman: `/adfs/ls/IdpInitiatedSignOn.aspx` (daftar relying party bila aktif), `/adfs/portal/updatepassword/`, `/adfs/ls/?wa=wsignin1.0`.
- WS-Trust lama terekspos? `/adfs/services/trust/2005/usernamemixed`, `/windowstransport`, `/13/usernamemixed` (status saja — spray DILARANG kecuali policy eksplisit).
- WAF/proxy depan (Airlock/F5): rule sering case-sensitive → variasi case, `;`, trailing `/`, encoding segmen (`mutate_path.py`). IIS case-insensitive.
- Escalation: RP internal (admin portal, INT/PRE/PRD) → host/aset baru → sweep.

### `keycloak`
- `/realms/<realm>/.well-known/openid-configuration`, `/realms/master`, enumerasi realm dari JS/redirect.
- Registrasi terbuka (`/realms/<r>/protocol/openid-connect/registrations`), client publik, `redirect_uri` wildcard (`hunt-oauth-oidc`).
- Admin console `/admin/` terbuka ke internet = catat; jangan login brute.

### `okta` → skill `okta-attack` · Entra/M365 → `m365-entra-attack`

## Remote access & mail

### `citrix` — Citrix ADC/Gateway
- Versi: `/vpn/index.html`, `/logon/LogonPoint/index.html`, hash asset `/vpn/js/*.js`, header `Last-Modified` → cocokkan advisory (tanpa eksploit memory-leak).
- Endpoint config publik (`/epa/scripts/win/nsepa_setup.exe` hanya metadata), `/cgi/` path traversal klasik = deteksi status saja.

### `exchange` — Exchange/OWA/autodiscover
- `/owa/`, `/ecp/`, `/autodiscover/autodiscover.xml`, `/EWS/Exchange.asmx`, `/mapi/`, `/Microsoft-Server-ActiveSync` → status + header `X-OWA-Version` → patch level.
- NTLM challenge (`WWW-Authenticate: NTLM`) → nama domain/host internal dari type-2 (info disclosure, Low kecuali chain).

### `mail-gateway` — SEPPmail dsb.
- Versi dari asset/UI, endpoint API publik (`/api.app/...`), cocokkan advisory; jangan kirim email massal.

## DevOps & observability (sering tanpa auth di subdomain dev/stage)

### `jenkins`
- `/`, `/api/json`, `/script` (status saja), `/asynchPeople/`, `/view/all/builds`, `/whoAmI/`, header `X-Jenkins` (versi). Anonymous read = log build berisi secret → redaksi.

### `gitlab`
- `/explore/projects`, `/api/v4/projects?visibility=public`, `/users/sign_up` (registrasi terbuka?), `/-/graphql-explorer`, `/help` (versi). Repo internal publik → `source-audit` + `sast.md`.

### `grafana`
- `/api/health` (versi), `/api/snapshots`, `/public/dashboards`, `/api/datasources` (anon?), `/login` anonymous org. Datasource proxy = SSRF lead (`hunt-ssrf`).

### `kibana` / Elastic
- `/api/status`, `/app/home` anonim, Elasticsearch langsung (`:9200/_cat/indices`) di host yang sama.

### `sentry`
- `/api/0/`, `/api/0/organizations/` anonim, DSN publik di JS (normal) vs auth token (bukan normal), `/_static/` versi, relay endpoint.

### `airflow`
- `/api/v1/dags`, `/home` anonim, `/api/v1/config`, versi `/api/v1/version`. Connection/variable bocor = secret.

### `teleport`
- `/webapi/ping` (versi + auth preference), `/web/login`, cocokkan advisory versi; bukti hanya dari respons publik.

### `devtools` — SonarQube / Harbor / Nexus / Argo
- SonarQube `/api/server/version`, `/api/projects/search` anonim; Harbor `/api/v2.0/projects?public=true`, `/api/v2.0/systeminfo`; Argo `/api/v1/applications`.

### `n8n`
- `/rest/settings`, `/healthz`, webhook publik `/webhook/*` dari JS/dokumen; versi → advisory (lihat `field-tips-2026-12.md`).

## API & data

### `swagger` → `hunt-shadow-api` (diff versi) + `hunt-spa-api`
- Ambil SEMUA spec (`/swagger.json`, `/v2|v3/api-docs`, `/openapi.json`, `/swagger-resources`), ekstrak endpoint → `surface.txt`, pemetaan route verb (§0F-G2), uji tanpa auth.

### `graphql` → `graphql-audit`
- Introspection, field suggestion, batching/alias IDOR, mutation tanpa auth.

### `object-storage` — S3/MinIO/GCS/Azure blob
- Listing anonim (`?list-type=2`), bucket dari JS/CSP/CNAME, write test HANYA objek `marker write-*` bila policy mengizinkan, takeover CNAME bucket hilang.

### `firebase`
- `/.json` RTDB, Firestore REST, Storage `/v0/b/<bucket>/o`, Remote Config, `signUp` terbuka di Identity Toolkit (API key dari APK/JS).

### `headless-cms` — Payload / Strapi / Directus
- Payload: `/api/<collection>` publik, `/api/users/me`, `/api/graphql`, `/admin`; Strapi: `/api/<type>?populate=*`, `/admin/init`, `/_health`; Directus: `/server/info`, `/items/<col>` anonim, `/auth/password/request` URL param.
- Access control per collection (field `email`, `role` bocor), mass assignment `role` saat create.

### `wordpress`
- `/wp-json/wp/v2/users`, `/?rest_route=`, `/wp-json/` route plugin (cari plugin dengan endpoint tanpa `permission_callback`), `xmlrpc.php` (status saja).

### `whmcs`
- `/viewticket.php` IDOR (tid+c), `/clientarea.php`, `/admin/` path rename, versi dari asset → advisory.

## Framework (rute ke skill khusus)

| `tech` | skill |
|---|---|
| `nextjs` | `hunt-nextjs` (middleware bypass, `_next/image` SSRF, RSC leak) |
| `laravel` | `hunt-laravel` (debug, Telescope/Horizon, `.env`) |
| `springboot` / `java` | `hunt-springboot` (actuator, heapdump, SpEL) |
| `aspnet` | `hunt-aspnet` (ViewState, trace.axd/elmah.axd, case-insensitive path) |
| `python-web` | `hunt-python-web` (debug page, signed cookie, template context) |
| `nodejs` | `hunt-nodejs` (prototype pollution, SSTI, trust proxy) |
| `php` | `hunt-exceptional-conditions` + `hunt-source-leak` (phpinfo, backup, `.git`) |
| `saas` | cek tenant misconfig (guest user API, public community, object sharing) |

## Kalau `tech` kosong
Host LIVE tanpa fingerprint: baca `title`/`server`/`location`, ambil JS utama
(`hunt-spa-api`), favicon hash, `/.well-known/`, `robots.txt`, `/api/`,
`/admin/`, `/health`, `/version`, `/debug`, lalu tulis tech hasil temuan ke
`hosts.tsv` (kolom `tech`) agar playbook bisa dipilih.
