---
description: Mapping surface hasil Recon-wild (AI-powered). Analisis INDEX.md + secrets/cspp/endpoints/web-services untuk kasih hint prioritas, chain vuln, dan fokus hunting selanjutnya. Usage: /mapping /path/to/apex
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

# /mapping — AI Mapping Surface Recon-wild

`$ARGUMENTS`

## Input
- Argumen pertama adalah **path folder apex hasil recon** — contoh:
  - VPS: `~/Recon-wild/binu.ac.id` atau `~/Tools/Recon-wild/binu.ac.id`
  - Lokal WSL (rsync mirror): `$HOME/LokalHunting/Other/<Program>/<target>`
  - Windows: `C:\Users\<user>\...` (jika di-sync)
- Jika argumen kosong → tanya user path-nya, jangan tebak.

## Langkah eksekusi (wajib berurutan)

### 1. Resolve & validasi path
- Coba baca path apa adanya via `read` tool. Jika gagal (path WSL), coba via `wsl -d Arch bash -lc "ls -la '<path>'"` dan `\\wsl.localhost\Arch\...` UNC.
- Jika tetap tidak ada → stop, minta path yang benar, jelaskan format yang didukung.
- `ls` isi folder, catat file yang ada: `INDEX.md`, `all-secrets.txt`, `all-2xx.txt`, `cspp_target.txt`, `all-new-endpoints.txt`, `web-services.txt`, `subs-alive.txt`, `2xx.txt`, `js-urls.txt`, `valid-urls.json`, `*.json.gz`.

### 2. Kumpulkan evidence (hemat token)
Jangan `read` file besar utuh. Gunakan `bash` untuk sampling:
- `wsl -d Arch bash -lc "wc -l '<path>'/*.txt 2>/dev/null | sort -nr | head -30"` — hitung volume
- `wsl -d Arch bash -lc "head -n 80 '<path>/INDEX.md' 2>/dev/null || echo 'no INDEX.md'"`
- `wsl -d Arch bash -lc "head -n 60 '<path>/all-secrets.txt' 2>/dev/null"`
- `wsl -d Arch bash -lc "grep -E '\[HIGH\]|\[CRITICAL\]' '<path>/all-secrets.txt' 2>/dev/null | head -n 20"` — prioritas secret
- `wsl -d Arch bash -lc "head -n 60 '<path>/cspp_target.txt' 2>/dev/null; echo '---lean---'; head -n 30 '<path>/cspp_target_lean.txt' 2>/dev/null"`
- `wsl -d Arch bash -lc "head -n 60 '<path>/all-new-endpoints.txt' 2>/dev/null"`
- `wsl -d Arch bash -lc "head -n 80 '<path>/web-services.txt' 2>/dev/null | head -80"`
- `wsl -d Arch bash -lc "head -n 100 '<path>/tech-inventory.txt' 2>/dev/null || echo 'no tech-inventory (recon lama)'"` — **baca ini DULU (tech-first)**
- `wsl -d Arch bash -lc "grep -i 'react\|next\|vue\|angular' '<path>/web-services.txt' 2>/dev/null | head -n 20"` — tech SPA (fallback bila tak ada tech-inventory)
- `wsl -d Arch bash -lc "grep -i -E '/login|/signin|/auth|/admin|/dashboard|/account' '<path>/all-2xx.txt' 2>/dev/null | head -n 30"` — laman login/admin
- `wsl -d Arch bash -lc "grep -i -E 'login|auth' '<path>/web-services.txt' 2>/dev/null | head -n 20"` — web login
- `wsl -d Arch bash -lc "grep -i -E 'upload|/api/|graphql|swagger' '<path>/all-new-endpoints.txt' 2>/dev/null | head -n 30"` — upload/api
- Jika ada `js-urls.txt` atau `valid-urls.json`: `head -n 40` juga.
- Untuk file `*.json.gz`: `zcat | head` bila perlu.
- **Body-marker mining (padanan Wappalyzer dari root page)** — tech yang tidak ketahuan `-td` sering bocor di body/header:
  - `wsl -d Arch bash -lc "cd '<path>' && (zcat valid-urls.json.gz 2>/dev/null || cat valid-urls.json 2>/dev/null) | grep -oiE 'graphql|graphiql|apollo|relay|__NEXT_DATA__|__NUXT__|wp-content|wp-json|_next/static|_nuxt|laravel|_debugbar|actuator|django|csrfmiddlewaretoken|phpmyadmin|_next|strapi|directus|hasura|supabase|firebase|next-auth|keycloak|jenkins|grafana|gitlab|elastic|kibana|prometheus|consul|ollama|gradio|streamlit|langserve|openai|socket\.io|laravel_session|phpsessid|jsessionid' | sort | uniq -c | sort -rn | head -n 30"`
  - `wsl -d Arch bash -lc "cd '<path>' && (zcat valid-urls.json.gz 2>/dev/null || cat valid-urls.json 2>/dev/null) | jq -r 'select(.header != null) | .url as $u | (.header | to_entries[] | select(.key | test(\"^(Server|X-Powered-By|Set-Cookie)$\"; \"i\")) | [$u, .key, .value[0:120]]) | @tsv' 2>/dev/null | head -n 40"` — Server/X-Powered-By/cookies (PHPSESSID=PHP, JSESSIONID=Java, csrftoken=Django, ASP.NET_SessionId=.NET)

Jika file >200 baris, **jangan** load semua — cukup `head` + `grep -i` untuk hint.

### 3. Analisis mapping (AI reasoning)
Berdasarkan evidence di atas, buat laporan terstruktur:

#### A. Overview (1 paragraf + infobox auth + top-tech)
- Apex, total subs/alive/web, ada berapa secrets/cspp/endpoints, ada tidaknya upload/api/graphql.
- **Tech dulu**: dari `tech-inventory.txt` tampilkan tabel top-tech (`12x WordPress, 8x React...`) — teknologi = penentu playbook. Bila tak ada file (recon lama), fallback grep `web-services.txt`.
- **Auth surface**: berapa host ada `login` (dari `all-2xx.txt` + `web-services.txt` title `Login`), berapa `admin/dashboard` — sebutkan 3 contoh host login paling menarik.

#### B. Hints trigger (dari INDEX.md + rule grep, tapi perkaya dengan reasoning AI)
- Kembangkan hint deterministik yang sudah ada di `INDEX.md` (SPA/upload/api/key/403) dengan konteks vuln chain — contoh pola: `key leak react → upload di subdomain terpercaya → gateway internal → PII`. Jika ada `key/secret` di `all-secrets.txt`, cek apakah key masih valid format (firebase/aws/supabase) dan hint `craft curl`.
- Prioritaskan: `upload > PII > key leak > CSPP > secrets` sesuai impact.

#### C. Surface menarik (tabel prioritas, ada kolom Tech)
Buat tabel `| # | Surface | Tech | Kenapa menarik | File sumber | Next check |` — 7-12 baris, wajib cover **kategori**: `Login/Auth` (3 contoh host), `Admin/Dashboard`, `Upload`, `API/PII`, `Key/Secret`, `CSPP SPA`. Contoh:
- `web-services.txt/all-2xx.txt: https://target.com/login | WordPress | Login page → test auth bypass + /wp-json/wp/v2/users`
- `cspp_target.txt: https://target.com/page | React | → CSPP`
- `all-new-endpoints.txt: /api/upload | Laravel | test unrestricted + /.env`
- `all-secrets.txt: REACT_APP_KEY=... | React | verify via curl`
urut dari high → low. Jika `login` >20 host, cluster per tech (mis. `IIS login 5 host → sample 1`).

#### C2. Framework playbook (acuan cek per tech yang terdeteksi)
Untuk tiap tech dominan di inventory **+ body-marker mining**, cantumkan path sensitif khasnya. Cek silang ke `all-2xx.txt`/`all-new-endpoints.txt` ada tidaknya; kalau belum ada → sarankan probe manual (`curl`/Burp). Prioritas: console internal & key leak > PII > auth.

**CMS**
- **WordPress**: `/wp-json/wp/v2/users`, `/wp-json/`, `/xmlrpc.php`, `/wp-login.php`, `/wp-admin/`, `/wp-content/debug.log`, `/?author=1`, `/readme.html`, `/license.txt`, `/wp-config.php.bak`
- **Joomla**: `/administrator/`, `/api/index.php/v1/`
- **Drupal**: `/user/login`, `/jsonapi/`, `/CHANGELOG.txt`, `/node/`
- **Ghost**: `/ghost/`, `/ghost/api/content/`
- **Typo3/AEM**: `/typo3/`, `/libs/granite/core/content/login.html`, `/content/.json`, `/bin/querybuilder.json`
- **Shopify/Magento/Woo**: `/admin`, `/cart.js`, `/products.json`, `/admin_*`, `/rest/all/V1/`, `/soap/default?wsdl`, `/wp-json/wc/v3/`

**JS SPA / frontend**
- **Next.js**: `/_next/static/`, `__NEXT_DATA__`, `/.env`
- **Nuxt**: `/_nuxt/`, `__NUXT__`
- **React/Vite/Webpack umum**: `/static/js/*.map`, `/assets/*.map`, `/asset-manifest.json`, `/.env`, `/env.js`, `/config.json`, `/manifest.json`
- **Angular**: `/main.*.js.map`
- **SvelteKit**: `/__data.json`, `/_app/`
- **Gatsby**: `/page-data/`

**Backend API — REST/docs**
- `/api/docs`, `/swagger.json`, `/swagger/v1/swagger.json`, `/openapi.json`, `/v3/api-docs`, `/v2/api-docs`, `/redoc`, `/docs`, `/api/openapi.json`

**Backend API — GraphQL (HIGHLIGHT bila marker ketemu)**
- Endpoint: `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `/gql`, `/graphiql`, `/graphql/console`, `/playground`, `/console`, `/altair`
- Varian vendor: Hasura `/v1/graphql` + `/console`; WPGraphQL `/graphql` (di host WordPress!)
- Deteksi: body markers `graphql|graphiql|apollo|relay|__APOLLO_CLIENT__`, JS `graphql-tag`, header? Test kirim introspection: `POST {"query":"{__schema{queryType{name}}}"}` dan `GET ?query={__typename}`. Bila introspection hidup → enumerasi schema = PII/IDOR goldmine. Fingerprint via pola error (graphw00f-style).

**Backend API — lain**
- **tRPC**: `/api/trpc`
- **Supabase/PostgREST**: `/rest/v1/`, `/auth/v1/` (+ cari anon key di JS!)
- **Strapi**: `/admin`, `/api/`, `/_health`, `/documentation`
- **Directus**: `/admin`, `/server/ping`
- **Appwrite**: `/v1/`, `/console`
- **Firebase**: `/__/firebase/init.json`, `*.firebaseio.com/.json`

**Auth/SSO**
- Generik: `/login`, `/signin`, `/signup`, `/account`, `/auth`, `/oauth/authorize`, `/authorize`, `/.well-known/openid-configuration`, `/saml/`, `/sso/`, `/adfs/`, `/admin`, `/dashboard`
- **Keycloak**: `/auth/`, `/realms/master/`
- **NextAuth**: `/api/auth/signin`

**DevOps consoles (high value — sering jadi critical)**
- **Jenkins**: `/login`, `/script`, `/asynchPeople/`, `/credentials/`
- **GitLab**: `/users/sign_in`, `/api/v4/`, `/-/metrics`
- **Grafana**: `/login`, `/api/health`
- **Kibana**: `/api/status`
- **Prometheus**: `/metrics`, `/-/healthy`
- **Consul/etcd**: `/v1/agent/self`, `/version`, `/v2/keys/?recursive=true`
- **Airflow/ArgoCD**: `/login/`, `/api/v1/`, `/api/v1/session`
- **MinIO/phpMyAdmin/Adminer**: `/minio/login`, `/phpmyadmin/`, `/pma/`, `/adminer.php`
- **RabbitMQ/Celery**: `/api/` (`:15672`), `/dashboard` (flower)

**Data/search**
- **Elasticsearch/Solr**: `/_cat/indices`, `/_cluster/health`, `/`, `/solr/`, `/solr/admin/`
- **Meili/Typesense**: `/health`, `/indexes`
- **Weaviate/Qdrant/Chroma**: `/v1/meta`, `/dashboard`, `/collections`, `/api/v1/heartbeat`

**LLM/AI exposed (trending, sering high/critical)**
- **OpenAI-compat proxy**: `/v1/models`, `/v1/chat/completions` (tanpa auth = jackpot)
- **Ollama**: `/api/tags`, `/api/generate`
- **Gradio**: `/gradio_api/`, `/queue/join`, `/config`
- **Streamlit**: `/_stcore/health`
- **LangServe**: `/docs`, `/invoke`, `/batch`
- **OpenWebUI/ComfyUI**: `/api/`, `/system_stats`, `/queue`

**Config/backup/VCS (cek di semua tech)**
- `/.env*`, `/config.json`, `/appsettings.json`, `/settings.json`, `/env.js`, `/config.js`, `/composer.json`, `/package.json`, `/Dockerfile`, `/docker-compose.yml`
- `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.hg/`, `/.DS_Store`
- `/*.bak`, `/*.old`, `/*~`, `/*.swp`, `/backup.zip`, `/backup.sql`, `/dump.sql`
- `/crossdomain.xml`, `/clientaccesspolicy.xml`, `/security.txt`, `/.well-known/security.txt`, `/humans.txt`

**Health/metrics/debug (cek di semua tech)**
- `/health`, `/healthz`, `/readyz`, `/livez`, `/ping`, `/status`, `/_health`, `/info`, `/version`
- `/metrics`, `/debug/vars` + `/debug/pprof/` (Go!), `/actuator*`, `/server-status`, `/server-info`, `/nginx_status`
- `/phpinfo.php`, `/info.php`, `/__debug__/` (Django), `/rails/info` (dev), `/_profiler/` (Symfony), `/trace.axd`, `/elmah.axd` (.NET)

#### D. Chain hypothesis
Jika ada kombinasi (misal `secret + upload + gateway`), buat 1-2 hipotesis chain: `leak source endpoint menyimpan data lain → gateway access`. Jelaskan flow yang bisa diuji.

#### E. Rekomendasi fokus 15-30 menit (tech-specific)
Berikan 3 langkah konkret selanjutnya (bukan generic): `curl` contoh, `Burp Repeater` check, atau `nuclei -t` tertentu. Sesuaikan dengan file yang ada — jangan sarankan file yang tidak ada. Tiap langkah sebut tech sasarannya (mis. `nuclei -t http/technologies + fuzzing untuk host WordPress`, `cspphunter lean untuk host React`).

### 4. Output — chat + file browser-ready
- Bahasa Indonesia, ringkas, faktual, pakai `file_path:line_number` bila refer ke file recon.
- Tampilkan `INDEX.md` ringkas di awal bila ada.
- Di akhir laporan chat, **tampilkan toggle** (http link klik langsung — file:// diblokir chat):
  ```
  📂 [Buka MAPPING.html di browser](http://localhost:8765/MAPPING.html) — klik langsung (server lokal auto-start)
  📄 VSCode: klik kanan MAPPING.md → Open Preview | atau `code \\wsl.localhost\Arch\.../MAPPING.md`
  ```
  Ganti port/path sesuai output step 5. Jika auto-start gagal, fallback: `explorer.exe "\\wsl.localhost\Arch\.../MAPPING.html"` atau `wslview`.
- Akhiri dengan pertanyaan: mau perdalam surface # berapa dulu? + tawarkan `ketik 'buka' untuk auto-buka di browser`.

### 5. Simpan ke file (wajib) + auto-server
Setelah analisis chat selesai, **simpan laporan yang sama ke file** agar bisa dibuka di browser:
- Via `write` tool ke `\\wsl.localhost\Arch\<path>/MAPPING.md` (UNC) atau `wsl -d Arch bash -lc "cat > '<path>/MAPPING.md' << 'EOF'\n# Mapping ...\nEOF\n"` — isi = laporan markdown lengkap yang baru ditampilkan di chat.
- Lalu generate `MAPPING.html` browser-ready: `wsl -d Arch bash -lc "pandoc '<path>/MAPPING.md' -o '<path>/MAPPING.html' 2>/dev/null || (echo '<html><head><meta charset=utf-8><style>body{font-family:system-ui;max-width:900px;margin:40px auto;padding:0 16px;line-height:1.6}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:8px}th{background:#f5f5f5}code{background:#f0f0f0;padding:2px 4px;border-radius:3px}pre{background:#f6f8fa;padding:12px;overflow:auto}</style></head><body><pre>' && cat '<path>/MAPPING.md' && echo '</pre></body></html>' > '<path>/MAPPING.html')"` — fallback jika `pandoc` tidak ada.
- **Auto-start http server** agar link klik langsung jalan (file:// diblokir): `wsl -d Arch bash -lc "cd '<path>' && nohup python3 -m http.server 8765 --bind 127.0.0.1 >/tmp/mapping-http.log 2>&1 & echo \$! > /tmp/mapping-http.pid; sleep 0.5; curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8765/MAPPING.html | grep -q 200 && echo 'http OK' || echo 'http fail'"` — jika `http OK`, link `http://localhost:8765/MAPPING.html` bisa diklik langsung di chat. Jika fail, fallback `explorer.exe`:
  - `wsl -d Arch bash -lc "explorer.exe \"\\\\wsl.localhost\\Arch\\$(wslpath -w '<path>')\\MAPPING.html\" 2>&1 &"` atau `wslview`.
- Infokan ke user: `MAPPING.md/.html` tersimpan di `<path>/`, toggle: `http://localhost:8765/MAPPING.html` (klik) — jika tidak bisa, `explorer.exe` atau VSCode Preview.

## Constraints
- Hanya baca & analisis — jangan ubah file recon, jangan kirim request ke target tanpa konfirmasi (mapping saja).
- Jika path mengandung banyak apex (root folder dengan banyak subfolder apex), analisis apex yang diminta saja, jangan scan semua.
- Hormati token limit: sample `head`, jangan dump ribuan baris.
