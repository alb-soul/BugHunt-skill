# Session Injection — bawa sesi ke semua tool

Tujuan: setelah login berhasil, **setiap tool** (curl, ffuf, nuclei, sqlmap,
katana, httpx, Burp, script python) memakai sesi yang sama tanpa kerja ulang.

## 0. Format simpanan

```
<target-dir>/.private/
  accounts.json     # label -> email/password/created_at (jangan di-commit)
  A.cookies         # Netscape cookie jar (curl -c)
  A.headers         # baris "Authorization: Bearer ..." (token-based)
  B.cookies
  B.headers
```

`.gitignore` di direktori target minimal berisi:

```
.private/
poc-*
*.har
```

## 1. Login & simpan (curl)

```bash
mkdir -p .private

# cookie-based
curl -sS -c .private/A.cookies -X POST 'https://api.example.com/auth/login' \
  -H 'Content-Type: application/json' \
  -d '{"email":"attacker@example.com","password":"<from .private/accounts.json>"}'

# token-based: ambil token dari response, tulis header file
TOKEN=$(curl -sS -X POST 'https://api.example.com/auth/login' \
  -H 'Content-Type: application/json' \
  -d '{"email":"attacker@example.com","password":"<pw>"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
printf 'Authorization: Bearer %s\n' "$TOKEN" > .private/A.headers
chmod 600 .private/A.*
```

Verifikasi sesi hidup **sebelum** dipakai:

```bash
curl -sS -b .private/A.cookies https://api.example.com/api/me -w '\n%{http_code}\n'
curl -sS -H "$(cat .private/A.headers)" https://api.example.com/api/me -w '\n%{http_code}\n'
```

## 2. Pakai di tool

### curl
```bash
curl -sS -b .private/A.cookies 'https://api.example.com/api/orders/1001'
curl -sS -H "$(cat .private/A.headers)" 'https://api.example.com/api/orders/1001'
```

### ffuf
```bash
ffuf -u 'https://api.example.com/api/orders/FUZZ' -w ids.txt \
     -b "$(python3 - <<'PY'
import re
for line in open('.private/A.cookies'):
    if line.startswith('#') or not line.strip(): continue
    p=line.rstrip('\n').split('\t')
    if len(p)>=7: print(p[5]+'='+p[6], end='; ')
PY
)" -rate 20 -t 5
```
Alternatif token: `-H "Authorization: Bearer $TOKEN"`.

### nuclei
```bash
nuclei -u https://api.example.com -H "$(cat .private/A.headers)" -rate-limit 20
nuclei -u https://api.example.com -H "Cookie: <cookie-string>" -rate-limit 20
```

### sqlmap
```bash
sqlmap -u 'https://api.example.com/api/orders?id=1' \
       --cookie="$(cat .private/A.cookies.raw)" --batch --level 2 --risk 1
```

### katana / httpx
```bash
katana -u https://app.example.com -H "$(cat .private/A.headers)" -jc -d 3
httpx -u https://api.example.com -H "$(cat .private/A.headers)" -sc -title
```

### Burp
- Repeater: paste request, ganti header `Cookie`/`Authorization` per akun
  (simpan dua tab: A dan B, jangan tertukar).
- Session handling rule / match-replace untuk menyuntik token otomatis.
- "Copy as curl" untuk pindah ke script.
- Jangan pakai extension yang mengirim traffic ke host di luar scope.

## 3. Dua sesi untuk IDOR/BAC

Helper bawaan (read-only, satu host, tanpa redirect otomatis):

```bash
python3 <skill-dir>/scripts/session_probe.py \
  'https://api.example.com/api/orders/1001' \
  --session A=@.private/A.cookies \
  --session B=@.private/B.cookies
```

Output: status, length, hash, content-type, preview per sesi + verdict
`SAME`/`DIFF`. Interpretasi:

| Hasil | Arti |
|---|---|
| A 200 + data B, B 200 + data B, hash sama | resource publik / bukan IDOR |
| A 200 + data B, B 403 | kandidat IDOR (A bisa akses milik B) |
| A 200 + data A, B 200 + data B, hash beda | normal (resource masing-masing) |
| A 200 + data B, B 200 + data A | tertukar / cache / logika aneh — selidiki |
| keduanya 401/403 | sesi mati atau route butuh role lain |

**Wajib** cek field yang membedakan identitas (email, user_id, tenant_id,
nama, nomor) — bukan hanya `status` atau `length`.

## 4. Python (script probe sendiri)

```python
import json, urllib.request

def call(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, json.loads(r.read() or b"{}")

cookie = open(".private/A.cookies").read()  # gunakan parser, bukan raw jar
st, body = call("https://api.example.com/api/orders/1001",
                {"Cookie": cookie})
print(st, body.get("user_id"), body.get("email"))
```

Aturan: `timeout=30`, try/except per request, jangan print cookie ke output.

## 5. Sesi kedaluwarsa

- 401/403 tiba-tiba → login ulang memakai kredensial di `.private/accounts.json`,
  refresh cookie/header, ulangi request terakhir. **Jangan** bikin akun baru.
- Refresh token: kalau endpoint refresh ada, simpan refresh token terpisah dan
  rotasi dengan benar (jangan reuse detection yang mematikan sesi).
- Selesai sesi hunt: logout bila tersedia, hapus `.private/*.cookies` yang tidak
  diperlukan lagi.
