# Konvensi Scripting — Anti Error Terminal (WAJIB)

Berlaku untuk SEMUA script/probe yang ditulis agent selama hunt. Terbukti dari
 kondisi nyata mesin ini: **glob `*/` tidak expand dan variabel loop bash
 kosong** pada shell agent — sumber "kenapa command-nya aneh padahal
 seharusnya jalan". Ikuti bakuan ini tanpa kecuali.

## §1 Python-first (aturan inti)

1. Logika **>3 baris** (loop, parse, retry, diff, extract, perbandingan
   response) → **tulis ke file `.py`** lalu jalankan `python3 file.py`.
   DILARANG inline loop kompleks di shell.
2. Script temporer sekali-pakai: tulis ke
   `/tmp/opencode/<nama>_<yyyymmdd>.py`, jalankan, **hapus setelah sukses**.
3. Selalu `python3` (bukan `python`). Selalu ada timeout eksplisit pada
   request (`timeout=30`).
4. Output besar → potong (`head` via slice python `[ :50 ]`), jangan dump
   ribuan baris ke chat.

## §2 Pola shell yang TERBUKTI RUSAK — dilarang

| Pola rusak | Gejala | Ganti dengan |
|---|---|---|
| `for d in */; do ... done` | glob tidak expand / variabel kosong | python `os.listdir()` |
| `for d in a b c; do head $d/f; done` | `$d` kosong → `head /f` error | python loop |
| `find ... -exec` berantai | exit code tertelan, output hilang | python `os.walk` |
| Redirect ke filename aneh (`> '200,'`, `> "$var,"`) | file sampah 0-byte berserakan | cek dulu path tujuan; quote target |
| Backtick nesting / `$()` dalam string kompleks | quoting pecah | python f-string |
| `wsl -d Arch` / `wsl.exe` saat tool hanya ada di WSL | tool tidak ditemukan di shell Windows | jalankan `wsl -d <distro> -- <tool> [args]`; jangan install ulang |
| Mencampur path Windows dan Linux | path tidak ditemukan / quoting rusak | pakai path native shell aktif; dari WSL, `C:\...` = `/mnt/c/...` (atau `wslpath`) |

**Retry-on-error:** kalau sebuah command memberi output kosong/tidak wajar
(padahal file/objek diyakini ada), ULANGI lewat jalur alternatif (python /
`bash -lc` / path absolut) sebelum menyimpulkan "tidak ada". Jangan percaya
sekali gagal.

## §3 Path & quoting baku

- Shell agent = **shell harness aktif** (Linux/macOS/Windows/WSL): gunakan
  `$HOME/...` atau path native. Jalankan tool recon langsung bila ada di PATH;
  bila hanya tersedia di WSL, panggil `wsl -d <distro> -- <tool>`.
- **Selalu quote** variabel: `"$var"`, `"$file"`. Nama file yang mengandung
  spasi/koma/quote/newline → serahkan ke python `os.remove(path)`, jangan
  `rm` manual.
- Heredoc untuk script temporer multi-baris:

```bash
python3 - <<'PY'
import os
print(len(os.listdir(".")))
PY
```

## §4 Template script probe aman

Kerangka minimum untuk probe Python (copy, isi, jalankan):

```python
#!/usr/bin/env python3
"""probe singkat — <tujuan>"""
import sys, json, urllib.request, urllib.error

TIMEOUT = 30
URL = sys.argv[1] if len(sys.argv) > 1 else None
if not URL:
    sys.exit("usage: probe.py <url>")

def fetch(url, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, dict(r.headers), r.read(8192)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(8192)
    except Exception as e:
        return None, {}, str(e).encode()

code, hdrs, body = fetch(URL)
print(json.dumps({"status": code, "len": len(body),
                  "server": hdrs.get("Server")}, indent=1))
```

Aturan: argparse bila >1 argumen · try/except per request · hasil ditulis ke
file bukti (`poc-*.json`) bila jadi temuan · penanda `poc-` pada payload
write (skills/bughunt-core/methods/validation.md).

## §5 Bash — bila tetap perlu

```bash
#!/usr/bin/env bash
set -euo pipefail
# quote semua; tanpa glob loop; tanpa -exec berantai
url="https://example.com"
curl -sS -m 30 -o /tmp/resp.txt -w '%{http_code}\n' "$url"
```

Dilarang: `eval`, unquoted `$var` di path, loop >5 iterasi (→ python),
pemakaian `find -exec` untuk operasi yang bisa satu pass python.
