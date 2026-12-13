# FEATURES — peta kontrol ter-render & endpoint anonim — <target>

> Pemilik aturan: `methods/feature-map.md`. Satu baris = satu kontrol atau satu endpoint.
> **Bukan** URL hasil crawl. Isi dari DOM ter-render (lensa `rendered`) dan JS/spec
> (lensa `js`); `html-only` tidak dihitung rendered oleh gate.
>
> Harvest: `python3 feature_harvest.py --target . --html dump.html --base-url <url> --append`
>
> Kolom: `lens` rendered|js|html-only · `kind` link|button|form|input|select|textarea|upload|hidden|nav|endpoint|modal ·
> `interest` high|medium|normal|nav · `status` new|tested|nav-only|AUTH-GATED|dead · `evidence` E-<n>.
> `AUTH-GATED` = menabrak login sungguhan; catat, jangan uji, bukan alasan registrasi.

| id | host | page | lens | kind | label | target | interest | status | evidence |
|---|---|---|---|---|---|---|---|---|---|
# Contoh format (baris berawalan # tidak dihitung audit; hapus # saat menambah baris nyata):
# | FEAT-001 | app.example.com | / | rendered | link | Masuk | /login | normal | AUTH-GATED | |
# | FEAT-002 | app.example.com | / | rendered | form | Lacak pesanan | POST /track | high | new | |
# | FEAT-003 | app.example.com | / | rendered | upload | Edit foto profil | POST /api/profile/avatar | high | AUTH-GATED | |
# | FEAT-004 | app.example.com | / | js | endpoint | - | GET /api/v1/orders/{id} | high | new | |
