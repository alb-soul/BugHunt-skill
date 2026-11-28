---
name: hunt-oauth-oidc
description: "OAuth 2.0 / OIDC flaw hunting — redirect_uri bypass, state/CSRF, PKCE downgrade, code replay, mix-up, token audience/issuer confusion, scope escalation, account-linking takeover, and consent phishing. Use on any OAuth/OIDC login, SSO, social connect, or token endpoint."
---

# HUNT-OAUTH-OIDC — authorization code, token, dan identitas

> **Fase:** Phase 3 (flow) → Phase 4 (proof). **Gate:** jangan mencuri token
> user nyata; gunakan akun test sendiri. Jangan melakukan consent phishing ke
> orang lain.

## 0. Peta flow

1. `/authorize?client_id&redirect_uri&scope&state&nonce&code_challenge`
2. Login/consent → 302 `redirect_uri?code=...&state=...`
3. `POST /token` (code + client_id + client_secret/PKCE)
4. Access/ID token → API; refresh token.
5. OIDC: `/.well-known/openid-configuration`, JWKS, `userinfo`.

Catat: client_id publik/rahasia, redirect pattern, scope, PKCE required, state,
nonce, token audience/issuer, expiry, refresh rotation.

## 1. `redirect_uri` bypass

Uji varian (bounded, satu per satu):

```
https://app.example/callback/../evil
https://app.example/callback@evil.com
https://app.example/callback.evil.com
https://app.example/callback%2f..%2fevil
https://app.example/callback?next=https://evil
https://app.example/callback#https://evil
https://app.example:443@evil
https://evil.com/.app.example/callback
http://app.example/callback   (scheme downgrade)
https://app.example/callback%00.evil
```

Cek juga: wildcard `*.example.com`, subdomain takeover, open redirect di
`/callback` (chain), path traversal, case, trailing slash, query smuggling.

## 2. `state` / CSRF

- Hapus `state` → apakah diterima?
- `state` statis / bisa ditebak / tidak diikat ke sesi.
- Replay `state` dari sesi lain.
- Login CSRF: korban dipaksa login ke akun attacker → data masuk ke akun attacker.

## 3. PKCE

- `code_challenge` diabaikan (token exchange tanpa verifier).
- `plain` vs `S256` downgrade.
- Verifier lemah/pendek/dapat ditebak.
- Authorization code bisa ditukar tanpa PKCE meski diminta.

## 4. Code & token

- **Code replay:** tukar code 2× (harus gagal; kalau berhasil → Critical).
- **Code fixation:** code milik sesi lain.
- **Mix-up:** issuer A → token endpoint B; cek `iss`/`aud` divalidasi.
- **Audience:** access token untuk API A dipakai di API B.
- **Issuer confusion:** `iss` tidak dicek; JWKS URL dapat dikontrol.
- **Token leakage:** code/token di Referer, logs, URL, fragment, localStorage.
- **Refresh:** rotasi tidak ada, reuse detection tidak ada, token lama tetap valid.

## 5. Scope & consent

- Scope escalation: minta `admin`/`offline_access`/`openid profile email` tanpa
  consent.
- Consent skip: `prompt=none`, `max_age=0`, `login_hint` akun lain.
- Client credential di SPA/mobile (public client) → cek apakah secret dipakai.
- `response_mode=form_post` + CSRF; `response_type=token` (implicit) + fragment.

## 6. Account linking / takeover

- Link provider B ke akun A tanpa verifikasi email → takeover.
- Email unverified dari provider dipercaya → pre-account takeover.
- `sub`/`email` collision antar issuer.
- Unlink lalu link ulang tanpa re-auth.
- Social connect CSRF (state) → akun korban terhubung ke attacker.

## 7. SAML (ringkas)

- XSW (XML Signature Wrapping) — signature valid untuk assertion lain.
- `Audience`/`Recipient`/`InResponseTo` tidak divalidasi.
- Comment/namespace confusion; `AuthnRequestsSigned=false`.
- Detail: `web2-vuln-classes` §SAML, `okta-attack`, `m365-entra-attack`.

## 8. False positive / N-A

- `redirect_uri` strict match + state + PKCE + code one-time → flow sehat.
- Public client tanpa secret adalah desain, bukan bug (kecuali ada bukti).
- Scope yang memang diminta user di consent → bukan eskalasi.
- Token di URL hanya jika bocor ke pihak lain (Referer/log) → perlu bukti.

## 9. Severity

- Code replay / redirect_uri → token theft → ATO: Critical.
- Account linking takeover: Critical/High.
- Login CSRF dengan dampak data: High.
- Scope escalation terbatas: Medium.

## 10. Gate

- [ ] flow utama dipetakan (authorize → token → userinfo)
- [ ] redirect_uri ≥8 varian diuji
- [ ] state/PKCE/code replay diuji
- [ ] audience/issuer/scope dicek
- [ ] hasil di `PROBES.md` + bukti (tanpa token user nyata)

## 11. Status & routing

- **HIT:** code/token bisa dicuri atau dipakai lintas sesi/issuer, ATAU account
  linking takeover terbukti; gunakan akun test sendiri.
- **DEAD:** redirect_uri strict + state terikat sesi + PKCE + code one-time
  setelah ≥8 varian redirect/state/PKCE.
- **N-A:** public client tanpa secret adalah desain; scope yang diminta user
  memang di consent; tidak ada dampak token.
- **Routing:** `hunt-checklist` M6, `hunt-session` (rotasi/invalidasi),
  `security-arsenal` (payload OAuth), `triage-validation` sebelum lapor.
