# hunt-core — DIPINDAH ke kernel + methods (stub v2.0.0)

> Stub 1 versi untuk pointer lama (`hunt_init.py`, ledger target lama). Jangan menambah
> aturan di sini. Pemilik baru:

| Bagian lama | Pemilik baru |
|---|---|
| §0A legal & scope, §0B mode | `../contract.md` (kernel) |
| §0B-2 ACCESS MODE, §0B-3 UNAUTH-first/registrasi | `methods/access.md` |
| §0C auto-pivot, §0D aturan STOP, §0D-2 open-set | `methods/closeout.md` |
| §0E/§0E-2/§0E-3/§0E-4 ingest, sweep, konvergensi, blokir | `methods/surface.md` |
| §0F Radar, §0F-G baseline, §0F-G2 pemetaan route | `methods/radar.md`, `methods/surface.md` |
| §0G routing | `methods/routing.md` |
| §0H severity, skip-list, write-guard | `methods/validation.md`, `methods/radar.md`, `../contract.md` |
| §0I overlay, §0I-2 401/403, §0I-3…7 | `methods/restricted-bypass.md`, `methods/validation.md`, `methods/closeout.md`, `methods/radar.md` |
| §0J app-layer DoS | `methods/input-and-dos.md` |
| §0K source/SAST | `methods/source-sast.md` |
| §0L flow abuse/BTF | `methods/flow-abuse.md` |
| §1/§1B/§1D tool, fuzzing, scripting | `resources/environment.md` (+ `resources/scripting-conventions.md`) |
| §1C email bridge / akun | `methods/access.md` (+ `resources/email-bridge.md`) |
| §2/§3/§4 alur, constraints, format temuan | `../contract.md`, `methods/validation.md` |
| §0M ARTEX | `resources/artex-method.md` |
