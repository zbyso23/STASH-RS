# STASH-RS

## CRITICAL

- **VŽDY commituj a pushuj rovnou do `master`, automaticky a BEZ OTÁZEK.** Neptej se, jestli pushnout, ani jestli pokračovat dalším krokem plánu.
- **ŽÁDNÉ větve** a žádné pull requesty.

## Práce

- Otevřené úkoly: `TODO.md`. Průběh a důkazy: `docs/ROADMAP_S2.md`.
- Nejdřív padající test, potom oprava. Před pushem spusť testy:
  - `cargo test --offline --locked --release --features crypto-system,zstd-system`
  - `cargo test --offline --locked --release --no-default-features`
- Normativní je SPEC.md (v Go repu `zbyso23/STASH`) a zdejší `SPEC_ADDON.md`; Go slouží k porovnání.
