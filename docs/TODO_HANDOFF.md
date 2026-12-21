> **UZAVŘENO 2026-12-21, pouze historie.** Zaškrtávací pole níže zachycují stav
> z 2026-12-04 a dále se neaktualizují. Aktuální otevřené úkoly jsou v
> [`TODO.md`](../TODO.md), průběh prací v [`ROADMAP_S2.md`](ROADMAP_S2.md).
>
> Kam se úkoly přesunuly: §2 → S2.0 (hotovo); §3 → P5, P5b (hotovo);
> §4 → P2, P5, P7 (hotovo); §5 HARDENED → **otevřené**, fáze 3;
> §6 → P2, P7, P8 (hotovo, zbytek §17 ve fázi 4); §7 → S2.1–S2.3 a P2–P7,
> neauditované zbytky ve fázích 4–6; §8 → S2.4, P5, P6 (hotovo),
> benchmark a release audit ve fázích 5–6.

# STASH-RS — předávací TODO a akceptační brány

## 0. Stav předání

SHA-256 vstupního ZIPu: `a5295aa6850e7dbb5a88d972a35b4cbba10a407ec29d6ada7daa0c95c7d2628e`.

- Základ: `STASH-RS_RS7FG_ANCHOR_checkpoint_20261204230451.zip`, 463 souborů. Všechny soubory porovnány bajtově s `/tmp/stashwork/stash-rs` mimo `target/`; žádný rozdíl ani další soubor. Tento handoff nemění produkční kód ani testy.
- R11, wire `0x0006`, Rust 2021, Rust 1.100.1 v předchozí laboratoři. Bez registry závislostí; lokální SHA-NI, libzstd a OpenSSL backendy. `#![forbid(unsafe_code)]` v jádře. Referenční Go projekt je nezměněný.
- RS.7A–C a offline Switch fungují v otestovaném rozsahu. Online Sweep existuje, ale při změně zdroje provede úplný nový Sweep pod zámkem. GC je konzervativní. HARDENED je pouze externí anchor a explicitní ukotvené read-only API, nikoli produkční HARDENED writer.
- Poslední cílená matice RS.7: 28/28 full debug, 28/28 full release, 19/19 scalar debug, 19/19 scalar release (94 spuštění). Viz `reports/rs7fg-*.log`. Celý aktuální projekt znovu netestován. Nové testy v tomto předání nespouštěny.
- Poslední úplná úspěšná matice před FIX.B–F: 143/143 full debug/release, 102/102 scalar debug/release (FIX.GHI). FIX.B–F full debug 156 PASS; full release FAIL viz níže. Starší dokumenty zachovány jako historie, nikoli autoritativní aktuální status.
- Priorita: P0 = bezpečnost/integrita nebo zásadní blokátor; P1 = funkční konformance; P2 = následné rozšíření/optimalizace. RS.8 nezahajovat před uzavřením RS.7 nebo explicitním schválením výjimky.

## 1. Pravidla práce (závazné)

- Striktní TDD: reprodukovat RED, opravit GREEN, refactor, cílená a plná regrese. Uvést, zda RED je kompilační nebo runtime. Neměnit očekávání původních testů bez výslovného souhlasu; neodstraňovat testy, Go referenci ani historické logy.
- Před destruktivní operací prokázat identitu, úplnost a durabilitu. Nezaměnit checksum, autentizaci, freshness a úplnost objektu. Neoznačovat časový limit za PASS.
- Žádné nové registry závislosti ani unsafe v jádře. Změnu wire nebo závislostí samostatně schválit. Neprovádět nevyžádané optimalizace.
- Po každém GREEN checkpointu vydat kompletní ZIP (nikoli jen patch), včetně testů a logů, s časovým postfixem YYYYMMDDHHMMSS. Nespoléhat na zachování /tmp.
- Při RESUME vypsat roadmapu, skutečný stav, otevřené problémy a řešená úskalí. Nepřepisovat historické audity; přidat nový stav.

## 2. P0 — regresní blokátor a výchozí baseline

- [ ] Reprodukovat `root_torn_tail_ignored_then_durably_trimmed_but_complete_corruption_refused` v `tests/rs6u_crash.rs`. `reports/fixbf-full-release.log` dokládá FAIL na `!now.windows(3).any(|x| x == b"999")`. Podezření: náhodný hash/ciphertext může obsahovat 999; příčina dosud neprokázaná. Zaznamenat seed/obsah a místo výskytu, ověřit přesnou hranici torn tail. Pokud je test vadný, před změnou původního očekávání vyžádat schválení; přidat nezávislý strukturální regresní test. Nepotlačovat selhání.
- [ ] Spustit celou čtyřkonfigurační matici na nezměněném vstupu; uložit raw logy, exit codes, počty, toolchain. Po každé etapě zopakovat relevantní testy, na závěr celou matici.

## 3. RS.7D — dokončit online compaction (P0)

Zdroj: R11 §13.4–13.6, §13.7.1, §15.7. `src/sweep.rs` (`online`, `copy_frames`, `publish`, `reserve`), `src/baseline.rs`, `src/profiles.rs`, `tests/rs7_switch.rs`, `tests/rs7_gc.rs`, `docs/RS7D_SWITCH.md`, `docs/RS7DE_ONLINE_GC.md`.

- [ ] D.3a: zachytit identitu zdrojového rootu, globální Mark high-water seq, stabilní manifestový prefix a snapshot mapu path/version/extent. Udržet reader/compactor pins a bezpečné handoff zámků.
- [ ] D.3b: pod finálním writer gate načíst a ověřit pouze post-Mark delta, globální pořadí a linked manifesty; replay transakce BEGIN/EXTENT/COMMIT/ABORT; aplikovat net effect ADD/DEL po cestách (včetně opětovného přidání, více superseded verzí a prázdných objektů). Nedokončené transakce nesmějí být viditelné. Delta není nový wire formát.
- [ ] D.3c: přírůstkově přenést jen potřebné nové rámce a jejich sourozence; aktualizovat fyzické indexy a cílový manifest; zachovat původní Sweep data. Nepublikovat zastaralý plán. Nahradit dnešní full rebuild fallback skutečným merge, případně bezpečně abortovat při překročení limitu místo neomezeného Freeze.
- [ ] D.3d: audit kolizí group_id a frame ordinalů; post-Mark skupiny s ID >= výchozí hodnotě cílového group alokátoru nesmějí být kopírovány se stejným ID. Regroup živých členů, nové ID, nový frame ordinal, kompletní parity, stejná quanta a požadovaný multi-blob spread. SECURE regrouping vyžaduje DEK a čerstvě durabilně rezervované nonce; prostá relokace naopak zachovává ciphertext/nonce/tag. Viz §13.7.1.
- [ ] D.3e: rezervace cílových manifest seq, frame ordinalů a group ID před použitím, kontrola namespace/overflow/rollback; spálené ID nikdy nerecyklovat. HARDENED varianta navazuje na F.3.
- [ ] D.3f: nezávisle načíst a ověřit cílové manifesty, všechny živé extenty, PACKED metadata, indexy, allocator high-water a kompletní parity codewords před fsync a Switch; žádný writer nesmí po Switch commitnout do staré generace.
- [ ] D.3g: měřit Freeze (čas, počet kopírovaných bajtů, delta records) vs velikost archivu/delta. Definovat rozpočet s uživatelem, žádný vymyšlený pevný časový SLA. Test pro nulovou/malou/velkou deltu, změnu během copy, souběžný Switch, všechny profily, parity, linked, PACKED, více blobů, crash v každé hranici, neúspěšnou rezervaci, starého readera. Dokázat, že nedochází k opakovanému kopírování celého základu při malé deltě.
- [ ] D.4: BASELINE parity DEL (stará API mají omezení), arbitrary cross-blob relocation s kolizemi pouze pokud bezpečně řešitelné; audit compatibility a explicitně dokumentovat unsupported rozsah.

## 4. RS.7E — GC, retirement a Emergency Pruning (P0/P1)

Zdroj R11 §13.1.1, §13.8–13.9; `sweep.rs::collect`, `leases.rs`, `tests/rs7_gc.rs`.

- [ ] E.3: durabilní evidence retirement, obnovit přerušené `retired-*` (včetně částečně smazaných stromů), bezpečný cleanup nepublikovaných stage a root temp souborů. Ověřit root, anchor, původ a leases; nikdy neodstranit aktivní/budoucí/neidentifikovanou generaci jen podle názvu. ID nepoužít znovu.
- [ ] E.4: zachovat důkaz DEL/nahrazení verze přes opakované flattening compaction; dnešní GC může legitimní odstranění blokovat při ztrátě historie. Zvolit durabilní důkaz bez svévolné změny wire; bezpečnost před úsporou místa.
- [ ] E.5: explicitní enumerace/policy GC, report kandidátů, dry-run, stav GC-blocked s konkrétním chybějícím extentem; odlišit dočasnou nedostupnost. Cross-process pins, konkurence compactoru a GC, stale lock, permissions, symlink/rename, Go lock interop a síťové FS (nepodporované backendy jasně odmítnout).
- [ ] E.6: Emergency Pruning jen na explicitní autorizaci operátora. Parity Impact Analysis každé dotčené skupiny: HEALTHY/DEGRADED/UNRECOVERABLE. Před mazáním durabilní event EMERGENCY_PRUNE (generace, bloby/rámce, důvod, čas), stav objektů, změněné skupiny, plán rebuild nebo UNPROTECTED/DEGRADED. UNRECOVERABLE lookup nesmí být NOT_FOUND; explicitní DEL trvale potvrzuje ztrátu. Cizí neznámé health metadata nesmí tvrdit původní ochranu. Test odmítnutí bez autorizace a při dočasné nedostupnosti, crash/retry v každé hranici.

## 5. RS.7F — skutečný HARDENED (P0)

Zdroj R11 §2.1.3.5, §10.4.1, §13.6.1, §15A.2, §16.7, §17.11. `src/hardened.rs`, `src/core.rs`, `src/profiles.rs`, `src/sweep.rs`, `tests/rs7_anchor.rs`, `docs/RS7FG_ANCHOR.md`.

- [ ] F.3a: integrovaná creation/enrollment s explicitním trusted archive_id, úplným ověřením a autorizační politikou. FileAnchor musí být v nezávislé důvěryhodné rollback doméně; `capture` není automatické enrollment ani důkaz integrity.
- [ ] F.3b: integrovat monotónní CAS rezervací před použitím každého šifrovacího nonce (generation, manifest, blob; audit všech ostatních identifikátorů). Provider fail-closed, závody mezi writery, CAS failure/retry, durable success/unknown outcome, vyčerpání rozsahů. Žádné šifrování před potvrzením anchoru. Prověřit přechod per-generation rezervací.
- [ ] F.3c: commit anchoring pro ADD/DEL i transakční COMMIT, linked manifesty, parity. Data/index/manifest durable před CAS potvrzujícím přesný prefix; úspěch operace až po durable anchor success. Ověřit ukotvený prefix a řízené ignorování/adopci/truncation neukotveného tailu. Nespoléhat na lokální marker.
- [ ] F.4: anchored Switch přesně v pořadí §13.6.1: kompletní verified durable destination → exact root bytes/prefix digest → CAS anchor → durable success → atomic root rename → fsync dir. Crash po CAS před rename: nalézt a ověřit anchored generaci a obnovit root. Pokud chybí/je poškozená, bezpečnostní incident; nikdy fallback na starší. Vyšší lokální root bez trusted transition fail closed.
- [ ] F.5: HARDENED GC a vynucení politiky ve všech veřejných/legacy entry points (read, append, DEL, repair, compaction, GC, CLI/FUSE). Chybějící provider nesmí způsobit downgrade na STANDARD. Prověřit anchor/root TOCTOU a souběžné providery; nezávislý audit FileAnchor trusted-path předpokladů. Test skutečného návratu celého namespace, prefixu a rezervací bez pozorovatelných rámců, výpadku provideru a přerušených operací.

## 6. RS.7G — repair compaction, crash lab, konformance (P0/P1)

- [ ] G.2: repair compaction při chybějících/poškozených rámcích s využitím verified staged recovery (`recovery.rs`, `profile_recovery.rs`). Ověřit hash/AEAD, metadata a všechny sourozence, při nedostatečném důkazu GC-blocked. Neopravovat committed rámce in-place. Parity regrouping i mimo delta merge, včetně řídkých skupin, PACKED, multi-blob. Bez klíče pouze povolené opaque whole-group copy, nikoli nové šifrování.
- [ ] G.3: filesystem fault model pro ztrátu neflushnutých zápisů, torn page, rename bez directory fsync, částečné indexy, ztrátu blobu, ENOSPC, EIO, procesní kill, opakovaný restart, failpoints u reservation/commit/anchor/switch/retire. Dnešní návratové callback chyby nejsou důkaz power-loss. Ověřit i na reálném testovacím úložišti, ne produkčních archivech.
- [ ] G.4: úplný audit R11 §19 checklist a §17 testovací požadavky, aktualizovat zastaralé `README.md` a `docs/SPEC_COVERAGE.md`. Závěrečná čtyřkonfigurační matice, Go cross-archive a nezávislá bezpečnostní kontrola. Žádné tvrzení o plné konformitě bez důkazů.

## 7. Neuzavřený dluh RS.0–6 / FIX.A–I

| ID | Zbývající úkol a akceptace |
|---|---|
| WIRE-001 / FIX.B | Opt-in Go-compatible validator prošel 33 590 případů; strict NFC zůstává defaultní. Získat přesné x/text v0.20.0 (nyní toolchain v0.32.0 Unicode 15.0), zopakovat oracle, rozhodnout explicitní policy rozdílů na všech IO cestách. Nepřepisovat cesty. |
| RECOVERY-001 | Původní golden prázdný DATA s offsetem 4096 je neplatný podle předchozího auditu. Zachovat negativní test a odlišit byte restoration od validované recovery; případné upřesnění s autorem reference. |
| FIX.C | Konzervativní explicitní torn-tail repair existuje. Doplnit SEALED redirect pro nejednoznačné poškození podle §10.4.2, nepřepisovat historické rámce/allocator. Crash lab. |
| FIX.D/E | BASELINE fresh streaming parity API, automatické multi-PACKED parity skupiny; FAST/SECURE automatické multi-PACKED parity a PACKED append (aktuálně explicitní krátká skupina a DATA append). Ověřit automatické dávkování a graph mutation bez porušení kontraktu starých API. |
| FIX.F | Go interoperabilita zámků, bezpečné otevírání na podporovaných FS, read-only archivy (dnešní lease lockfile vyžaduje writable tree), FUSE file/directory kolize. |
| FIX.G | ResourceLimits/BaselineIo/ProfileIo jsou kooperativní, ne RSS limit. Audit všech legacy API, metadata/replay/index/RS matrix, native allocations, returned buffers, staging a scratch quotas; zdokumentovat přesnou účtovanou hranici, odmítnout před alokací. Fresh BASELINE parity wrapper s max_records, společné budget testy. |
| FIX.H | FAST/SECURE provenance-aware export, manifest-backed úplnost a commit/current proof, autentizace sidecaru, bezpečná práce s dočasným výstupem a incomplete export cleanup; COMPLETE znamená dokončené I/O, nikoli úplný objekt. Neznámá úplnost nesmí být vydávána za potvrzenou. |
| FIX.I | Filesystem race/symlink audit, DEK/HMAC/HKDF/plaintext lifecycle (best effort wipe není záruka pro kopie, stack, registers, swap), nezávislý crypto/security audit. Zvážit key provider/KEK rotaci a explicitní DEK rewrite podle §15.9, ne jako tichou změnu compaction. |
| Interop | Plný originální Go archivátor dosud blokován chybějícími moduly; dodat vendor/cache s přesnými verzemi go.mod/go.sum. Test Go→Rust i Rust→Go ve všech profilech, linked, transakce, parity, compaction, HARDENED/lock policy; izolovaný oracle není full interop. |
| Performance (P2) | Nové srovnatelné end-to-end benche až po konformitě; BLAKE3 SIMD jen po schválení, porovnávat stejné bezpečnostní kontroly a data. ECO/low-end RAM a CPU měření. |

## 8. RS.8 — plánované, nikoli implementované dokončení produktu

- [ ] CLI podle R11 §18.1 a originálního Go rozhraní: create, list/stat, extract/range, append, DEL, verify, recovery, compact, GC/plan, health, anchor konfigurace. Explicitní bezpečnostní policy, key provider, geometry/hash/codec/parity; jasné exit codes, dry-run destruktivních operací. Přesný povrch ověřit v `cmd/` reference, nejde o závazný seznam příkazů.
- [ ] Read-only FUSE podle §18.2: pin jedné ověřené generace po celou dobu mountu, EROFS pro každou mutaci, pouze veřejné API, žádný zápis do archivu kvůli indexu; ošetřit konflikty file/directory a UNRECOVERABLE vs ENOENT. Integrace s HARDENED a lease/GC.
- [ ] Benchmark a release audit: realistické datasety, komprese, latence, memory/scratch, parity recovery, freeze, GC; reprodukovatelné reporty. Offline build, platform matrix a bezpečný uživatelský návod, omezení a licence systémových backendů.

## 9. Spuštění a orientace

```sh
cd stash-rs
rustc --version
cargo --version
bash tools/rs6-regression.sh
# samostatné cílené ověření RS.7
cargo test --offline -j 1 --features crypto-system,zstd-system --test rs7_mark --test rs7_sweep --test rs7_switch --test rs7_gc --test rs7_anchor
cargo test --offline -j 1 --no-default-features --test rs7_mark --test rs7_sweep --test rs7_switch --test rs7_gc --test rs7_anchor
bash tools/verify-wire.sh ../reference/STASH-master.zip
```

Skript `rs6-regression.sh` zastaví při první chybě; pro audit spustit případně každou konfiguraci samostatně a zaznamenat exit status. Release nepřepínat na slabší optimalizaci. Systémové backendy vyžadují odpovídající libcrypto/libzstd. Offline toolchain archivy nejsou součástí tohoto ZIPu (velké); jsou samostatné původní vstupy `rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz`, `go1.26.11.linux-amd64.tar.gz`.

Nejdůležitější zdrojové soubory: `sweep.rs` (compaction/switch/GC), `baseline.rs` (replay, Mark, VFS), `profiles.rs` (FAST/SECURE), `hardened.rs` (anchor), `leases.rs` (locks), `core.rs` (BASELINE writer), `resources.rs` (kvóty), `recovery.rs` a `profile_recovery.rs` (recovery), `secure.rs`, `crypto.rs`, `parity.rs`. Historie: `docs/ROADMAP.md`, `RS7DE_ONLINE_GC.md`, `RS7FG_ANCHOR.md`, `FIX_BF_AUDIT.md`, `FIX_GHI_AUDIT.md`, `RS0_6_GAP_AUDIT.md`, `RS6_FINAL_AUDIT.md`.

**První navazující práce:** reprodukce release FAIL, RS.7D.3 přírůstkový delta merge a parity regrouping; potom E.3–E.6, F.3–F.5, G.2–G.4. HARDENED předčasně neoznačovat za produkční. RS.8 čeká.
