//! `stash-rs`: command-line interface mirroring the Go reference `stash` CLI
//! (cmd/stash/main.go) for the commands implemented so far. Same key file
//! format, `STASH_KEY`, flag syntax (Go `flag`: `-name value`, `-name=value`,
//! flags before arguments) and exit codes: 0 ok, 1 error, 2 usage, 3 damage.
use stash_rs::{hardened::{self, FileAnchor, GenerationAnchor, Policy}, 
    archive::{self, Archive, CreateOptions, Limits, OpenOptions},
    rescue::{self, RecoverOptions},
    profiles::{Codecs, Profile, ProfileParity, PruneAuth},
};
use std::{sync::Arc, 
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_PROBLEMS: u8 = 3;

struct Cmd {
    name: &'static str,
    args: &'static str,
    help: &'static str,
    min: usize,
    max: Option<usize>,
    flags: &'static [(&'static str, bool, &'static str)], // name, is_bool, help
    run: fn(&Flags, &[String]) -> Result<(), Failure>,
}

const RECOVER_FLAGS: &[(&str, bool, &str)] = &[
    ("no-manifest", true, "ignore the manifest"),
    ("generation", false, "generation id to scan (default: root.current, else the newest)"),
    ("all", true, "recover: list every version found, not only the default selection"),
    ("work-dir", false, "directory for the scan's working files, outside the archive (default: the system temp directory)"),
];

const COMMON: &[(&str, bool, &str)] = &[
    ("key-file", false, "archive key file (or $STASH_KEY, 64 hex digits)"),
    ("memory-mib", false, "working budget for archive-scale operations in MiB (default 256)"),
    ("adopt-unanchored", true, "keep manifest records written after the last anchor advance (operator decision)"),
    ("acknowledge-allocator-rollback", true, "continue after a reviewed allocator rollback (operator decision)"),
    ("anchor", false, "directory of the file Generation Anchor (HARDENED)"),
    ("policy", false, "expected security policy: standard or hardened (or $STASH_POLICY); with -anchor hardened is implied"),
];

fn commands() -> Vec<Cmd> {
    vec![
        Cmd { name: "keygen", args: "<keyfile>", help: "write a new random archive key (64 hex digits, mode 0600)", min: 1, max: Some(1), flags: &[], run: cmd_keygen },
        Cmd { name: "create", args: "<archive>", help: "create a new archive", min: 1, max: Some(1), flags: &[
            ("profile", false, "baseline, secure (needs a key) or fast; sets hash, compression and encryption"),
            ("mode", false, "frame mode: variable or fixed (default variable)"),
            ("hash", false, "sha256 (default) or blake3"),
            ("compression", false, "store (default), zstd-fast, zstd or zstd-dense"),
            ("parity", false, "none, xor or rs (default none)"),
            ("k", false, "data frames per parity group"),
            ("m", false, "parity frames per group (rs)"),
            ("blobs", false, "number of blob files (default 4)"),
            ("frame-size", false, "maximum frame size, e.g. 64K or 4M (default 4M)"),
        ], run: cmd_create },
        Cmd { name: "info", args: "<archive>", help: "show the archive parameters (no key needed)", min: 1, max: Some(1), flags: &[], run: cmd_info },
        Cmd { name: "put", args: "<archive> <file|dir|->...", help: "store files; directories are stored recursively", min: 2, max: None, flags: &[
            ("as", false, "archive path for a single file or stdin (-)"),
            ("prefix", false, "archive path prefix for stored files"),
            ("q", true, "do not list stored objects"),
        ], run: cmd_put },
        Cmd { name: "get", args: "<archive> <path>", help: "write one object to stdout or -o", min: 2, max: Some(2), flags: &[("o", false, "output file (default stdout)")], run: cmd_get },
        Cmd { name: "export", args: "<archive> <dir>", help: "write every live object (under -prefix) into a directory", min: 2, max: Some(2), flags: &[("prefix", false, "export only paths with this prefix")], run: cmd_export },
        Cmd { name: "ls", args: "<archive> [prefix]", help: "list live objects", min: 1, max: Some(2), flags: &[("l", true, "show size and version"), ("pruned", true, "list the UNRECOVERABLE paths an emergency prune gave up instead")], run: cmd_ls },
        Cmd { name: "stat", args: "<archive> <path>...", help: "show object versions", min: 2, max: None, flags: &[], run: cmd_stat },
        Cmd { name: "rm", args: "<archive> <path>...", help: "delete objects", min: 2, max: None, flags: &[], run: cmd_rm },
        Cmd { name: "verify", args: "<archive>", help: "read and check everything (exit 3 on damage)", min: 1, max: Some(1), flags: &[], run: cmd_verify },
        Cmd { name: "compact", args: "<archive>", help: "copy live data into a new generation", min: 1, max: Some(1), flags: &[
            ("keep-old", true, "keep the previous generation (stash-rs gc removes it)"),
            ("emergency-prune", false, "give up the N extents a GC-blocked compaction reported (data loss; needs -operator and -reason)"),
            ("operator", false, "operator name recorded with an emergency prune"),
            ("reason", false, "why the lost data is gone for good (recorded)"),
        ], run: cmd_compact },
        Cmd { name: "health", args: "<archive>", help: "show emergency prunes and UNRECOVERABLE data", min: 1, max: Some(1), flags: &[("v", true, "list the lost extents, versions and parity groups")], run: cmd_health },
        Cmd { name: "gc", args: "<archive>", help: "remove unused old generations", min: 1, max: Some(1), flags: &[], run: cmd_gc },
        #[cfg(feature = "fuse")]
        Cmd { name: "mount", args: "<archive> <mountpoint>", help: "mount a read-only snapshot of the archive (FUSE) until unmounted", min: 2, max: Some(2), flags: &[
            ("allow-other", true, "let other users access the mount (needs user_allow_other in /etc/fuse.conf)"),
        ], run: cmd_mount },
        Cmd { name: "reinit-alloc", args: "<archive>", help: "re-initialize missing or corrupt allocator files conservatively (SPEC §2.1.3.4)", min: 1, max: Some(1), flags: &[], run: cmd_reinit_alloc },
        Cmd { name: "enroll", args: "<archive>", help: "make an archive HARDENED with -anchor (after full verification)", min: 1, max: Some(1), flags: OPERATOR, run: cmd_enroll },
        Cmd { name: "leave-hardened", args: "<archive>", help: "make a HARDENED archive STANDARD again (with -anchor: checked against it first)", min: 1, max: Some(1), flags: OPERATOR, run: cmd_leave },
        Cmd { name: "authorize", args: "<archive>", help: "authorize a verified local generation that leads the anchor", min: 1, max: Some(1), flags: OPERATOR, run: cmd_authorize },
        Cmd { name: "recover", args: "<archive>", help: "raw recovery scan from the blob files (read-only; exit 3 on damage)", min: 1, max: Some(1), flags: RECOVER_FLAGS, run: cmd_recover },
        Cmd { name: "salvage", args: "<archive> <new-archive>", help: "recover the current versions into a new archive", min: 2, max: Some(2), flags: RECOVER_FLAGS, run: cmd_salvage },
    ]
}

enum Failure {
    Error(String),
    Usage(String),
    Problems,
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Error(e.to_string())
    }
}
fn fail<T>(s: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Error(s.into()))
}

#[derive(Default)]
struct Flags(BTreeMap<String, String>);
impl Flags {
    fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }
    fn bool(&self, k: &str) -> bool {
        self.get(k) == Some("true")
    }
}

fn usage(out: &mut dyn Write) {
    let _ = writeln!(out, "usage: stash-rs <command> [flags] <args>\n");
    for c in commands() {
        let _ = writeln!(out, "  {:<32} {}", format!("{} {}", c.name, c.args), c.help);
    }
    let _ = writeln!(out, "\nRun \"stash-rs <command> -h\" for the flags of a command.");
}

fn cmd_usage(c: &Cmd, out: &mut dyn Write) {
    let _ = writeln!(out, "usage: stash-rs {} [flags] {}\n  {}", c.name, c.args, c.help);
    let mut all: Vec<_> = c.flags.to_vec();
    if c.name != "keygen" {
        all.extend_from_slice(COMMON);
    }
    all.sort();
    for (n, b, h) in all {
        let _ = writeln!(out, "  -{n}{}\n    \t{h}", if b { "" } else { " string" });
    }
}

/// Go `flag` semantics: flags precede arguments; `--` ends flags.
fn parse(c: &Cmd, args: &[String]) -> Result<(Flags, Vec<String>), Failure> {
    let mut known: BTreeMap<&str, bool> = c.flags.iter().map(|f| (f.0, f.1)).collect();
    if c.name != "keygen" {
        known.extend(COMMON.iter().map(|f| (f.0, f.1)));
    }
    let mut flags = Flags::default();
    // Go flag.Parse over `args`: flags until "--" (consumed), "-" or a positional;
    // returns the index of the first unparsed argument
    let mut parse_flags = |args: &[String], mut i: usize| -> Result<usize, Failure> {
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                return Ok(i + 1);
            }
            if !a.starts_with('-') || a == "-" {
                break;
            }
            let body = a.strip_prefix("--").unwrap_or(&a[1..]);
            if body == "h" || body == "help" {
                return Err(Failure::Usage(String::new()));
            }
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let Some(&is_bool) = known.get(name) else {
                return Err(Failure::Usage(format!("flag provided but not defined: -{name}")));
            };
            let v = if is_bool {
                inline.unwrap_or_else(|| "true".into())
            } else if let Some(v) = inline {
                v
            } else {
                i += 1;
                args.get(i).cloned().ok_or_else(|| Failure::Usage(format!("flag needs an argument: -{name}")))?
            };
            if is_bool && v != "true" && v != "false" {
                return Err(Failure::Usage(format!("invalid boolean value {v:?} for -{name}")));
            }
            flags.0.insert(name.to_string(), v);
            i += 1;
        }
        Ok(i)
    };
    // Go parseInterspersed: flags may follow positional arguments
    let mut rest = Vec::new();
    let mut i = 0;
    loop {
        i = parse_flags(args, i)?;
        if i >= args.len() {
            break;
        }
        if args[i] == "--" {
            rest.extend_from_slice(&args[i + 1..]);
            break;
        }
        rest.push(args[i].clone());
        i += 1;
        if i < args.len() && args[i] == "--" {
            rest.extend_from_slice(&args[i + 1..]);
            break;
        }
    }
    if rest.len() < c.min || c.max.is_some_and(|m| rest.len() > m) {
        return Err(Failure::Usage(String::new()));
    }
    Ok((flags, rest))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut err = io::stderr();
    let Some(name) = args.first() else {
        usage(&mut err);
        return ExitCode::from(EXIT_USAGE);
    };
    if name == "help" || name == "-h" || name == "--help" {
        usage(&mut io::stdout());
        return ExitCode::SUCCESS;
    }
    let cmds = commands();
    let Some(c) = cmds.iter().find(|c| c.name == name) else {
        let _ = writeln!(err, "stash-rs: unknown command {name:?}");
        usage(&mut err);
        return ExitCode::from(EXIT_USAGE);
    };
    let result = parse(c, &args[1..]).and_then(|(f, rest)| {
        policy(&f)?; // a misspelt policy never runs a command
        (c.run)(&f, &rest)
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(m)) => {
            if !m.is_empty() {
                let _ = writeln!(err, "{m}");
            }
            cmd_usage(c, &mut err);
            ExitCode::from(EXIT_USAGE)
        }
        Err(Failure::Problems) => ExitCode::from(EXIT_PROBLEMS),
        Err(Failure::Error(m)) => {
            let m = explain(m);
            let _ = writeln!(err, "stash-rs {}: {m}", c.name);
            ExitCode::from(EXIT_ERROR)
        }
    }
}

// ---- helpers

/// SPEC §10.4.2: writes continue on the other blobs (SPEC_ADDON A7.3).
fn warn_sealed(sealed: &[u8]) {
    for b in sealed {
        eprintln!("warning: blob {b:02X} is SEALED (committed data beyond a damaged region, SPEC §10.4.2): writes go to the other blobs; stash-rs compact rewrites it");
    }
}

/// SPEC §10.4.1: records after the last anchor advance were never reported durable.
fn warn_unanchored((truncated, adopted): (u64, u64)) {
    if truncated > 0 {
        eprintln!("warning: dropped {truncated} manifest bytes that the generation anchor does not cover (a write that was never reported durable)");
    }
    if adopted > 0 {
        eprintln!("warning: adopted {adopted} manifest bytes that the generation anchor did not cover");
    }
}

/// Hints an operator can act on (Go `explain`).
fn explain(m: String) -> String {
    if m.starts_with("generation anchor policy mismatch") {
        return format!("{m} (pass -anchor for a HARDENED archive, none for a STANDARD one)");
    }
    if m.starts_with("allocator state below") {
        return format!("{m} (after review: -acknowledge-allocator-rollback)");
    }
    const BLOCKED: &str = "; the generation is GC-blocked (§13.8)";
    if m.ends_with(BLOCKED) {
        if let Some(n) = m.split(": ").nth(1).and_then(|t| t.split(' ').next()).and_then(|n| n.parse::<u64>().ok()) {
            return format!("{m} (salvage what you can first; if the loss is permanent, never for a resource that is only unreachable: stash-rs compact -emergency-prune {n} -operator NAME -reason TEXT)");
        }
    }
    m
}

fn read_key(f: &Flags) -> Result<Option<[u8; 32]>, Failure> {
    let s = if let Some(p) = f.get("key-file") {
        let b = fs::read(p)?;
        if b.len() == 32 {
            return Ok(Some(b.try_into().unwrap()));
        }
        String::from_utf8(b).map_err(|_| Failure::Error("invalid: a key is 32 raw bytes or 64 hex digits".into()))?
    } else {
        match std::env::var("STASH_KEY") {
            Ok(s) if !s.is_empty() => s,
            _ => return Ok(None),
        }
    };
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail("invalid: a key is 32 raw bytes or 64 hex digits");
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    Ok(Some(k))
}

/// The expected policy comes from the command line or the environment, never
/// from the archive's storage (SPEC §15A.2).
fn policy(f: &Flags) -> Result<Policy, Failure> {
    let p = f.get("policy").map(str::to_string).or_else(|| std::env::var("STASH_POLICY").ok()).unwrap_or_default();
    match p.to_ascii_lowercase().as_str() {
        "" => Ok(Policy::Auto),
        "standard" => Ok(Policy::Standard),
        "hardened" => Ok(Policy::Hardened),
        _ => fail(format!("invalid: policy {p:?} (standard or hardened)")),
    }
}
fn anchor(f: &Flags) -> Result<Option<Arc<dyn GenerationAnchor>>, Failure> {
    match f.get("anchor").filter(|d| !d.is_empty()) {
        None => Ok(None),
        Some(d) => Ok(Some(Arc::new(FileAnchor::open(Path::new(d)).map_err(|e| Failure::Error(e.to_string()))?))),
    }
}
fn options(f: &Flags) -> Result<OpenOptions, Failure> {
    Ok(OpenOptions { key: read_key(f)?, limits: limits(f)?, anchor: anchor(f)?, policy: policy(f)?, adopt_unanchored: f.bool("adopt-unanchored"), acknowledge_allocator_rollback: f.bool("acknowledge-allocator-rollback") })
}

fn limits(f: &Flags) -> Result<Limits, Failure> {
    let mut l = Limits::default();
    if let Some(m) = f.get("memory-mib") {
        let m: usize = m.parse().map_err(|_| Failure::Usage(format!("invalid value {m:?} for -memory-mib")))?;
        if m < 64 {
            return fail("invalid: -memory-mib must be at least 64");
        }
        l.budget = m << 20;
    }
    Ok(l)
}

fn open(f: &Flags, dir: &str) -> Result<Archive, Failure> {
    Ok(Archive::open_with(Path::new(dir), options(f)?)?)
}

fn size(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let units = b"KMGTPE";
    let (mut v, mut i) = (n as f64 / 1024.0, 0);
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}iB", units[i] as char)
}

fn parse_size(s: &str) -> Result<u64, Failure> {
    let up = s.to_ascii_uppercase();
    let (num, mul) = match up.chars().last() {
        Some('K') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    let n: u64 = num.parse().map_err(|_| Failure::Error(format!("invalid: size {s:?}")))?;
    n.checked_mul(mul).filter(|v| *v <= 1 << 31).ok_or_else(|| Failure::Error(format!("invalid: size {s:?}")))
}

fn int_flag(f: &Flags, k: &str) -> Result<u64, Failure> {
    f.get(k).map_or(Ok(0), |v| v.parse().map_err(|_| Failure::Usage(format!("invalid value {v:?} for -{k}"))))
}

// ---- commands

fn cmd_keygen(_: &Flags, a: &[String]) -> Result<(), Failure> {
    let mut k = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut k)?;
    let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut file = o.open(&a[0])?;
    writeln!(file, "{hex}")?;
    file.sync_all()?;
    eprintln!("wrote {}; keep a copy outside the archive: without it the encrypted content is lost", a[0]);
    Ok(())
}

fn cmd_create(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let key = read_key(f)?;
    let mut c = Codecs { hash_id: 2, codec_id: 0, encrypted: key.is_some() };
    if let Some(p) = f.get("profile") {
        if f.get("hash").is_some() || f.get("compression").is_some() {
            return fail("invalid: a profile fixes hash and compression");
        }
        c = match p {
            "baseline" => Profile::Baseline,
            "secure" => Profile::Secure,
            "fast" => Profile::Fast,
            _ => return fail(format!("invalid: profile {p:?}")),
        }
        .codecs();
        if c.encrypted != key.is_some() {
            return fail("invalid: the secure profile needs a key (stash-rs keygen, then -key-file), baseline and fast take none");
        }
    }
    match f.get("hash") {
        None | Some("sha256") => {}
        Some("blake3") => c.hash_id = 1,
        Some(h) => return fail(format!("invalid: hash {h:?}")),
    }
    match f.get("compression") {
        None | Some("store") => {}
        Some("zstd-fast") => c.codec_id = 1,
        Some("zstd") => c.codec_id = 2,
        Some("zstd-dense") => c.codec_id = 3,
        Some(x) => return fail(format!("invalid: compression {x:?}")),
    }
    let fixed = match f.get("mode").unwrap_or("variable") {
        "variable" => false,
        "fixed" => true,
        m => return fail(format!("invalid: mode {m:?}")),
    };
    let (k, m) = (int_flag(f, "k")?, int_flag(f, "m")?);
    let parity = match f.get("parity").unwrap_or("none") {
        "none" => None,
        "xor" => Some(ProfileParity { scheme: 1, k: u8::try_from(k).map_err(|_| Failure::Error("invalid: k".into()))?, m: if m == 0 { 1 } else { u8::try_from(m).map_err(|_| Failure::Error("invalid: m".into()))? } }),
        "rs" => Some(ProfileParity { scheme: 2, k: u8::try_from(k).map_err(|_| Failure::Error("invalid: k".into()))?, m: u8::try_from(m).map_err(|_| Failure::Error("invalid: m".into()))? }),
        p => return fail(format!("invalid: parity {p:?}")),
    };
    let blobs = match int_flag(f, "blobs")? {
        0 => 4,
        b => u8::try_from(b).ok().filter(|b| *b < 255).ok_or_else(|| Failure::Error("invalid: blobs must be 1..254".into()))?,
    };
    let max_frame_size = match f.get("frame-size") {
        Some(s) => parse_size(s)?,
        None => 4 << 20,
    };
    let anchor = anchor(f)?;
    match (policy(f)?, &anchor) {
        (Policy::Hardened, None) => return fail("policy HARDENED needs a generation anchor (-anchor)"),
        (Policy::Standard, Some(_)) => return fail("an anchor was given with policy STANDARD"),
        _ => {}
    }
    let (_, tolerant) = Archive::create_with(Path::new(&a[0]), CreateOptions { codecs: c, fixed, blobs, max_frame_size, parity }, key, limits(f)?, anchor)
        .map_err(|e| Failure::Error(e.to_string()))?;
    if !tolerant {
        let p = parity.unwrap();
        eprintln!("warning: {blobs} blobs cannot hold k={} m={} parity groups with at most m members per blob; losing one blob can make groups unrecoverable (SPEC §7.4)", p.k, p.m);
    }
    print_info(&a[0])
}

fn print_info(dir: &str) -> Result<(), Failure> {
    let i = archive::info(Path::new(dir))?;
    let h = &i.header;
    let mut rows: Vec<(&str, String)> = vec![
        ("archive id", i.archive_id.iter().map(|b| format!("{b:02x}")).collect()),
        ("generation", i.generation.to_string()),
    ];
    if i.generations.len() > 1 {
        rows.push(("generations on disk", format!("{:?}", i.generations).replace(',', "")));
    }
    rows.push(("frame mode", format!("{}, frames up to {}", if h.mode == 1 { "fixed" } else { "variable" }, size(h.max_frame_size()))));
    rows.push(("hash", if h.hash_id == 1 { "blake3" } else { "sha256" }.into()));
    rows.push(("compression", ["store", "zstd-fast", "zstd", "zstd-dense"][h.codec_id as usize].into()));
    rows.push(("encryption", if h.encrypted() { "AES-256-GCM" } else { "no" }.into()));
    rows.push(("blobs", h.blob_count.to_string()));
    rows.push(("parity", match h.parity_scheme {
        0 => "none".into(),
        1 => format!("xor, k={}", h.parity_k),
        _ => format!("reed-solomon, k={} m={}", h.parity_k, h.parity_m),
    }));
    rows.push(("policy", if i.hardened { "HARDENED" } else { "STANDARD" }.into()));
    let w = rows.iter().map(|r| r.0.len()).max().unwrap_or(0) + 2;
    let mut out = io::stdout().lock();
    for (k, v) in rows {
        writeln!(out, "{k:<w$}{v}")?;
    }
    Ok(())
}

fn cmd_info(_: &Flags, a: &[String]) -> Result<(), Failure> {
    print_info(&a[0])
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut es: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    es.sort_by_key(|e| e.file_name());
    for e in es {
        let t = e.file_type()?;
        if t.is_dir() {
            walk_files(&e.path(), out)?;
        } else if t.is_file() {
            out.push(e.path()); // symlinks and devices are not objects
        }
    }
    Ok(())
}

fn join(base: &str, rel: &str) -> String {
    let base = base.trim_matches('/');
    if base.is_empty() || base == "." { rel.to_string() } else { format!("{base}/{rel}") }
}

fn cmd_put(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let srcs = &a[1..];
    let as_ = f.get("as").unwrap_or("");
    let prefix = f.get("prefix").unwrap_or("");
    let quiet = f.bool("q");
    if !as_.is_empty() && srcs.len() != 1 {
        return fail("invalid: -as takes exactly one source");
    }
    let mut ar = open(f, &a[0])?.writer()?;
    warn_sealed(&ar.sealed());
    warn_unanchored(ar.unanchored());
    let (mut files, mut bytes) = (0u64, 0u64);
    // len None: a stream of unknown length (stdin), written like Go PutReader
    let store = |ar: &mut stash_rs::archive::ArchiveWriter, files: &mut u64, bytes: &mut u64, name: String, len: Option<u64>, r: &mut dyn Read| -> Result<(), Failure> {
        let mut counted = CountingReader(r, 0);
        let ver = match len {
            Some(l) => ar.put(&name, l, &mut counted),
            None => ar.put_stream(&name, &mut counted),
        }
        .map_err(|e| Failure::Error(format!("{name}: {e}")))?;
        let len = counted.1;
        *files += 1;
        *bytes += len;
        if !quiet {
            println!("{name}\tv{ver}\t{len}");
        }
        Ok(())
    };
    for src in srcs {
        if src == "-" {
            if as_.is_empty() {
                return fail("invalid: stdin needs -as <path>");
            }
            // stdin has no length: streamed extent by extent (Go PutReader)
            store(&mut ar, &mut files, &mut bytes, format!("{prefix}{as_}"), None, &mut io::stdin().lock())?;
            continue;
        }
        let p = Path::new(src);
        let md = fs::metadata(p)?;
        if !md.is_dir() {
            let name = if as_.is_empty() { p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() } else { as_.to_string() };
            let mut file = fs::File::open(p)?;
            let len = file.metadata()?.len();
            store(&mut ar, &mut files, &mut bytes, format!("{prefix}{name}"), Some(len), &mut file)?;
            continue;
        }
        let base = if as_.is_empty() {
            let clean = p.components().next_back().map(|c| c.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
            if clean == "." || clean.is_empty() { String::new() } else { clean }
        } else {
            as_.to_string()
        };
        let mut list = vec![];
        walk_files(p, &mut list)?;
        // small files are committed together in PACKED frames (SPEC §8; Go group commit)
        let mut batch: Vec<(String, Vec<u8>)> = vec![];
        let mut batch_bytes = 0usize;
        let flush = |ar: &mut stash_rs::archive::ArchiveWriter, batch: &mut Vec<(String, Vec<u8>)>, files: &mut u64, bytes: &mut u64| -> Result<(), Failure> {
            if batch.is_empty() {
                return Ok(());
            }
            let items = std::mem::take(batch);
            let lens: Vec<(String, u64)> = items.iter().map(|(n, b)| (n.clone(), b.len() as u64)).collect();
            let vers = ar.put_batch(items).map_err(|e| Failure::Error(e.to_string()))?;
            for ((name, len), ver) in lens.into_iter().zip(vers) {
                *files += 1;
                *bytes += len;
                if !quiet {
                    println!("{name}\tv{ver}\t{len}");
                }
            }
            Ok(())
        };
        for file in list {
            let rel: Vec<String> = file.strip_prefix(p).unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            let name = format!("{prefix}{}", join(&base, &rel.join("/")));
            let mut fh = fs::File::open(&file)?;
            let len = fh.metadata()?.len();
            if len > 0 && len <= ar.pack_max(&name) as u64 {
                let mut b = Vec::with_capacity(len as usize);
                fh.read_to_end(&mut b)?;
                batch_bytes += b.len();
                batch.push((name, b));
                if batch.len() >= 4096 || batch_bytes >= 8 << 20 {
                    flush(&mut ar, &mut batch, &mut files, &mut bytes)?;
                    batch_bytes = 0;
                }
                continue;
            }
            store(&mut ar, &mut files, &mut bytes, name, Some(len), &mut fh)?;
        }
        flush(&mut ar, &mut batch, &mut files, &mut bytes)?;
    }
    ar.close()?;
    eprintln!("stored {files} objects, {}", size(bytes));
    Ok(())
}

struct CountingReader<R>(R, u64);
impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(b)?;
        self.1 += n as u64;
        Ok(n)
    }
}

/// A path without a live version: UNRECOVERABLE when a committed prune gave
/// its version up (Go `UnrecoverableError`), else not found.
fn not_found(ar: &Archive, p: &str) -> Failure {
    match ar.lookup_unrecoverable(p) {
        Ok(Some(u)) => Failure::Error(u.to_string()),
        Ok(None) => Failure::Error(format!("{p}: not found")),
        Err(e) => Failure::Error(e.to_string()),
    }
}

fn cmd_get(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let mut s = ar.snapshot()?;
    let info = match s.stat(&a[1]) {
        Some(i) => i,
        None => return Err(not_found(&ar, &a[1])),
    };
    match f.get("o") {
        None | Some("-") => {
            let mut out = io::stdout().lock();
            s.read_range(&a[1], 0, info.length, &mut out)?;
            out.flush()?;
        }
        Some(o) => write_file(Path::new(o), |w| s.read_range(&a[1], 0, info.length, w))?,
    }
    Ok(())
}

/// Write through a temporary file in the target directory and rename, so a
/// failed read never leaves a partial file under the final name.
fn write_file(name: &Path, fill: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let dir = name.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut n = [0u8; 8];
    fs::File::open("/dev/urandom")?.read_exact(&mut n)?;
    let tmp = dir.join(format!(".stash-{}", n.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let r = (|| {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        fill(&mut file)?;
        file.sync_all()?;
        fs::rename(&tmp, name)
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

fn cmd_export(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let mut s = ar.snapshot()?;
    let root = PathBuf::from(&a[1]);
    fs::create_dir_all(&root)?;
    let prefix = f.get("prefix").unwrap_or("");
    let (mut n, mut failed) = (0, 0);
    // stream the listing in batches (a snapshot reads while it is walked)
    let mut after: Option<String> = None;
    loop {
    let mut batch = Vec::new();
    let start = after.clone().unwrap_or_else(|| prefix.to_string());
    s.walk_from(&start, prefix, |o| {
        if after.as_deref() == Some(o.path.as_str()) { return Ok(true); }
        batch.push(o);
        Ok(batch.len() < 4096)
    })?;
    if batch.is_empty() { break; }
    after = Some(batch.last().unwrap().path.clone());
    for o in batch {
        // canonical archive paths have no "..", "." or empty components (§6.4.5)
        let target = o.path.split('/').fold(root.clone(), |p, c| p.join(c));
        match write_file(&target, |w| s.read_range(&o.path, 0, o.length, w)) {
            Ok(()) => n += 1,
            Err(e) => {
                eprintln!("{}: {e}", o.path);
                failed += 1;
            }
        }
    }
    }
    eprintln!("exported {n} objects");
    if failed > 0 {
        return fail(format!("{failed} objects could not be read"));
    }
    Ok(())
}

fn cmd_ls(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let prefix = a.get(1).map(String::as_str).unwrap_or("");
    let mut out = io::BufWriter::new(io::stdout().lock());
    if f.bool("pruned") {
        let mut err = Ok(());
        ar.unrecoverable(|u| {
            if u.path.starts_with(prefix) {
                if let Err(e) = writeln!(out, "UNRECOVERABLE  v{}  pruned into generation {}  {}", u.file_ver, u.pruned_into, u.path) {
                    err = Err(e);
                    return false;
                }
            }
            true
        })?;
        err?;
        out.flush()?;
        return Ok(());
    }
    let s = ar.snapshot()?;
    if f.bool("l") {
        // Go text/tabwriter(minwidth 2, padding 2, AlignRight) over "size\tvN\t\tpath";
        // its columns span the whole listing, so widths come from a first pass
        let (mut ws, mut wv) = (0, 0);
        s.walk(prefix, |o| {
            ws = ws.max(o.length.to_string().len());
            wv = wv.max(o.file_ver.to_string().len() + 1);
            Ok(true)
        })?;
        s.walk(prefix, |o| {
            writeln!(out, "{:>w1$}{:>w2$}  {}", o.length, format!("v{}", o.file_ver), o.path, w1 = ws + 2, w2 = wv + 2)?;
            Ok(true)
        })?;
    } else {
        s.walk(prefix, |o| {
            writeln!(out, "{}", o.path)?;
            Ok(true)
        })?;
    }
    out.flush()?;
    Ok(())
}

fn cmd_stat(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let s = ar.snapshot()?;
    for p in &a[1..] {
        let o = match s.stat(p) {
            Some(o) => o,
            None => return Err(not_found(&ar, p)),
        };
        println!("path      {}\nversion   {}\nsize      {} ({})\nextents   {}", o.path, o.file_ver, o.length, size(o.length), s.extents(p).unwrap_or(0));
    }
    Ok(())
}

fn cmd_rm(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let mut ar = open(f, &a[0])?.writer()?;
    warn_sealed(&ar.sealed());
    warn_unanchored(ar.unanchored());
    for p in &a[1..] {
        ar.delete(p).map_err(|e| Failure::Error(format!("{p}: {e}")))?;
    }
    ar.close()?;
    Ok(())
}

fn cmd_verify(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let rep = ar.verify()?;
    let mut w = io::stdout().lock();
    if let Some(e) = &rep.open_error {
        writeln!(w, "manifest  UNREADABLE: {e}")?;
    }
    writeln!(w, "versions  {} ({} read)", rep.versions, size(rep.bytes))?;
    for b in &rep.blobs {
        let state = if let Some(e) = &b.error {
            format!("unavailable: {e}")
        } else if !b.damaged.is_empty() || b.unscanned_from.is_some() {
            format!("DAMAGED: {} regions, {} unscanned, {} resync candidates", b.damaged.len(), usize::from(b.unscanned_from.is_some()), b.candidates)
        } else {
            "ok".into()
        };
        writeln!(w, "blob {:02X}   {} frames, {state}", b.ordinal, b.frames)?;
    }
    if let Some(e) = &rep.scan_error {
        writeln!(w, "scan      FAILED: {e}")?;
    }
    let g = &rep.groups;
    if g.total > 0 {
        write!(w, "groups    {}: {} healthy, {} degraded, {} unrecoverable, {} conflicting, {} inconsistent", g.total, g.healthy, g.degraded, g.unrecoverable, g.conflicting, g.inconsistent)?;
        if g.unreferenced > 0 {
            write!(w, "; {} incomplete but not referenced (never committed or dead; compaction drops them)", g.unreferenced)?;
        }
        writeln!(w)?;
    }
    if rep.repairs.rebuilt + rep.repairs.failed > 0 {
        writeln!(w, "repairs   {} extents read through parity, {} failed", rep.repairs.rebuilt, rep.repairs.failed)?;
    }
    for (p, e) in &rep.failed {
        writeln!(w, "FAILED    {p}: {e}")?;
    }
    if rep.failed_count > rep.failed.len() as u64 {
        writeln!(w, "FAILED    {} more", rep.failed_count - rep.failed.len() as u64)?;
    }
    if let Ok((recs, foreign)) = ar.prune_records() {
        let n = recs.iter().filter(|r| r.committed).count();
        if n > 0 {
            writeln!(w, "pruned    {n} emergency prunes gave data up (stash health -v); {} paths still UNRECOVERABLE (stash ls -pruned)", ar.unrecoverable_count().unwrap_or(0))?;
        }
        for name in foreign {
            writeln!(w, "unknown   health/{name}: another implementation's health metadata (parity state checked above)")?;
        }
    }
    if !rep.ok() {
        writeln!(w, "result    PROBLEMS FOUND (stash compact repairs what parity can rebuild)")?;
        return Err(Failure::Problems);
    }
    writeln!(w, "result    OK")?;
    Ok(())
}

fn cmd_compact(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let expect = match f.get("emergency-prune") {
        None => 0,
        Some(n) => n.parse::<u64>().map_err(|_| Failure::Usage(format!("invalid value {n:?} for flag -emergency-prune")))?,
    };
    let (operator, reason) = (f.get("operator").unwrap_or(""), f.get("reason").unwrap_or(""));
    let auth = (expect != 0 || !reason.is_empty()).then(|| PruneAuth { operator: operator.into(), reason: reason.into(), expect, time: None });
    let ar = open(f, &a[0])?;
    let src_bytes = blob_bytes(Path::new(&a[0]), archive::info(Path::new(&a[0]))?.generation);
    let (staged, report, removed) = ar.compact_with(f.bool("keep-old"), auth.as_ref())?;
    let versions = staged.versions;
    println!("generation {} -> {}: {versions} versions, {} -> {}", staged.source_generation, staged.generation_id, size(src_bytes), size(blob_bytes(Path::new(&a[0]), staged.generation_id)));
    println!("frames copied {}, rebuilt {}, regrouped {}; parity recomputed {}; small objects repacked {}", staged.copied_frames, staged.rebuilt_frames, staged.rewritten_frames, staged.recomputed_parity, staged.repacked_objects);
    if let Some(p) = report {
        println!(
            "EMERGENCY PRUNE: {} extents lost, {} versions UNRECOVERABLE (removed from the live state); parity groups: {} unrecoverable ({} surviving members regrouped), {} rebuilt; record {}",
            p.lost_extents, p.lost_versions, p.unrecoverable_groups, p.regrouped_members, p.rebuilt_groups, p.record
        );
    }
    if !removed.is_empty() {
        println!("removed generations {}", gens(&removed));
    }
    Ok(())
}

/// Go `%v` of a []uint64: "[0 1 2]".
fn gens(v: &[u64]) -> String {
    format!("[{}]", v.iter().map(u64::to_string).collect::<Vec<_>>().join(" "))
}

/// Bytes of the blob files of a generation.
fn blob_bytes(dir: &Path, generation: u64) -> u64 {
    let fr = dir.join(format!("generation-{generation:016X}")).join("frames");
    fs::read_dir(fr).map(|d| d.filter_map(|e| e.ok()?.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
}

/// Go `time.RFC3339` of a recorded RFC 3339 time: whole seconds.
fn rfc3339_seconds(t: &str) -> String {
    match t.find('.') {
        Some(i) => {
            let end = t[i..].find(|c: char| c == 'Z' || c == '+' || c == '-').map_or(t.len(), |j| i + j);
            format!("{}{}", &t[..i], &t[end..])
        }
        None => t.to_string(),
    }
}

fn cmd_health(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let o = options(f)?;
    let ar = if o.key.is_none() && stash_rs::archive::info(Path::new(&a[0]))?.header.encrypted() {
        Archive::open_keyless_for_health_with(Path::new(&a[0]), o)?
    } else {
        Archive::open_with(Path::new(&a[0]), o)?
    };
    let (recs, foreign) = ar.prune_records()?;
    let mut w = io::BufWriter::new(io::stdout().lock());
    for n in &foreign {
        writeln!(w, "UNKNOWN   health/{n}: health metadata of another implementation; parity protection is unknown until stash verify")?;
    }
    let recs: Vec<_> = recs.into_iter().filter(|r| r.committed).collect();
    if recs.is_empty() {
        writeln!(w, "no emergency prunes")?;
    }
    for rc in &recs {
        let who = if rc.sealed { "(sealed: pass the key)".to_string() } else { format!("{} by {}: {}", rfc3339_seconds(&rc.time), rc.operator, rc.reason) };
        writeln!(w, "PRUNE     generation {} -> {}, {who}", rc.from, rc.to)?;
        let p = &rc.report;
        write!(w, "          {} extents lost, {} versions UNRECOVERABLE; groups {} unrecoverable ({} members regrouped), {} rebuilt", p.lost_extents, p.lost_versions, p.unrecoverable_groups, p.regrouped_members, p.rebuilt_groups)?;
        if p.superseded_versions > 0 {
            write!(w, "; {} versions SUPERSEDED (deleted or rewritten during the prune)", p.superseded_versions)?;
        }
        if !p.unavailable_blobs.is_empty() {
            write!(w, "; blobs unavailable [{}]", p.unavailable_blobs.iter().map(u8::to_string).collect::<Vec<_>>().join(" "))?;
        }
        writeln!(w)?;
        if !f.bool("v") {
            continue;
        }
        ar.prune_details(rc, |d| {
            match d.kind.as_str() {
                "object" => writeln!(w, "  object  {} v{} {}", d.path, d.file_ver, d.status),
                "extent" => writeln!(w, "  extent  {} v{} at {} (blob {:02X}, {})", d.path, d.file_ver, d.offset, d.blob, d.hash),
                "group" => writeln!(w, "  group   {} (k={} m={}, {} present) {} -> {}", d.group_id, d.k, d.m, d.present, d.status, d.dest),
                _ => Ok(()),
            }
        })?;
    }
    w.flush()?;
    Ok(())
}

fn cmd_gc(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let removed = open(f, &a[0])?.gc()?;
    println!("removed generations {}", gens(&removed));
    Ok(())
}

#[cfg(feature = "fuse")]
fn cmd_mount(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let ar = open(f, &a[0])?;
    let m = stash_rs::mount::Mount::prepare(&ar, Path::new(&a[0]))?;
    let s = &m.summary;
    if s.shadowed_count > 0 {
        eprintln!("{} objects are hidden by directories of the same name (e.g. {:?}); read them with stash-rs get", s.shadowed_count, s.shadowed[0]);
    }
    if s.unrecoverable > 0 {
        eprintln!("{} paths are UNRECOVERABLE (stash-rs ls -pruned): listed, but reading them fails with EIO", s.unrecoverable);
    }
    eprintln!("mounted {} on {} (read-only snapshot of generation {}; mount again to see later commits); Ctrl-C or umount ends it", a[0], a[1], s.generation);
    m.run(Path::new(&a[1]), &stash_rs::mount::MountOptions { allow_other: f.bool("allow-other") })?;
    Ok(())
}

fn cmd_reinit_alloc(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let lines = open(f, &a[0])?.reinit_allocators()?;
    if lines.is_empty() {
        println!("every allocator is valid; nothing to do");
    }
    for l in lines {
        println!("{l}");
    }
    Ok(())
}

// ---- security policy

const OPERATOR: &[(&str, bool, &str)] = &[("operator", false, "operator name recorded with the action (required)")];
fn operator(f: &Flags) -> Result<&str, Failure> {
    f.get("operator").filter(|o| !o.trim().is_empty()).map_or_else(|| fail("-operator is required"), Ok)
}
fn need_anchor(f: &Flags) -> Result<Arc<dyn GenerationAnchor>, Failure> {
    anchor(f)?.map_or_else(|| fail("-anchor is required"), Ok)
}

fn cmd_enroll(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let (op, anchor) = (operator(f)?, need_anchor(f)?);
    let r = archive::enroll(Path::new(&a[0]), read_key(f)?, limits(f)?, anchor.as_ref(), op)?;
    eprintln!("{r}");
    if let archive::PolicyChange::Enrolled { state, .. } = &r.action {
        println!("HARDENED: anchored generation {}, manifest length {}", state.generation_id, state.manifest_length);
    }
    Ok(())
}

fn cmd_leave(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let op = operator(f)?;
    if f.get("anchor").is_none() {
        eprintln!("warning: leaving without -anchor: the archive is not checked for a rollback");
    }
    // without the anchor no key is needed either
    let o = if f.get("anchor").is_some() { options(f)? } else { OpenOptions::default() };
    eprintln!("{}", archive::leave_hardened(Path::new(&a[0]), o, op)?);
    println!("STANDARD: the archive no longer needs its anchor");
    Ok(())
}

fn cmd_authorize(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let (op, anchor) = (operator(f)?, need_anchor(f)?);
    eprintln!("{}", archive::authorize_transition(Path::new(&a[0]), read_key(f)?, limits(f)?, anchor.as_ref(), op)?);
    println!("anchor advanced to the verified local state");
    Ok(())
}

// ---- recover / salvage

fn scan(f: &Flags, dir: &str) -> Result<rescue::Recovery, Failure> {
    let generation = match f.get("generation") {
        None => None,
        Some(g) => Some(if let Some(h) = g.strip_prefix("0x").or_else(|| g.strip_prefix("0X")) { u64::from_str_radix(h, 16) } else { g.parse() }
            .map_err(|_| Failure::Error(format!("invalid: generation {g:?}")))?),
    };
    let anchored = match anchor(f)? {
        Some(p) => Some(hardened::anchored_generation(Path::new(dir), p.as_ref())?),
        None => None,
    };
    let o = RecoverOptions { key: read_key(f)?, anchored, generation, no_manifest: f.bool("no-manifest"), work_dir: f.get("work-dir").map(PathBuf::from) };
    Ok(rescue::recover(Path::new(dir), &o, limits(f)?)?)
}

/// Go text/tabwriter(minwidth 2, tabwidth 8, padding 2, flags 0): left-aligned
/// cells padded to the column width plus 2; the last cell of a line is not padded.
fn tab_block(out: &mut dyn Write, rows: &[Vec<String>]) -> io::Result<()> {
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    let mut w = vec![0usize; cols];
    for r in rows {
        for (i, c) in r.iter().enumerate().take(r.len().saturating_sub(1)) {
            w[i] = w[i].max(c.chars().count() + 2).max(2);
        }
    }
    for r in rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            if i + 1 < r.len() {
                line.push_str(&format!("{c:<width$}", width = w[i]));
            } else {
                line.push_str(c);
            }
        }
        writeln!(out, "{line}")?;
    }
    Ok(())
}

fn cmd_recover(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let rc = scan(f, &a[0])?;
    let mut w = io::stdout().lock();
    let hard = hardened::is_hardened(Path::new(&a[0]))?;
    let auth = if rc.authoritative && hard { "generation anchor" } else if hard && f.get("anchor").is_some() { "NOT the anchored generation" } else if hard { "HARDENED archive, not checked against the generation anchor (pass -anchor)" } else if rc.authoritative { "root.current" } else { "newest on disk (root.current unusable)" };
    writeln!(w, "generation {} ({auth})", rc.generation)?;
    if rc.keyless {
        writeln!(w, "manifest   not read: encrypted archive scanned without the key (structure only)")?;
    } else if rc.manifest.loaded {
        writeln!(w, "manifest   loaded, {} records", rc.manifest.records)?;
    } else if f.bool("no-manifest") {
        writeln!(w, "manifest   ignored")?;
    } else {
        writeln!(w, "manifest   damaged after {} records: {}", rc.manifest.records, rc.manifest.error.as_deref().unwrap_or("?"))?;
    }
    let mut damaged = false;
    for b in &rc.blobs {
        let state = if let Some(e) = &b.error {
            damaged = true;
            format!("unavailable: {e}")
        } else if b.damaged_regions > 0 {
            damaged = true;
            format!("{} damaged regions ({}), {} resync candidates", b.damaged_regions, size(b.damaged_bytes), b.candidates)
        } else {
            "ok".into()
        };
        writeln!(w, "blob {:02X}    {} frames, {state}", b.ordinal, b.frames)?;
    }
    let g = &rc.groups;
    if g.total > 0 {
        writeln!(w, "groups     {}: {} intact, {} degraded, {} unrecoverable; {} frames rebuilt", g.total, g.intact, g.degraded, g.unrecoverable, g.rebuilt_frames)?;
        damaged |= g.degraded + g.unrecoverable > 0;
    }
    writeln!(w)?;
    let mut rows: Vec<Vec<String>> = vec![vec!["VERSION".into(), "SIZE".into(), "STATE".into(), "PATH".into()]];
    let mut listed = 0usize;
    let mut row = |v: rescue::Version| -> io::Result<bool> {
        listed += 1;
        let mut st = vec![];
        if v.complete {
            st.push("complete".to_string());
        } else {
            st.push(format!("{} gaps", v.gaps.len()));
            damaged = true;
        }
        st.push(if v.current { "current" } else if v.committed { "committed" } else { "not known committed" }.into());
        if v.unverified {
            st.push("unverified".into());
        }
        if v.conflict {
            st.push("CONFLICT".into());
        }
        let name = if v.opaque { format!("<object {}>", v.object_id.iter().map(|b| format!("{b:02x}")).collect::<String>()) } else { v.path.clone() };
        let n = if v.length_known { v.length } else { v.end };
        rows.push(vec![format!("v{}", v.file_ver), n.to_string(), st.join(", "), name]);
        if listed % 4096 == 0 {
            tab_block(&mut w, &rows)?; // the listing streams in blocks like Go's tabwriter flushes
            rows.clear();
        }
        Ok(true)
    };
    if f.bool("all") || rc.keyless { rc.for_each(&mut row)?; } else { rc.for_each_default(&mut row)?; }
    tab_block(&mut w, &rows)?;
    writeln!(w, "{listed} of {} versions listed", rc.n_versions())?;
    if rc.opaque_packed > 0 {
        writeln!(w, "{} PACKED frames hold small objects that stay unknown without the key", rc.opaque_packed)?;
    }
    if damaged {
        let _ = writeln!(io::stderr(), "stash-rs recover: damage found (stash-rs salvage copies what was recovered into a new archive)");
        return Err(Failure::Problems);
    }
    Ok(())
}

fn cmd_salvage(f: &Flags, a: &[String]) -> Result<(), Failure> {
    let rc = scan(f, &a[0])?;
    let res = rc.salvage_default(Path::new(&a[1]), limits(f)?)?;
    if hardened::is_hardened(Path::new(&a[0]))? {
        eprintln!("warning: {} is a STANDARD archive: it has no generation anchor", a[1]);
    }
    println!("salvaged {} versions, {}, into {}", res.written, size(res.bytes), a[1]);
    for (p, e) in &res.failed {
        println!("FAILED {p}: {e}");
    }
    if !res.failed.is_empty() {
        let _ = writeln!(io::stderr(), "stash-rs salvage: {} versions could not be salvaged", res.failed.len());
        return Err(Failure::Problems);
    }
    Ok(())
}
