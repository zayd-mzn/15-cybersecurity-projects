// hash_cracker — a CLI password hash cracker (MD5 / SHA-1 / SHA-256 / SHA-512).
// Modes: dictionary, brute-force, dictionary + rules.
//
//   cargo run -- --hash <hex> --mode dict --wordlist rockyou.txt
//   cargo run -- --hash <hex> --mode brute --charset alpha --max-len 6
//   cargo run -- --hash <hex> --mode rules --wordlist rockyou.txt

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::time::Instant;

// All four crates expose their hasher through the `Digest` trait.
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

// Which hashing algorithm to crack. Copy since it's a single byte on the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl std::fmt::Display for HashAlgo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HashAlgo::Md5 => write!(f, "MD5"),
            HashAlgo::Sha1 => write!(f, "SHA-1"),
            HashAlgo::Sha256 => write!(f, "SHA-256"),
            HashAlgo::Sha512 => write!(f, "SHA-512"),
        }
    }
}

// Algorithm is inferred from the hex length.
fn detect_algo(hash_hex: &str) -> Option<HashAlgo> {
    match hash_hex.len() {
        32 => Some(HashAlgo::Md5),
        40 => Some(HashAlgo::Sha1),
        64 => Some(HashAlgo::Sha256),
        128 => Some(HashAlgo::Sha512),
        _ => None,
    }
}

// Hash `input` with the chosen algorithm, returning a lowercase hex string.
fn compute_hash(input: &str, algo: HashAlgo) -> String {
    match algo {
        HashAlgo::Md5 => hash_with::<Md5>(input),
        HashAlgo::Sha1 => hash_with::<Sha1>(input),
        HashAlgo::Sha256 => hash_with::<Sha256>(input),
        HashAlgo::Sha512 => hash_with::<Sha512>(input),
    }
}

// Generic over any `Digest` hasher so one body works for every algorithm.
fn hash_with<D: Digest>(input: &str) -> String {
    let mut hasher = D::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AttackMode {
    Dictionary,
    BruteForce,
    Rules,
}

// Parsed command-line configuration.
struct Config {
    target_hash: String,
    algo: HashAlgo,
    mode: AttackMode,
    wordlist: Option<String>, // required for dict and rules
    charset: Vec<char>,       // brute-force alphabet
    max_len: usize,           // brute-force max length
}

// Minimal hand-rolled parser (no clap) that scans for `--flag value` pairs.
fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Return the value following a given flag.
    let get = |flag: &str| -> Option<String> {
        args.windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].clone())
    };

    let target_hash = get("--hash")
        .ok_or("Missing required argument: --hash <hash_value>")?
        .to_lowercase(); // normalise so comparisons are consistent

    let algo = detect_algo(&target_hash).ok_or(format!(
        "Cannot detect hash algorithm from hash length {}. \
             Expected 32/40/64/128 hex characters.",
        target_hash.len()
    ))?;

    let mode_str = get("--mode").ok_or("Missing required argument: --mode <dict|brute|rules>")?;

    let mode = match mode_str.as_str() {
        "dict" => AttackMode::Dictionary,
        "brute" => AttackMode::BruteForce,
        "rules" => AttackMode::Rules,
        other => {
            return Err(format!(
                "Unknown mode '{}'. Use dict, brute, or rules.",
                other
            ))
        }
    };

    let wordlist = get("--wordlist");
    if (mode == AttackMode::Dictionary || mode == AttackMode::Rules) && wordlist.is_none() {
        return Err("--wordlist <path> is required for dict and rules modes.".to_string());
    }

    // Accept either a preset name or a literal character string; default alpha.
    let charset_str = get("--charset").unwrap_or_else(|| "alpha".to_string());
    let charset: Vec<char> = match charset_str.as_str() {
        "alpha" => ('a'..='z').collect(),
        "ALPHA" => ('A'..='Z').collect(),
        "alphanum" => ('a'..='z').chain('0'..='9').collect(),
        "ALPHANUM" => ('A'..='Z').chain('0'..='9').collect(),
        "digits" => ('0'..='9').collect(),
        "printable" => (33u8..=126u8).map(|b| b as char).collect(),
        custom => custom.chars().collect(),
    };

    if charset.is_empty() {
        return Err("Charset cannot be empty.".to_string());
    }

    let max_len: usize = get("--max-len")
        .unwrap_or_else(|| "6".to_string())
        .parse()
        .map_err(|_| "--max-len must be a positive integer".to_string())?;

    Ok(Config {
        target_hash,
        algo,
        mode,
        wordlist,
        charset,
        max_len,
    })
}

// Live attempt counter that overwrites its line every `interval` attempts.
struct Progress {
    count: u64,
    interval: u64,
}

impl Progress {
    fn new(interval: u64) -> Self {
        Progress { count: 0, interval }
    }

    // Call once per candidate; prints to stderr to keep stdout clean.
    fn tick(&mut self) {
        self.count += 1;
        if self.count % self.interval == 0 {
            eprint!("\r[*] Tried {:>12} candidates...", self.count); // \r overwrites in place
            let _ = io::stderr().flush();
        }
    }

    fn done(&self) {
        eprintln!(); // newline after the \r progress line
    }
}

// Dictionary attack: test each wordlist entry as-is. BufReader streams the file
// so large wordlists (rockyou.txt ~130 MB) use constant memory.
fn dictionary_attack(cfg: &Config) -> Option<String> {
    let path = cfg.wordlist.as_deref().unwrap(); // parse_args guarantees Some here

    let file = File::open(path).unwrap_or_else(|e| {
        eprintln!("Error opening wordlist '{}': {}", path, e);
        std::process::exit(1);
    });

    let reader = BufReader::new(file);
    let mut progress = Progress::new(10_000);

    for word in reader.lines().flatten() {
        // flatten skips non-UTF-8 lines
        let candidate = word.trim().to_string(); // drop trailing \n / \r\n

        progress.tick();

        if compute_hash(&candidate, cfg.algo) == cfg.target_hash {
            progress.done();
            return Some(candidate);
        }
    }

    progress.done();
    None
}

// Brute-force: try every string of length 1..=max_len over the charset.
// `indices` acts like an odometer in base charset.len().
fn brute_force_attack(cfg: &Config) -> Option<String> {
    let charset = &cfg.charset;
    let n = charset.len();
    let mut progress = Progress::new(100_000);

    let mut indices: Vec<usize> = vec![0]; // start at length 1

    loop {
        let candidate: String = indices.iter().map(|&i| charset[i]).collect();

        progress.tick();

        if compute_hash(&candidate, cfg.algo) == cfg.target_hash {
            progress.done();
            return Some(candidate);
        }

        // Increment the odometer from the rightmost position, carrying left.
        let mut pos = indices.len();
        loop {
            if pos == 0 {
                // Current length exhausted: grow by one, or stop at max_len.
                if indices.len() >= cfg.max_len {
                    progress.done();
                    return None;
                }
                indices = vec![0; indices.len() + 1];
                break;
            }
            pos -= 1;
            indices[pos] += 1;
            if indices[pos] < n {
                break; // no carry
            }
            indices[pos] = 0; // reset and carry left
        }
    }
}

// Generate common password mutations of a single word.
fn apply_rules(word: &str) -> Vec<String> {
    let mut variants: Vec<String> = Vec::new();

    variants.push(word.to_string()); // original

    // Capitalise first letter (Unicode-aware).
    let capitalised: String = {
        let mut chars = word.chars();
        match chars.next() {
            None => String::new(),
            Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        }
    };
    variants.push(capitalised);

    variants.push(word.to_uppercase());
    variants.push(word.to_lowercase());
    variants.push(word.chars().rev().collect()); // reversed

    // Append / prepend a single digit.
    for d in 0..=9u8 {
        variants.push(format!("{}{}", word, d));
    }
    for d in 0..=9u8 {
        variants.push(format!("{}{}", d, word));
    }

    // Common suffixes (years, symbols).
    for suffix in &[
        "!", "123", "1234", "12345", "!!", "2023", "2024", "2025", "2026", "#", "@",
    ] {
        variants.push(format!("{}{}", word, suffix));
    }

    // Leet-speak substitution, e.g. "password" -> "p@$$w0rd".
    let leet: String = word
        .chars()
        .map(|c| match c {
            'a' | 'A' => '@',
            'e' | 'E' => '3',
            'i' | 'I' => '1',
            'o' | 'O' => '0',
            's' | 'S' => '$',
            't' | 'T' => '7',
            'b' | 'B' => '8',
            'g' | 'G' => '9',
            'l' | 'L' => '1',
            other => other,
        })
        .collect();
    variants.push(leet.clone());

    // Capitalised leet.
    let cap_leet: String = {
        let mut chars = leet.chars();
        match chars.next() {
            None => String::new(),
            Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        }
    };
    variants.push(cap_leet);

    variants.push(format!("{}{}", word, word)); // doubled

    // Drop duplicate variants while keeping order.
    let mut seen = std::collections::HashSet::new();
    variants.retain(|v| seen.insert(v.clone()));

    variants
}

// Rules attack: for each wordlist entry, test all of its mutations.
fn rules_attack(cfg: &Config) -> Option<String> {
    let path = cfg.wordlist.as_deref().unwrap();

    let file = File::open(path).unwrap_or_else(|e| {
        eprintln!("Error opening wordlist '{}': {}", path, e);
        std::process::exit(1);
    });

    let reader = BufReader::new(file);
    let mut progress = Progress::new(10_000);

    for line in reader.lines().flatten() {
        let word = line.trim().to_string();

        for candidate in apply_rules(&word) {
            progress.tick();

            if compute_hash(&candidate, cfg.algo) == cfg.target_hash {
                progress.done();
                return Some(candidate);
            }
        }
    }

    progress.done();
    None
}

fn print_banner() {
    eprintln!(
        r#"
  _   _           _       ____                _
 | | | | __ _ ___| |__   / ___|_ __ __ _  ___| | _____ _ __
 | |_| |/ _` / __| '_ \ | |   | '__/ _` |/ __| |/ / _ \ '__|
 |  _  | (_| \__ \ | | || |___| | | (_| | (__|   <  __/ |
 |_| |_|\__,_|___/_| |_| \____|_|  \__,_|\___|_|\_\___|_|

  Supported algorithms : MD5, SHA-1, SHA-256, SHA-512 (auto-detected by length)
  Attack modes         : dict | brute | rules

  Usage:
    --hash     <hex>               Target hash to crack (required)
    --mode     <dict|brute|rules>  Attack mode (required)
    --wordlist <path>              Wordlist file path (required for dict/rules)
    --charset  <preset|chars>      Character set for brute-force (default: alpha)
                                   Presets: alpha  ALPHA  alphanum  ALPHANUM
                                            digits  printable
    --max-len  <n>                 Max password length for brute-force (default: 6)

  Examples:
    cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode dict --wordlist rockyou.txt
    cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode brute --charset alphanum --max-len 5
    cargo run -- --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mode rules --wordlist rockyou.txt
"#
    );
}

fn main() {
    // Banner and progress go to stderr; the cracked password goes to stdout.
    print_banner();

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("\n[!] Argument error: {}\n", msg);
            std::process::exit(1);
        }
    };

    // Run summary.
    eprintln!("[*] Target hash  : {}", cfg.target_hash);
    eprintln!("[*] Algorithm    : {}", cfg.algo);
    eprintln!("[*] Attack mode  : {:?}", cfg.mode);
    if let Some(ref wl) = cfg.wordlist {
        eprintln!("[*] Wordlist     : {}", wl);
    }
    if cfg.mode == AttackMode::BruteForce {
        let preview: String = cfg.charset.iter().take(6).collect();
        eprintln!(
            "[*] Charset      : {} chars  (\"{}\"…)",
            cfg.charset.len(),
            preview
        );
        eprintln!("[*] Max length   : {}", cfg.max_len);
    }
    eprintln!();

    // Monotonic clock for elapsed-time measurement.
    let start = Instant::now();

    let result = match cfg.mode {
        AttackMode::Dictionary => dictionary_attack(&cfg),
        AttackMode::BruteForce => brute_force_attack(&cfg),
        AttackMode::Rules => rules_attack(&cfg),
    };

    let elapsed = start.elapsed();

    match result {
        Some(password) => {
            println!("\n[+] PASSWORD FOUND: {}", password);
            eprintln!("[+] Time elapsed : {:.3?}", elapsed);
        }
        None => {
            eprintln!("\n[-] Password not found in this run.");
            eprintln!("[-] Time elapsed : {:.3?}", elapsed);
            eprintln!("[-] Suggestions:");
            eprintln!("    • Use a larger wordlist (e.g. rockyou.txt, SecLists)");
            eprintln!("    • Increase --max-len for brute-force");
            eprintln!("    • Try a larger charset: --charset alphanum or --charset printable");
            eprintln!("    • Try --mode rules for smart wordlist mutations");
        }
    }
}
