use bs58::encode as b58encode;
use crossbeam_channel::{bounded, Receiver};
use k256::{ecdsa::SigningKey, EncodedPoint, SecretKey};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::fs::{create_dir_all, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

const BASE58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Debug, Clone, Default)]
pub struct VanityConfig {
    pub prefix: Option<String>,
    pub contains: Option<String>,
    pub suffix: Option<String>,
    pub repeat_min: Option<usize>,
    pub repeats: HashMap<char, usize>,
    pub sequence_len: Option<usize>,
    pub descending: bool,
    pub threads: Option<usize>,
    pub output_dir: PathBuf,
    pub no_priv: bool,
    pub rotate_lines: Option<usize>,
    pub logic_all: bool,
    pub prefix_digits: Option<usize>,
    pub suffix_digits: Option<usize>,
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub generated: u64,
    pub matched_prefix: u64,
    pub matched_contains: u64,
    pub matched_suffix: u64,
    pub matched_leopard: u64,
    pub matched_sequence: u64,
    pub last_rate: u64,
}

#[derive(Error, Debug)]
pub enum VanityError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("path error")]
    Path,
}

#[derive(Debug, Clone)]
pub enum HitCategory {
    Prefix,
    Contains,
    Suffix,
    Combo,
    Leopard,
    Sequence,
}

#[derive(Debug, Clone)]
pub struct HitRecord {
    pub category: HitCategory,
    pub address: String,
    pub priv_hex: Option<String>,
    pub detail: Option<String>,
}

pub struct Writers {
    base_dir: PathBuf,
    rotate_lines: Option<usize>,
    writers: std::collections::HashMap<String, CategoryWriter>,
}

struct CategoryWriter {
    path: PathBuf,
    rotate_lines: Option<usize>,
    current_lines: usize,
    index: usize,
    writer: BufWriter<File>,
}

impl CategoryWriter {
    fn new(base_dir: &Path, name: &str, rotate_lines: Option<usize>) -> Result<Self, VanityError> {
        create_dir_all(base_dir)?;
        let path = base_dir.join(format!("{}{}.txt", name, ""));
        let file = File::create(&path)?;
        Ok(Self {
            path,
            rotate_lines,
            current_lines: 0,
            index: 0,
            writer: BufWriter::new(file),
        })
    }

    fn rotate_if_needed(&mut self) -> Result<(), VanityError> {
        if let Some(limit) = self.rotate_lines {
            if self.current_lines >= limit {
                self.index += 1;
                let stem = self
                    .path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or(VanityError::Path)?;
                let new_path = self
                    .path
                    .parent()
                    .ok_or(VanityError::Path)?
                    .join(format!("{}_{:03}.txt", stem, self.index));
                let file = File::create(&new_path)?;
                self.path = new_path;
                self.writer = BufWriter::new(file);
                self.current_lines = 0;
            }
        }
        Ok(())
    }

    fn write(&mut self, addr: &str, priv_hex: Option<&str>) -> Result<(), VanityError> {
        self.rotate_if_needed()?;
        if let Some(hex) = priv_hex {
            writeln!(self.writer, "{},{}", addr, hex)?;
        } else {
            writeln!(self.writer, "{}", addr)?;
        }
        self.current_lines += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), VanityError> {
        self.writer.flush()?;
        Ok(())
    }
}

impl Writers {
    pub fn new(output_dir: &Path, rotate_lines: Option<usize>) -> Result<Self, VanityError> {
        create_dir_all(output_dir)?;
        Ok(Self {
            base_dir: output_dir.to_path_buf(),
            rotate_lines,
            writers: std::collections::HashMap::new(),
        })
    }

    fn get_or_create(&mut self, name: &str) -> Result<&mut CategoryWriter, VanityError> {
        if !self.writers.contains_key(name) {
            let cw = CategoryWriter::new(&self.base_dir, name, self.rotate_lines)?;
            self.writers.insert(name.to_string(), cw);
        }
        Ok(self.writers.get_mut(name).unwrap())
    }

    pub fn write(&mut self, rec: &HitRecord) -> Result<(), VanityError> {
        let hex_ref = rec.priv_hex.as_deref();
        let name = match rec.category {
            HitCategory::Prefix => "prefix".to_string(),
            HitCategory::Contains => "middle".to_string(),
            HitCategory::Suffix => "suffix".to_string(),
            HitCategory::Combo => "combo".to_string(),
            HitCategory::Leopard => rec.detail.clone().unwrap_or_else(|| "leopard".to_string()),
            HitCategory::Sequence => rec.detail.clone().unwrap_or_else(|| "sequence".to_string()),
        };
        let w = self.get_or_create(&name)?;
        w.write(&rec.address, hex_ref)?;
        Ok(())
    }

    pub fn flush_all(&mut self) -> Result<(), VanityError> {
        for w in self.writers.values_mut() {
            w.flush()?;
        }
        Ok(())
    }
}

pub struct Engine {
    cfg: VanityConfig,
    stats: Arc<EngineStats>,
}

struct EngineStats {
    generated: AtomicU64,
    matched_prefix: AtomicU64,
    matched_contains: AtomicU64,
    matched_suffix: AtomicU64,
    matched_leopard: AtomicU64,
    matched_sequence: AtomicU64,
}

impl EngineStats {
    fn snapshot(&self, window_rate: u64) -> Stats {
        Stats {
            generated: self.generated.load(Ordering::Relaxed),
            matched_prefix: self.matched_prefix.load(Ordering::Relaxed),
            matched_contains: self.matched_contains.load(Ordering::Relaxed),
            matched_suffix: self.matched_suffix.load(Ordering::Relaxed),
            matched_leopard: self.matched_leopard.load(Ordering::Relaxed),
            matched_sequence: self.matched_sequence.load(Ordering::Relaxed),
            last_rate: window_rate,
        }
    }
}

impl Engine {
    pub fn new(cfg: VanityConfig) -> Self {
        Self {
            cfg,
            stats: Arc::new(EngineStats {
                generated: AtomicU64::new(0),
                matched_prefix: AtomicU64::new(0),
                matched_contains: AtomicU64::new(0),
                matched_suffix: AtomicU64::new(0),
                matched_leopard: AtomicU64::new(0),
                matched_sequence: AtomicU64::new(0),
            }),
        }
    }

    pub fn run(&self) -> (Receiver<Stats>, Receiver<HitRecord>) {
        let (stats_tx, stats_rx) = bounded::<Stats>(100);
        let (hit_tx, hit_rx) = bounded::<HitRecord>(10000);

        let threads = self.cfg.threads.unwrap_or_else(|| num_cpus::get());
        let cfg = self.cfg.clone();
        let stats = self.stats.clone();

        std::thread::spawn(move || {
            let mut last = time::OffsetDateTime::now_utc();
            let mut last_gen = 0u64;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let now = time::OffsetDateTime::now_utc();
                let dt = (now - last).whole_milliseconds() as f64 / 1000.0;
                if dt > 0.0 {
                    let cur_gen = stats.generated.load(Ordering::Relaxed);
                    let delta = if cur_gen >= last_gen { cur_gen - last_gen } else { 0 };
                    let rate = (delta as f64 / dt) as u64;
                    let mut s = stats.snapshot(rate);
                    s.last_rate = rate;
                    let _ = stats_tx.send(s);
                    last_gen = cur_gen;
                    last = now;
                }
            }
        });

        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .spawn(move || {
                rayon::scope(|_| {
                    for _ in 0..threads {
                        let cfg_cloned = cfg.clone();
                        let stats_cloned = stats.clone();
                        let hit_tx_cloned = hit_tx.clone();
                        rayon::spawn(move || {
                            let mut rng = StdRng::from_entropy();
                            loop {
                                let mut sk_bytes = [0u8; 32];
                                rng.fill_bytes(&mut sk_bytes);
                                if let Ok(secret) = SecretKey::from_bytes(&sk_bytes) {
                                    let addr = derive_tron_address(&secret);
                                    stats_cloned.generated.fetch_add(1, Ordering::Relaxed);

                                    // Base conditions: prefix/contains/suffix + digits constraints
                                    let mut conds = Vec::new();
                                    if let Some(pre) = cfg_cloned.prefix.as_ref() { conds.push(addr.starts_with(pre)); }
                                    if let Some(mid) = cfg_cloned.contains.as_ref() { conds.push(addr.contains(mid)); }
                                    if let Some(suf) = cfg_cloned.suffix.as_ref() { conds.push(addr.ends_with(suf)); }
                                    if let Some(n) = cfg_cloned.prefix_digits { conds.push(first_n_digits(&addr, n)); }
                                    if let Some(n) = cfg_cloned.suffix_digits { conds.push(last_n_digits(&addr, n)); }

                                    if !conds.is_empty() {
                                        let ok = if cfg_cloned.logic_all { conds.iter().all(|&b| b) } else { conds.iter().any(|&b| b) };
                                        if ok {
                                            // 统计按单项分别计数
                                            if cfg_cloned.prefix.is_some() { stats_cloned.matched_prefix.fetch_add(1, Ordering::Relaxed); }
                                            if cfg_cloned.contains.is_some() { stats_cloned.matched_contains.fetch_add(1, Ordering::Relaxed); }
                                            if cfg_cloned.suffix.is_some() { stats_cloned.matched_suffix.fetch_add(1, Ordering::Relaxed); }
                                            let _ = hit_tx_cloned.send(HitRecord {
                                                category: if cfg_cloned.logic_all { HitCategory::Combo } else { HitCategory::Prefix },
                                                address: addr.clone(),
                                                priv_hex: (!cfg_cloned.no_priv).then_some(hex::encode(sk_bytes)),
                                                detail: None,
                                            });
                                        }
                                    }

                                    // Leopard per-threshold
                                    if let Some(minr) = cfg_cloned.repeat_min {
                                        let max_run = leopard_max_run(&addr, &cfg_cloned);
                                        if max_run >= minr {
                                            stats_cloned.matched_leopard.fetch_add(1, Ordering::Relaxed);
                                            for k in minr..=max_run {
                                                let _ = hit_tx_cloned.send(HitRecord {
                                                    category: HitCategory::Leopard,
                                                    address: addr.clone(),
                                                    priv_hex: (!cfg_cloned.no_priv).then_some(hex::encode(sk_bytes)),
                                                    detail: Some(format!("leopard_{}", k)),
                                                });
                                            }
                                        }
                                    }

                                    // Sequence per-threshold
                                    if let Some(mins) = cfg_cloned.sequence_len {
                                        let max_seq = sequence_max_run(&addr, &cfg_cloned);
                                        if max_seq >= mins {
                                            stats_cloned.matched_sequence.fetch_add(1, Ordering::Relaxed);
                                            for k in mins..=max_seq {
                                                let _ = hit_tx_cloned.send(HitRecord {
                                                    category: HitCategory::Sequence,
                                                    address: addr.clone(),
                                                    priv_hex: (!cfg_cloned.no_priv).then_some(hex::encode(sk_bytes)),
                                                    detail: Some(format!("sequence_{}", k)),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                });
            });

        (stats_rx, hit_rx)
    }
}

pub fn derive_tron_address(secret: &SecretKey) -> String {
    let signing = SigningKey::from(secret.clone());
    let pubkey = signing.verifying_key();
    let point: EncodedPoint = pubkey.to_encoded_point(false);
    let bytes = point.as_bytes();
    let pub_no_prefix = &bytes[1..];
    let mut hasher = Keccak256::new();
    hasher.update(pub_no_prefix);
    let digest = hasher.finalize();
    let addr20 = &digest[digest.len() - 20..];
    let mut payload = Vec::with_capacity(21);
    payload.push(0x41);
    payload.extend_from_slice(addr20);
    let checksum = double_sha256_first4(&payload);
    let mut full = payload.clone();
    full.extend_from_slice(&checksum);
    b58encode(full).into_string()
}

fn double_sha256_first4(data: &[u8]) -> [u8; 4] {
    use sha2::{Digest, Sha256};
    let mut h1 = Sha256::new();
    h1.update(data);
    let d1 = h1.finalize();
    let mut h2 = Sha256::new();
    h2.update(&d1);
    let d2 = h2.finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&d2[..4]);
    out
}

fn is_leopard(addr: &str, cfg: &VanityConfig) -> bool {
    let bytes = addr.as_bytes();
    for (ch, min) in &cfg.repeats {
        let target = *ch as u8;
        let mut run = 0;
        for &b in bytes {
            if b == target {
                run += 1;
                if run >= *min { return true; }
            } else { run = 0; }
        }
    }
    if let Some(min) = cfg.repeat_min {
        let mut run = 1usize;
        for i in 1..bytes.len() {
            if bytes[i] == bytes[i - 1] { run += 1; if run >= min { return true; } } else { run = 1; }
        }
    }
    false
}

fn is_sequence(addr: &str, cfg: &VanityConfig) -> bool {
    let Some(min_len) = cfg.sequence_len else { return false };
    if min_len <= 1 { return false; }
    let alpha = BASE58_ALPHABET.as_bytes();
    let mut pos = [u8::MAX; 256];
    for (i, &ch) in alpha.iter().enumerate() { pos[ch as usize] = i as u8; }
    let bytes = addr.as_bytes();
    let mut run = 1usize;
    for i in 1..bytes.len() {
        let p0 = pos[bytes[i - 1] as usize]; let p1 = pos[bytes[i] as usize];
        if p0 == u8::MAX || p1 == u8::MAX { run = 1; continue; }
        let ok = if cfg.descending { p1 + 1 == p0 } else { p1 == p0 + 1 };
        if ok { run += 1; if run >= min_len { return true; } } else { run = 1; }
    }
    false
}

fn leopard_max_run(addr: &str, cfg: &VanityConfig) -> usize {
    let bytes = addr.as_bytes();
    let mut max_run_any = 1usize;
    let mut run = 1usize;
    for i in 1..bytes.len() {
        if bytes[i] == bytes[i - 1] { run += 1; max_run_any = max_run_any.max(run); } else { run = 1; }
    }
    let mut max_run_specific = 0usize;
    for (ch, _) in &cfg.repeats {
        let target = *ch as u8;
        let mut r = 0usize; let mut maxr = 0usize;
        for &b in bytes { if b == target { r += 1; maxr = maxr.max(r); } else { r = 0; } }
        max_run_specific = max_run_specific.max(maxr);
    }
    max_run_any.max(max_run_specific)
}

fn sequence_max_run(addr: &str, cfg: &VanityConfig) -> usize {
    let alpha = BASE58_ALPHABET.as_bytes();
    let mut pos = [u8::MAX; 256];
    for (i, &ch) in alpha.iter().enumerate() { pos[ch as usize] = i as u8; }
    let bytes = addr.as_bytes();
    let mut run = 1usize; let mut maxr = 1usize;
    for i in 1..bytes.len() {
        let p0 = pos[bytes[i - 1] as usize]; let p1 = pos[bytes[i] as usize];
        if p0 == u8::MAX || p1 == u8::MAX { run = 1; continue; }
        let ok = if cfg.descending { p1 + 1 == p0 } else { p1 == p0 + 1 };
        if ok { run += 1; maxr = maxr.max(run); } else { run = 1; }
    }
    maxr
}

fn first_n_digits(addr: &str, n: usize) -> bool {
    if addr.len() < n { return false; }
    addr.chars().take(n).all(|c| matches!(c, '1'..='9'))
}

fn last_n_digits(addr: &str, n: usize) -> bool {
    if addr.len() < n { return false; }
    addr.chars().rev().take(n).all(|c| matches!(c, '1'..='9'))
}

pub fn start_writers(output: &Path, rotate_lines: Option<usize>) -> Result<Writers, VanityError> {
    Writers::new(output, rotate_lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tron_address_starts_with_t() {
        let sk_bytes = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
        ];
        let secret = SecretKey::from_bytes(&sk_bytes).unwrap();
        let addr = derive_tron_address(&secret);
        assert!(addr.starts_with('T'));
    }

    #[test]
    fn leopard_sequence_max() {
        let mut cfg = VanityConfig::default();
        cfg.sequence_len = Some(4);
        assert!(is_sequence("T12345abc", &cfg));
        assert!(leopard_max_run("TAAAAxyz", &cfg) >= 4);
    }
}

