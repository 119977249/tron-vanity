use clap::{ArgAction, Parser, ValueEnum};
use core::{start_writers, Engine, HitCategory, HitRecord, Stats, VanityConfig};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
enum LogicMode { Any, All }

#[derive(Parser, Debug)]
#[command(name = "tron-vanity", author, version, about = "Tron vanity address generator", long_about = None)]
struct Cli {
    #[arg(long)]
    prefix: Option<String>,
    #[arg(long)]
    contains: Option<String>,
    #[arg(long)]
    suffix: Option<String>,
    #[arg(long)]
    repeat_min: Option<usize>,
    #[arg(long, value_parser = parse_repeat, value_name = "char:N")]
    repeat: Vec<(char, usize)>,
    #[arg(long)]
    sequence: Option<usize>,
    #[arg(long, action = ArgAction::SetTrue)]
    descending: bool,
    #[arg(long)]
    threads: Option<usize>,
    #[arg(long, default_value = "output")]
    output_dir: PathBuf,
    #[arg(long, action = ArgAction::SetTrue)]
    no_priv: bool,
    #[arg(long)]
    rotate_lines: Option<usize>,
    #[arg(long, value_enum, default_value_t = LogicMode::All)]
    logic: LogicMode,
    #[arg(long)]
    prefix_digits: Option<usize>,
    #[arg(long)]
    suffix_digits: Option<usize>,
}

fn parse_repeat(s: &str) -> Result<(char, usize), String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 { return Err("格式应为 <char>:<N>".into()); }
    let ch = parts[0].chars().next().ok_or_else(|| "缺少字符".to_string())?;
    let n: usize = parts[1].parse().map_err(|_| "N 应为整数".to_string())?;
    Ok((ch, n))
}

fn main() {
    let cli = Cli::parse();
    let mut repeats = std::collections::HashMap::new();
    for (c, n) in cli.repeat { repeats.insert(c, n); }
    let cfg = VanityConfig {
        prefix: cli.prefix,
        contains: cli.contains,
        suffix: cli.suffix,
        repeat_min: cli.repeat_min,
        repeats,
        sequence_len: cli.sequence,
        descending: cli.descending,
        threads: cli.threads,
        output_dir: cli.output_dir.clone(),
        no_priv: cli.no_priv,
        rotate_lines: cli.rotate_lines,
        logic_all: matches!(cli.logic, LogicMode::All),
        prefix_digits: cli.prefix_digits,
        suffix_digits: cli.suffix_digits,
    };

    let engine = Engine::new(cfg.clone());
    let (stats_rx, hit_rx) = engine.run();
    let mut writers = start_writers(&cfg.output_dir, cfg.rotate_lines).expect("打开输出目录失败");

    std::thread::spawn(move || loop {
        match stats_rx.recv() { Ok(s) => print_stats(&s), Err(_) => break }
    });

    for rec in hit_rx.iter() { writers.write(&rec).expect("写入失败"); }
}

fn print_stats(s: &Stats) {
    println!(
        "rate={} addr/s | gen={} | prefix={} contains={} suffix={} leopard={} sequence={}",
        s.last_rate, s.generated, s.matched_prefix, s.matched_contains, s.matched_suffix, s.matched_leopard, s.matched_sequence
    );
}

