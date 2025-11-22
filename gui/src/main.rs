use core::{start_writers, Engine, HitRecord, Stats, VanityConfig};
use eframe::egui::{self, Color32, RichText, TextEdit};
use std::collections::HashMap;
use std::path::PathBuf;
use crossbeam_channel::Receiver;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "Tron Vanity Generator",
        options,
        Box::new(|_cc| Box::new(AppState::default())),
    )
}

#[derive(Default)]
struct AppState {
    prefix: String,
    contains: String,
    suffix: String,
    prefix_digits: String,
    suffix_digits: String,
    repeat_min: String,
    repeats: String,
    sequence: String,
    descending: bool,
    logic_all: bool,
    threads: String,
    output_dir: String,
    no_priv: bool,
    rotate_lines: String,
    running: bool,
    stats: Stats,
    recent_hits: Vec<HitRecord>,
    stats_rx: Option<Receiver<Stats>>,
    hit_rx: Option<Receiver<HitRecord>>,
}

impl eframe::App for AppState {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(rx) = &self.stats_rx { if let Ok(s) = rx.try_recv() { self.stats = s; } }
        if let Some(hrx) = &self.hit_rx { for _ in 0..100 { if let Ok(h) = hrx.try_recv() { self.recent_hits.push(h); } else { break; } } }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Tron 靓号生成器");
                ui.label(RichText::new("(CPU 高吞吐)").color(Color32::LIGHT_BLUE));
            });
            ui.separator();
            ui.columns(2, |cols| {
                let ui_left = &mut cols[0];
                ui_left.heading("匹配设置");
                ui_left.add(TextEdit::singleline(&mut self.prefix).hint_text("前缀，如 T123"));
                ui_left.add(TextEdit::singleline(&mut self.contains).hint_text("包含，如 ABC"));
                ui_left.add(TextEdit::singleline(&mut self.suffix).hint_text("后缀，如 xyz"));
                ui_left.add(TextEdit::singleline(&mut self.prefix_digits).hint_text("前 N 位为数字(1-9)，如 4"));
                ui_left.add(TextEdit::singleline(&mut self.suffix_digits).hint_text("后 N 位为数字(1-9)，如 4"));
                ui_left.add(TextEdit::singleline(&mut self.repeat_min).hint_text("豹子最小重复，如 4"));
                ui_left.add(TextEdit::singleline(&mut self.repeats).hint_text("指定重复，A:4,B:5"));
                ui_left.add(TextEdit::singleline(&mut self.sequence).hint_text("顺子最小长度，如 5"));
                ui_left.checkbox(&mut self.descending, "降序顺子");
                ui_left.checkbox(&mut self.logic_all, "组合逻辑使用 AND（全部满足）");

                let ui_right = &mut cols[1];
                ui_right.heading("运行设置");
                ui_right.add(TextEdit::singleline(&mut self.threads).hint_text("线程数(默认CPU核数)"));
                ui_right.horizontal(|ui| {
                    if ui.button("选择输出目录").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() { self.output_dir = dir.display().to_string(); }
                    }
                    ui.add(TextEdit::singleline(&mut self.output_dir).hint_text("输出目录，如 ./output"));
                });
                ui_right.checkbox(&mut self.no_priv, "仅保存地址(不保存私钥)");
                ui_right.add(TextEdit::singleline(&mut self.rotate_lines).hint_text("文件轮换行数，如 1000000"));
                ui_right.separator();
                ui_right.horizontal(|ui| {
                    if !self.running {
                        if ui.button("开始").clicked() { self.start(); }
                    } else {
                        if ui.button("停止").clicked() { self.stop(); }
                    }
                });
            });

            ui.separator();
            ui.label(format!(
                "rate={} addr/s | gen={} | prefix={} contains={} suffix={} leopard={} sequence={}",
                self.stats.last_rate,
                self.stats.generated,
                self.stats.matched_prefix,
                self.stats.matched_contains,
                self.stats.matched_suffix,
                self.stats.matched_leopard,
                self.stats.matched_sequence
            ));

            ui.separator();
            ui.heading("最近命中");
            let show_n = 10.min(self.recent_hits.len());
            for rec in self.recent_hits.iter().rev().take(show_n) {
                let priv_show = rec.priv_hex.clone().unwrap_or_default();
                let detail = rec.detail.clone().unwrap_or_default();
                ui.label(format!("{:?} {} {} {}", rec.category, detail, rec.address, priv_show));
            }
        });
        ctx.request_repaint();
    }
}

impl AppState {
    fn start(&mut self) {
        let cfg = self.collect_config();
        self.running = true;
        let (stats_rx, hit_rx) = Engine::new(cfg.clone()).run();
        self.stats_rx = Some(stats_rx);

        let output_dir = cfg.output_dir.clone();
        let (tx_hits, rx_hits) = crossbeam_channel::bounded::<HitRecord>(10000);
        self.hit_rx = Some(rx_hits);
        std::thread::spawn(move || {
            let mut writers = start_writers(&output_dir, cfg.rotate_lines).expect("打开输出目录失败");
            for rec in hit_rx.iter() {
                let _ = writers.write(&rec);
                let _ = tx_hits.send(rec);
            }
        });
    }

    fn stop(&mut self) {
        self.running = false;
        self.stats_rx = None;
        self.hit_rx = None;
    }

    fn collect_config(&self) -> VanityConfig {
        let mut repeats: HashMap<char, usize> = HashMap::new();
        for item in self.repeats.split(',') {
            let it = item.trim(); if it.is_empty() { continue; }
            let parts: Vec<&str> = it.split(':').collect();
            if parts.len() == 2 {
                if let (Some(ch), Ok(n)) = (parts[0].chars().next(), parts[1].parse::<usize>()) { repeats.insert(ch, n); }
            }
        }
        VanityConfig {
            prefix: if self.prefix.is_empty() { None } else { Some(self.prefix.clone()) },
            contains: if self.contains.is_empty() { None } else { Some(self.contains.clone()) },
            suffix: if self.suffix.is_empty() { None } else { Some(self.suffix.clone()) },
            repeat_min: self.repeat_min.parse::<usize>().ok(),
            repeats,
            sequence_len: self.sequence.parse::<usize>().ok(),
            descending: self.descending,
            threads: self.threads.parse::<usize>().ok(),
            output_dir: if self.output_dir.is_empty() { PathBuf::from("output") } else { PathBuf::from(&self.output_dir) },
            no_priv: self.no_priv,
            rotate_lines: self.rotate_lines.parse::<usize>().ok(),
            logic_all: self.logic_all,
            prefix_digits: self.prefix_digits.parse::<usize>().ok(),
            suffix_digits: self.suffix_digits.parse::<usize>().ok(),
        }
    }
}

