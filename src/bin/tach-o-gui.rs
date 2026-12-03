//! Tach-O GUI: install .dmg images (double-clicked in Dolphin or dropped
//! onto the window) and launch installed Mac apps. Visual language
//! follows Cutefish OS: flat near-black surfaces, rounded cards, one
//! blue accent, quiet typography. Errors surface the installer's full
//! operation log in a copyable pane.

use eframe::egui;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tacho_lib::installer::{self, InstallOutcome};

// Cutefish-style dark palette
const BG: egui::Color32 = egui::Color32::from_rgb(0x1B, 0x1D, 0x22);
const CARD: egui::Color32 = egui::Color32::from_rgb(0x26, 0x2A, 0x31);
const CARD_HOVER: egui::Color32 = egui::Color32::from_rgb(0x2C, 0x31, 0x39);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x3D, 0x8E, 0xE8);
const ACCENT_DIM: egui::Color32 = egui::Color32::from_rgb(0x2C, 0x69, 0xAD);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0xE7, 0xEA, 0xEE);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x90, 0x96, 0xA0);
const OK: egui::Color32 = egui::Color32::from_rgb(0x27, 0xC2, 0x9A);
const ERR: egui::Color32 = egui::Color32::from_rgb(0xE8, 0x5D, 0x5D);
const LOG_BG: egui::Color32 = egui::Color32::from_rgb(0x14, 0x16, 0x1A);

#[derive(Clone)]
enum Phase {
    Idle,
    Working,
    Done(InstallOutcome),
    Failed(Vec<String>),
}

struct App {
    file: Option<PathBuf>,
    /// path given on the command line (double-click passes %f), to be
    /// installed as soon as the window exists
    pending: Option<PathBuf>,
    phase: Arc<Mutex<Phase>>,
    log_buf: String,
    copy_hint: Option<&'static str>,
}

impl App {
    fn start_install(&mut self, ctx: &egui::Context, path: PathBuf) {
        let phase = Arc::clone(&self.phase);
        *phase.lock().unwrap() = Phase::Working;
        self.file = Some(path.clone());
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (apps_root, desktop_dir) = installer::default_paths();
            let result =
                installer::install(&path, &apps_root, &desktop_dir, "tacho");
            let next = match result {
                Ok(o) => Phase::Done(o),
                Err(f) => Phase::Failed(f.log),
            };
            *phase.lock().unwrap() = next;
            ctx.request_repaint();
        });
    }
}

impl Default for App {
    fn default() -> Self {
        App {
            file: None,
            pending: None,
            phase: Arc::new(Mutex::new(Phase::Idle)),
            log_buf: String::new(),
            copy_hint: None,
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // a path passed on the command line installs immediately
        if let Some(p) = self.pending.take() {
            self.file = Some(p.clone());
            self.start_install(ctx, p);
        }

        // drag & drop: a .dmg dropped anywhere in the window is picked up
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path.clone().unwrap_or_default())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        let hovered = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if let Some(p) = dropped.first() {
            self.file = Some(p.clone());
            self.start_install(ctx, p.clone());
        }

        let phase_now = {
            let guard = self.phase.lock().unwrap();
            // cheap phase discriminator for repaint scheduling
            match &*guard {
                Phase::Idle => 0,
                Phase::Working => 1,
                Phase::Done(_) => 2,
                Phase::Failed(_) => 3,
            }
        };
        if phase_now == 1 {
            ctx.request_repaint();
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::symmetric(24.0, 20.0)))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(6.0);
                    ui.heading(
                        egui::RichText::new("Tach-O")
                            .size(26.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new("Install and run Mac apps")
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.add_space(14.0);
                });

                let guard = self.phase.lock().unwrap().clone();
                match guard {
                    Phase::Idle | Phase::Working => {
                        drop_zone(ui, hovered, self.file.as_deref());
                        ui.add_space(12.0);
                        if let Some(f) = self.file.clone() {
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    egui::RichText::new(file_label(&f))
                                        .size(11.0)
                                        .color(MUTED),
                                );
                            });
                            ui.add_space(10.0);
                            if phase_now == 1 {
                                ui.vertical_centered(|ui| {
                                    ui.add(egui::Spinner::new().size(22.0_f32).color(ACCENT));
                                    ui.add_space(8.0);
                                    ui.label(
                                        egui::RichText::new("Installing…")
                                            .size(12.0)
                                            .color(TEXT),
                                    );
                                });
                            } else {
                                ui.vertical_centered(|ui| {
                                    if accent_button(ui, "Install") {
                                        let p = f.clone();
                                        self.start_install(ctx, p);
                                    }
                                });
                            }
                        } else {
                            ui.vertical_centered(|ui| {
                                if muted_button(ui, "Choose a .dmg file…") {
                                    if let Some(p) = rfd_pick() {
                                        self.file = Some(p.clone());
                                        self.start_install(ctx, p);
                                    }
                                }
                            });
                        }
                    }
                    Phase::Done(o) => {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(format!("✔ {}", o.name))
                                    .size(17.0)
                                    .strong()
                                    .color(OK),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(o.app_dir.display().to_string())
                                    .size(11.0)
                                    .color(MUTED),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Launcher: {}",
                                    o.desktop_path.display()
                                ))
                                .size(11.0)
                                .color(MUTED),
                            );
                            ui.add_space(12.0);
                            if accent_button(ui, "Launch now") {
                                let exec = o.exec_path.clone();
                                std::thread::spawn(move || {
                                    let _ = std::process::Command::new("tacho")
                                        .arg("launch")
                                        .arg(exec)
                                        .status();
                                });
                            }
                            ui.add_space(6.0);
                            if muted_button(ui, "Install another app") {
                                self.file = None;
                                self.log_buf.clear();
                                *self.phase.lock().unwrap() = Phase::Idle;
                            }
                        });
                    }
                    Phase::Failed(log) => {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("Installation failed")
                                    .size(15.0)
                                    .strong()
                                    .color(ERR),
                            );
                        });
                        ui.add_space(10.0);
                        if self.log_buf.is_empty() {
                            self.log_buf = log.join("\n");
                        }
                        egui::Frame::none()
                            .fill(LOG_BG)
                            .rounding(8.0)
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut self.log_buf)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_rows(9)
                                        .desired_width(f32::INFINITY)
                                        .frame(false),
                                );
                            });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if muted_button(ui, "Copy log") {
                                self.copy_hint = match arboard::Clipboard::new()
                                    .and_then(|mut c| c.set_text(self.log_buf.clone()))
                                {
                                    Ok(_) => Some("Log copied to clipboard"),
                                    Err(_) => Some(
                                        "Clipboard unavailable — select the text \
                                         and press Ctrl+C",
                                    ),
                                };
                            }
                            if muted_button(ui, "Close") {
                                self.file = None;
                                self.log_buf.clear();
                                self.copy_hint = None;
                                *self.phase.lock().unwrap() = Phase::Idle;
                            }
                        });
                        if let Some(h) = self.copy_hint {
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new(h).size(11.0).color(MUTED));
                        }
                    }
                }
            });
    }
}

fn drop_zone(ui: &mut egui::Ui, hovered: bool, file: Option<&std::path::Path>) {
    let (fill, label, sub) = if hovered {
        (CARD_HOVER, "Drop to install", "release the .dmg here")
    } else if file.is_some() {
        (CARD, "Ready", "double-click Install below")
    } else {
        (CARD, "Drop a .dmg here", "or choose a file below")
    };
    let card = egui::Frame::none()
        .fill(fill)
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(16.0, 26.0))
        .stroke(if hovered {
            egui::Stroke::new(1.5_f32, ACCENT)
        } else {
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(0x39, 0x3E, 0x47))
        });
    ui.horizontal(|ui| {
        let w = ui.available_width();
        let _ = card.show(ui, |ui| {
            ui.set_min_width(w - 32.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new(label)
                        .size(15.0)
                        .strong()
                        .color(if hovered { ACCENT } else { TEXT }),
                );
                ui.add_space(3.0);
                ui.label(egui::RichText::new(sub).size(11.0).color(MUTED));
            });
        });
    });
}

fn accent_button(ui: &mut egui::Ui, label: &str) -> bool {
    let btn = egui::Button::new(egui::RichText::new(label).strong().color(TEXT))
        .fill(ACCENT)
        .rounding(8.0)
        .min_size(egui::vec2(160.0, 32.0));
    ui.add(btn).clicked()
}

fn muted_button(ui: &mut egui::Ui, label: &str) -> bool {
    let btn = egui::Button::new(egui::RichText::new(label).color(TEXT))
        .fill(CARD)
        .rounding(8.0)
        .min_size(egui::vec2(160.0, 30.0));
    ui.add(btn).clicked()
}

fn file_label(p: &std::path::Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// File picker without heavyweight dialog crates: zenity or kdialog,
/// whichever the desktop ships. Returns None when neither exists.
fn rfd_pick() -> Option<PathBuf> {
    let attempts: [(&str, [&str; 4]); 2] = [
        (
            "zenity",
            ["--file-selection", "--title=Tach-O: choose a .dmg", "", ""],
        ),
        (
            "kdialog",
            ["--getopenfilename", ".", "*.dmg *.app", "Tach-O files"],
        ),
    ];
    for (cmd, args) in attempts {
        let out = std::process::Command::new(cmd)
            .args(args.iter().filter(|a| !a.is_empty()))
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                let line = String::from_utf8_lossy(&o.stdout);
                let line = line.trim();
                if !line.is_empty() {
                    return Some(PathBuf::from(line));
                }
            }
        }
    }
    None
}

fn configure_style(ctx: &egui::Context) {
    let mut vs = egui::Visuals::dark();
    vs.window_rounding = 10.0.into();
    vs.widgets.noninteractive.bg_fill = CARD;
    vs.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    vs.widgets.inactive.bg_fill = CARD;
    vs.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    vs.widgets.hovered.bg_fill = CARD_HOVER;
    vs.widgets.active.bg_fill = ACCENT_DIM;
    vs.selection.bg_fill = ACCENT;
    vs.selection.stroke = egui::Stroke::new(1.0_f32, TEXT);
    ctx.set_visuals(vs);
}

#[test]
fn style_setup_does_not_panic() {
    // configure_style must work before any window exists
    let ctx = egui::Context::default();
    configure_style(&ctx);
}

fn main() -> Result<(), eframe::Error> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: tach-o-gui [<path.dmg>]\n\nInstalls a .dmg or .app bundle to                  ~/Tach-O/Applications and writes a launcher.\nWithout an argument the                  file can be dropped onto the window or chosen in the dialog.");
        return Ok(());
    }
    let pending = argv.first().map(PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Tach-O")
            .with_inner_size([460.0, 420.0])
            .with_min_inner_size([380.0, 360.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Tach-O",
        options,
        Box::new(|cc| {
            configure_style(&cc.egui_ctx);
            Ok(Box::new(App {
                pending,
                ..Default::default()
            }))
        }),
    )
}
