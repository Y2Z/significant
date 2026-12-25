use std::collections::BTreeSet;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::thread;
use std::time::Duration;

use eframe::egui;
use significant::{Added, DeviceKey, FileKey, Removed, SignOptions, Trust, Verification, keys};

const WINDOW_SIZE: [f32; 2] = [920.0, 620.0];
const MIN_WINDOW_SIZE: [f32; 2] = [680.0, 460.0];
const REPAINT_INTERVAL: Duration = Duration::from_millis(50);

const COLOR_TRUSTED: egui::Color32 = egui::Color32::from_rgb(0x4C, 0xAF, 0x6A);
const COLOR_UNKNOWN: egui::Color32 = egui::Color32::from_rgb(0xE0, 0xA0, 0x30);
const COLOR_FAILED: egui::Color32 = egui::Color32::from_rgb(0xD9, 0x53, 0x4F);
const COLOR_MUTED: egui::Color32 = egui::Color32::from_gray(0x90);

pub fn run() -> Result<(), String> {
    let viewport = egui::ViewportBuilder::default()
        .with_title("Significant")
        .with_inner_size(WINDOW_SIZE)
        .with_min_inner_size(MIN_WINDOW_SIZE)
        .with_drag_and_drop(true);
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Significant",
        options,
        Box::new(|cc| Ok(Box::new(SignificantApp::new(&cc.egui_ctx)))),
    )
    .map_err(|error| error.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Files,
    Trust,
}

#[derive(Debug, Clone)]
enum FileStatus {
    Pending,
    Unsigned,
    Verified(Box<Verification>),
    Error(String),
}

struct FileEntry {
    path: PathBuf,
    status: FileStatus,
    ranges: Option<Result<Option<Vec<Range<u64>>>, String>>,
    pretty_json: Option<String>,
}

impl FileEntry {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            status: FileStatus::Pending,
            ranges: None,
            pretty_json: None,
        }
    }

    fn display_name(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

enum DialogKind {
    OpenFiles,
    OpenFolder,
    RestoreManifest(PathBuf),
    ImportAuthority,
    ExportAuthority,
}

enum WorkKind {
    Verify(Vec<PathBuf>, Trust),
    Sign {
        paths: Vec<PathBuf>,
        key_dir: PathBuf,
        options: SignOptions,
        trust: Trust,
    },
    Unsign {
        path: PathBuf,
        discard: bool,
        force: bool,
        trust: Trust,
    },
    Restore {
        path: PathBuf,
        manifest: PathBuf,
        trust: Trust,
    },
    Ranges(PathBuf),
}

enum WorkEvent {
    Progress {
        label: String,
        done: usize,
        total: usize,
    },
    KeyCreated(String),
    FileStatus {
        path: PathBuf,
        status: FileStatus,
    },
    Ranges {
        path: PathBuf,
        result: Result<Option<Vec<Range<u64>>>, String>,
    },
    Notice(Notice),
    BatchDone,
}

#[derive(Debug, Clone)]
struct Notice {
    text: String,
    is_error: bool,
}

impl Notice {
    fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

struct SignificantApp {
    tab: Tab,
    key_dir: Option<PathBuf>,
    own_fingerprint: Option<String>,
    trust: Trust,
    authority_fingerprints: Vec<String>,

    files: Vec<FileEntry>,
    selected: Option<PathBuf>,

    show_options: bool,
    embed_title: bool,
    custom_title: String,
    tsa_url: String,
    discard_on_unsign: bool,

    device_input: String,
    key_name_input: String,
    confirm_replace_key: bool,

    notice: Option<Notice>,
    busy: Option<(String, usize, usize)>,
    dialog: Option<(DialogKind, Receiver<Vec<PathBuf>>)>,

    work_tx: Sender<WorkKind>,
    event_rx: Receiver<WorkEvent>,
}

impl SignificantApp {
    fn new(ctx: &egui::Context) -> Self {
        let (work_tx, work_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        spawn_worker(work_rx, event_tx, ctx.clone());

        let key_dir = keys::default_key_dir().ok();
        let mut app = Self {
            tab: Tab::Files,
            key_dir,
            own_fingerprint: None,
            trust: Trust::default(),
            authority_fingerprints: Vec::new(),
            files: Vec::new(),
            selected: None,
            show_options: false,
            embed_title: true,
            custom_title: String::new(),
            tsa_url: String::new(),
            discard_on_unsign: false,
            device_input: String::new(),
            key_name_input: String::new(),
            confirm_replace_key: false,
            notice: None,
            busy: None,
            dialog: None,
            work_tx,
            event_rx,
        };
        app.reload_identity_and_trust();
        app
    }

    fn reload_identity_and_trust(&mut self) {
        let Some(dir) = &self.key_dir else {
            self.notice = Some(Notice::error(
                "Cannot find a home directory; set SIGNIFICANT_HOME",
            ));
            return;
        };
        self.own_fingerprint = keys::fingerprint(dir).ok();
        match Trust::load(dir) {
            Ok(trust) => {
                self.authority_fingerprints = trust.authority_fingerprints().unwrap_or_default();
                self.trust = trust;
            }
            Err(error) => {
                self.notice = Some(Notice::error(format!(
                    "Failed to load trust list: {error}"
                )));
            }
        }
    }

    fn build_sign_options(&self) -> SignOptions {
        let mut options = SignOptions::new();
        if !self.embed_title {
            options = options.without_title();
        } else {
            let trimmed = self.custom_title.trim();
            if !trimmed.is_empty() {
                options = options.with_title(trimmed);
            }
        }
        let tsa = self.tsa_url.trim();
        if !tsa.is_empty() {
            options = options.with_tsa_url(tsa);
        }
        options
    }

    fn is_locked(&self) -> bool {
        self.busy.is_some() || self.dialog.is_some()
    }

    fn add_paths(&mut self, incoming: Vec<PathBuf>) {
        let mut existing: BTreeSet<PathBuf> =
            self.files.iter().map(|entry| entry.path.clone()).collect();
        let mut added = Vec::new();
        let mut skipped = 0usize;

        for path in incoming {
            if path.is_dir() {
                collect_supported_files(&path, &mut existing, &mut added);
            } else if path.is_file() {
                if !significant::is_supported(&path) {
                    skipped += 1;
                    continue;
                }
                if existing.insert(path.clone()) {
                    added.push(path);
                }
            }
        }

        if added.is_empty() {
            if skipped > 0 {
                self.notice = Some(Notice::info(format!(
                    "Skipped {skipped} unsupported file(s)"
                )));
            }
            return;
        }

        for path in &added {
            self.files.push(FileEntry::new(path.clone()));
        }
        if self.selected.is_none() {
            self.selected = added.first().cloned();
        }
        if skipped > 0 {
            self.notice = Some(Notice::info(format!(
                "Added {} file(s); skipped {skipped} unsupported",
                added.len()
            )));
        }
        self.queue_verify(added);
    }

    fn queue_verify(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        for path in &paths {
            if let Some(entry) = self.files.iter_mut().find(|e| &e.path == path) {
                entry.status = FileStatus::Pending;
                entry.ranges = None;
                entry.pretty_json = None;
            }
        }
        self.busy = Some(("Verifying".to_owned(), 0, paths.len()));
        let _ = self.work_tx.send(WorkKind::Verify(paths, self.trust.clone()));
    }

    fn verify_all(&mut self) {
        let paths: Vec<PathBuf> = self.files.iter().map(|e| e.path.clone()).collect();
        self.queue_verify(paths);
    }

    fn queue_sign(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let Some(key_dir) = self.key_dir.clone() else {
            self.notice = Some(Notice::error(
                "Cannot find a key directory; set SIGNIFICANT_HOME",
            ));
            return;
        };
        for path in &paths {
            if let Some(entry) = self.files.iter_mut().find(|e| &e.path == path) {
                entry.status = FileStatus::Pending;
                entry.ranges = None;
                entry.pretty_json = None;
            }
        }
        self.busy = Some(("Signing".to_owned(), 0, paths.len()));
        let _ = self.work_tx.send(WorkKind::Sign {
            paths,
            key_dir,
            options: self.build_sign_options(),
            trust: self.trust.clone(),
        });
    }

    fn queue_unsign(&mut self, path: PathBuf, discard: bool, force: bool) {
        if let Some(entry) = self.files.iter_mut().find(|e| e.path == path) {
            entry.status = FileStatus::Pending;
            entry.ranges = None;
            entry.pretty_json = None;
        }
        self.busy = Some(("Unsigning".to_owned(), 0, 1));
        let _ = self.work_tx.send(WorkKind::Unsign {
            path,
            discard,
            force,
            trust: self.trust.clone(),
        });
    }

    fn queue_restore(&mut self, path: PathBuf, manifest: PathBuf) {
        if let Some(entry) = self.files.iter_mut().find(|e| e.path == path) {
            entry.status = FileStatus::Pending;
            entry.ranges = None;
            entry.pretty_json = None;
        }
        self.busy = Some(("Restoring".to_owned(), 0, 1));
        let _ = self.work_tx.send(WorkKind::Restore {
            path,
            manifest,
            trust: self.trust.clone(),
        });
    }

    fn queue_ranges(&mut self, path: PathBuf) {
        self.busy = Some(("Reading ranges".to_owned(), 0, 1));
        let _ = self.work_tx.send(WorkKind::Ranges(path));
    }

    fn open_dialog(
        &mut self,
        ctx: &egui::Context,
        kind: DialogKind,
        dialog: impl Future<Output = Vec<rfd::FileHandle>> + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let paths: Vec<PathBuf> = block_on(dialog)
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect();
            let _ = tx.send(paths);
            ctx.request_repaint();
        });
        self.dialog = Some((kind, rx));
    }

    fn poll_dialog(&mut self) {
        let Some(received) = self.dialog.as_ref().map(|(_, rx)| rx.try_recv()) else {
            return;
        };
        let paths = match received {
            Err(TryRecvError::Empty) => return,
            Ok(paths) => paths,
            Err(TryRecvError::Disconnected) => Vec::new(),
        };
        let Some((kind, _)) = self.dialog.take() else {
            return;
        };
        if paths.is_empty() {
            return;
        }

        match kind {
            DialogKind::OpenFiles | DialogKind::OpenFolder => self.add_paths(paths),
            DialogKind::RestoreManifest(target) => {
                if let Some(manifest) = paths.into_iter().next() {
                    self.queue_restore(target, manifest);
                }
            }
            DialogKind::ImportAuthority => {
                if let Some(pem_path) = paths.into_iter().next() {
                    self.trust_value(&pem_path.display().to_string());
                }
            }
            DialogKind::ExportAuthority => {
                if let Some(dest) = paths.into_iter().next() {
                    self.export_ca_to(&dest);
                }
            }
        }
    }

    fn poll_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                WorkEvent::Progress { label, done, total } => {
                    self.busy = Some((label, done, total));
                }
                WorkEvent::KeyCreated(id) => {
                    self.own_fingerprint = Some(id.clone());
                    self.notice = Some(Notice::info(format!(
                        "Created signing key sha256:{id}"
                    )));
                }
                WorkEvent::FileStatus { path, status } => {
                    if let Some(entry) = self.files.iter_mut().find(|e| e.path == path) {
                        entry.pretty_json = None;
                        entry.ranges = None;
                        entry.status = status;
                    }
                }
                WorkEvent::Ranges { path, result } => {
                    if let Some(entry) = self.files.iter_mut().find(|e| e.path == path) {
                        entry.ranges = Some(result);
                    }
                }
                WorkEvent::Notice(notice) => {
                    self.notice = Some(notice);
                }
                WorkEvent::BatchDone => {
                    self.busy = None;
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        if self.is_locked() {
            return;
        }
        let dropped = ctx.input(|input| input.raw.dropped_files.clone());
        if dropped.is_empty() {
            return;
        }
        let paths: Vec<PathBuf> = dropped
            .into_iter()
            .map(|file| file.path().to_path_buf())
            .collect();
        self.tab = Tab::Files;
        self.add_paths(paths);
    }

    fn trust_value(&mut self, value: &str) {
        let Some(dir) = self.key_dir.clone() else {
            self.notice = Some(Notice::error("No key directory configured"));
            return;
        };
        match Trust::add(&dir, value) {
            Ok(Added::Device) => {
                self.notice = Some(Notice::info(format!("Trusted device {value}")));
                self.reload_identity_and_trust();
                self.verify_all();
            }
            Ok(Added::Authorities(count)) => {
                self.notice = Some(Notice::info(format!(
                    "Trusted {count} authority certificate(s)"
                )));
                self.reload_identity_and_trust();
                self.verify_all();
            }
            Err(error) => {
                self.notice = Some(Notice::error(error.to_string()));
            }
        }
    }

    fn untrust_value(&mut self, value: &str) {
        let Some(dir) = self.key_dir.clone() else {
            self.notice = Some(Notice::error("No key directory configured"));
            return;
        };
        match Trust::remove(&dir, value) {
            Ok(Removed::Device) => {
                self.notice = Some(Notice::info(format!("Removed trusted device {value}")));
                self.reload_identity_and_trust();
                self.verify_all();
            }
            Ok(Removed::Authorities(count)) => {
                self.notice = Some(Notice::info(format!(
                    "Removed {count} authority certificate(s)"
                )));
                self.reload_identity_and_trust();
                self.verify_all();
            }
            Ok(Removed::NotFound) => {
                self.notice = Some(Notice::info(format!("{value} was not in the trust list")));
            }
            Err(error) => {
                self.notice = Some(Notice::error(error.to_string()));
            }
        }
    }

    fn export_ca_to(&mut self, dest: &Path) {
        let Some(dir) = &self.key_dir else {
            self.notice = Some(Notice::error("No key directory configured"));
            return;
        };
        match keys::authority_pem(dir).and_then(|pem| Ok(fs::write(dest, pem)?)) {
            Ok(()) => {
                self.notice = Some(Notice::info(format!(
                    "Exported device CA to {}",
                    dest.display()
                )));
            }
            Err(error) => {
                self.notice = Some(Notice::error(format!("Export failed: {error}")));
            }
        }
    }

    fn generate_key(&mut self, force: bool) {
        let Some(dir) = self.key_dir.clone() else {
            self.notice = Some(Notice::error("No key directory configured"));
            return;
        };
        let trimmed = self.key_name_input.trim();
        let name = (!trimmed.is_empty()).then_some(trimmed);
        match keys::generate_with_name(&dir, name, force) {
            Ok(id) => {
                self.own_fingerprint = Some(id.clone());
                self.confirm_replace_key = false;
                self.notice = Some(Notice::info(format!("Generated key sha256:{id}")));
            }
            Err(error) => {
                self.notice = Some(Notice::error(error.to_string()));
            }
        }
    }

    fn show_header(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("header").show(ui, |ui| {
            ui.horizontal(|ui| {
                let files_label = if self.files.is_empty() {
                    "Files".to_owned()
                } else {
                    format!("Files ({})", self.files.len())
                };
                if ui
                    .selectable_label(self.tab == Tab::Files, files_label)
                    .clicked()
                {
                    self.tab = Tab::Files;
                }
                if ui
                    .selectable_label(self.tab == Tab::Trust, "Identity & Trust")
                    .clicked()
                {
                    self.tab = Tab::Trust;
                }

                ui.separator();
                if let Some((label, done, total)) = &self.busy {
                    ui.spinner();
                    if *total > 1 {
                        ui.label(format!("{label} {done}/{total}…"));
                    } else {
                        ui.label(format!("{label}…"));
                    }
                } else if let Some(id) = &self.own_fingerprint {
                    let short: String = id.chars().take(12).collect();
                    ui.small(format!("Key: sha256:{short}…"));
                } else {
                    ui.small("No signing key yet");
                }
            });
        });
    }

    fn show_notice_bar(&mut self, ui: &mut egui::Ui) {
        let Some(notice) = self.notice.clone() else {
            return;
        };
        egui::Panel::bottom("notice_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if notice.is_error {
                    COLOR_FAILED
                } else {
                    COLOR_TRUSTED
                };
                ui.colored_label(color, &notice.text);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Dismiss").clicked() {
                        self.notice = None;
                    }
                });
            });
        });
    }

    fn show_files_tab(&mut self, ui: &mut egui::Ui) {
        let locked = self.is_locked();
        let ctx = ui.ctx().clone();

        egui::Panel::top("files_toolbar").show(ui, |ui| {
            ui.add_enabled_ui(!locked, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Open Files…").clicked() {
                        let dialog = rfd::AsyncFileDialog::new();
                        self.open_dialog(&ctx, DialogKind::OpenFiles, async move {
                            dialog.pick_files().await.unwrap_or_default()
                        });
                    }
                    if ui.button("Open Folder…").clicked() {
                        let dialog = rfd::AsyncFileDialog::new();
                        self.open_dialog(&ctx, DialogKind::OpenFolder, async move {
                            dialog.pick_folder().await.into_iter().collect()
                        });
                    }
                    ui.separator();
                    let has_files = !self.files.is_empty();
                    if ui
                        .add_enabled(has_files, egui::Button::new("Verify All"))
                        .clicked()
                    {
                        self.verify_all();
                    }
                    let unsigned: Vec<PathBuf> = self
                        .files
                        .iter()
                        .filter(|entry| {
                            matches!(entry.status, FileStatus::Unsigned)
                                && significant::is_writable(&entry.path)
                        })
                        .map(|entry| entry.path.clone())
                        .collect();
                    let sign_label = if unsigned.is_empty() {
                        "Sign Unsigned".to_owned()
                    } else {
                        format!("Sign Unsigned ({})", unsigned.len())
                    };
                    if ui
                        .add_enabled(!unsigned.is_empty(), egui::Button::new(sign_label))
                        .clicked()
                    {
                        self.queue_sign(unsigned);
                    }
                    if ui
                        .add_enabled(has_files, egui::Button::new("Clear"))
                        .clicked()
                    {
                        self.files.clear();
                        self.selected = None;
                    }
                    ui.separator();
                    let opt_label = if self.show_options {
                        "Options ▴"
                    } else {
                        "Options ▾"
                    };
                    if ui.selectable_label(self.show_options, opt_label).clicked() {
                        self.show_options = !self.show_options;
                    }
                });

                if self.show_options {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.embed_title, "Embed title");
                        if self.embed_title {
                            ui.label("Title:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.custom_title)
                                    .hint_text("Defaults to filename")
                                    .desired_width(160.0),
                            );
                        }
                        ui.label("TSA URL:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.tsa_url)
                                .hint_text("Optional RFC 3161 URL")
                                .desired_width(210.0),
                        );
                        ui.checkbox(&mut self.discard_on_unsign, "Discard manifest on unsign");
                    });
                }
            });
        });

        let hovering = !locked && ctx.input(|input| !input.raw.hovered_files.is_empty());

        if self.files.is_empty() {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(120.0);
                    let prompt = if hovering {
                        "Release to verify dropped files"
                    } else {
                        "Drop media files, MKVs, or archives here"
                    };
                    ui.heading(prompt);
                    ui.add_space(8.0);
                    ui.colored_label(
                        COLOR_MUTED,
                        "Dropped files are verified read-only. Nothing is modified until you choose Sign, Unsign, or Restore.",
                    );
                    ui.add_space(16.0);
                    ui.add_enabled_ui(!locked, |ui| {
                        ui.horizontal(|ui| {
                            if ui.button("Open Files…").clicked() {
                                let dialog = rfd::AsyncFileDialog::new();
                                self.open_dialog(&ctx, DialogKind::OpenFiles, async move {
                                    dialog.pick_files().await.unwrap_or_default()
                                });
                            }
                            if ui.button("Open Folder…").clicked() {
                                let dialog = rfd::AsyncFileDialog::new();
                                self.open_dialog(&ctx, DialogKind::OpenFolder, async move {
                                    dialog.pick_folder().await.into_iter().collect()
                                });
                            }
                        });
                    });
                });
            });
            return;
        }

        egui::Panel::left("file_list")
            .resizable(true)
            .default_size(270.0)
            .min_size(180.0)
            .max_size(420.0)
            .show(ui, |ui| {
                if hovering {
                    ui.colored_label(COLOR_TRUSTED, "Drop to add files…");
                    ui.separator();
                }
                egui::ScrollArea::vertical()
                    .id_salt("file_list_scroll")
                    .show(ui, |ui| {
                        let mut clicked = None;
                        for entry in &self.files {
                            let is_selected = self.selected.as_ref() == Some(&entry.path);
                            let (dot, color) = status_badge(&entry.status);
                            ui.horizontal(|ui| {
                                if matches!(entry.status, FileStatus::Pending) {
                                    ui.spinner();
                                } else {
                                    ui.colored_label(color, dot);
                                }
                                let response = ui
                                    .selectable_label(is_selected, entry.display_name())
                                    .on_hover_text(entry.path.display().to_string());
                                if response.clicked() {
                                    clicked = Some(entry.path.clone());
                                }
                            });
                        }
                        if let Some(path) = clicked {
                            self.selected = Some(path);
                        }
                    });
            });

        egui::CentralPanel::default().show(ui, |ui| {
            self.show_file_detail(ui);
        });
    }

    fn show_file_detail(&mut self, ui: &mut egui::Ui) {
        let Some(selected_path) = self.selected.clone() else {
            ui.centered_and_justified(|ui| {
                ui.colored_label(COLOR_MUTED, "Select a file to inspect");
            });
            return;
        };
        let Some(index) = self.files.iter().position(|e| e.path == selected_path) else {
            self.selected = self.files.first().map(|e| e.path.clone());
            return;
        };

        let locked = self.is_locked();
        let ctx = ui.ctx().clone();
        let path = self.files[index].path.clone();
        let display_name = self.files[index].display_name();
        let writable = significant::is_writable(&path);
        let default_sidecar = significant::sidecar_path(&path);
        let has_sidecar = default_sidecar.is_file();

        let mut action_sign = false;
        let mut action_unsign = false;
        let mut action_restore_default = false;
        let mut action_restore_pick = false;
        let mut action_reverify = false;
        let mut action_remove = false;
        let mut action_trust: Option<String> = None;
        let mut action_untrust: Option<String> = None;
        let mut action_load_ranges = false;

        egui::ScrollArea::vertical()
            .id_salt("detail_scroll")
            .show(ui, |ui| {
                ui.heading(&display_name);
                ui.small(path.display().to_string());
                ui.add_space(8.0);

                match &self.files[index].status {
                    FileStatus::Pending => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Working…");
                        });
                    }
                    FileStatus::Unsigned => {
                        ui.label(egui::RichText::new("Unsigned").strong().color(COLOR_MUTED));
                        ui.label("This file does not carry an embedded C2PA manifest.");
                    }
                    FileStatus::Error(message) => {
                        ui.label(egui::RichText::new("Error").strong().color(COLOR_FAILED));
                        ui.colored_label(COLOR_FAILED, message);
                    }
                    FileStatus::Verified(result) => {
                        let (headline, color) = match (result.intact, result.trusted) {
                            (true, true) => ("Intact & Trusted", COLOR_TRUSTED),
                            (true, false) => ("Intact · Unknown Signer", COLOR_UNKNOWN),
                            (false, _) => ("Content Failed", COLOR_FAILED),
                        };
                        ui.label(egui::RichText::new(headline).strong().color(color));
                        ui.add_space(6.0);

                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            if let Some(id) = &result.fingerprint {
                                let formatted = format!("sha256:{id}");
                                ui.horizontal_wrapped(|ui| {
                                    ui.label("Signer:");
                                    ui.monospace(&formatted);
                                    if ui.button("Copy").clicked() {
                                        ctx.copy_text(formatted.clone());
                                        self.notice = Some(Notice::info("Copied fingerprint"));
                                    }
                                    if result.intact {
                                        if self.trust.has_device(id) {
                                            if ui
                                                .add_enabled(!locked, egui::Button::new("Untrust"))
                                                .clicked()
                                            {
                                                action_untrust = Some(formatted.clone());
                                            }
                                        } else if !result.trusted
                                            && ui
                                                .add_enabled(
                                                    !locked,
                                                    egui::Button::new("Trust this device"),
                                                )
                                                .clicked()
                                        {
                                            action_trust = Some(formatted);
                                        }
                                    }
                                });
                            }
                            if result.trusted
                                && let Some(name) = &result.claimed_name
                            {
                                ui.horizontal(|ui| {
                                    ui.label("Name:");
                                    ui.strong(name);
                                });
                            }
                            if let Some(time) = &result.timestamp {
                                ui.horizontal(|ui| {
                                    ui.label("Signed:");
                                    ui.monospace(time);
                                });
                            }
                            if !result.problems.is_empty() {
                                ui.add_space(4.0);
                                ui.colored_label(COLOR_FAILED, "Problems:");
                                for problem in &result.problems {
                                    ui.colored_label(COLOR_FAILED, format!("• {problem}"));
                                }
                            }
                        });
                    }
                }

                ui.add_space(10.0);
                ui.add_enabled_ui(!locked, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        match &self.files[index].status {
                            FileStatus::Unsigned => {
                                if writable {
                                    if ui.button("Sign").clicked() {
                                        action_sign = true;
                                    }
                                    if has_sidecar && ui.button("Restore (.c2pa)").clicked() {
                                        action_restore_default = true;
                                    }
                                    if ui.button("Restore from…").clicked() {
                                        action_restore_pick = true;
                                    }
                                }
                            }
                            FileStatus::Verified(_) => {
                                if writable {
                                    let unsign_label = if self.discard_on_unsign {
                                        "Unsign (discard)"
                                    } else {
                                        "Unsign (save .c2pa)"
                                    };
                                    if ui.button(unsign_label).clicked() {
                                        action_unsign = true;
                                    }
                                }
                            }
                            FileStatus::Pending | FileStatus::Error(_) => {}
                        }
                        if ui.button("Re-verify").clicked() {
                            action_reverify = true;
                        }
                        if ui.button("Remove from list").clicked() {
                            action_remove = true;
                        }
                    });
                });

                if !writable {
                    ui.add_space(4.0);
                    ui.colored_label(COLOR_MUTED, "Read-only format: verification only.");
                }

                if matches!(self.files[index].status, FileStatus::Verified(_)) {
                    ui.add_space(10.0);
                    egui::CollapsingHeader::new("Manifest details")
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(!locked, egui::Button::new("Read byte ranges"))
                                    .clicked()
                                {
                                    action_load_ranges = true;
                                }
                                if ui.button("Copy JSON").clicked()
                                    && let FileStatus::Verified(result) = &self.files[index].status
                                {
                                    ctx.copy_text(result.report.clone());
                                    self.notice = Some(Notice::info("Copied C2PA JSON report"));
                                }
                            });

                            if let Some(ranges_res) = &self.files[index].ranges {
                                ui.add_space(4.0);
                                match ranges_res {
                                    Ok(Some(ranges)) => {
                                        ui.label("Manifest byte ranges (start length):");
                                        for range in ranges {
                                            ui.monospace(format!(
                                                "{} {}",
                                                range.start,
                                                range.end - range.start
                                            ));
                                        }
                                    }
                                    Ok(None) => {
                                        ui.small("No manifest ranges found.");
                                    }
                                    Err(err) => {
                                        ui.colored_label(COLOR_MUTED, err);
                                    }
                                }
                            }

                            if self.files[index].pretty_json.is_none()
                                && let FileStatus::Verified(result) = &self.files[index].status
                            {
                                let formatted =
                                    serde_json::from_str::<serde_json::Value>(&result.report)
                                        .and_then(|value| serde_json::to_string_pretty(&value))
                                        .unwrap_or_else(|_| result.report.clone());
                                self.files[index].pretty_json = Some(formatted);
                            }

                            if let Some(json_text) = &self.files[index].pretty_json {
                                ui.add_space(6.0);
                                egui::ScrollArea::both()
                                    .id_salt("json_scroll")
                                    .max_height(260.0)
                                    .show(ui, |ui| {
                                        ui.monospace(json_text);
                                    });
                            }
                        });
                }
            });

        if action_sign {
            self.queue_sign(vec![path]);
        } else if action_unsign {
            self.queue_unsign(path, self.discard_on_unsign, false);
        } else if action_restore_default {
            self.queue_restore(path, default_sidecar);
        } else if action_restore_pick {
            let dialog = rfd::AsyncFileDialog::new().add_filter("C2PA manifest", &["c2pa"]);
            self.open_dialog(&ctx, DialogKind::RestoreManifest(path), async move {
                dialog.pick_file().await.into_iter().collect()
            });
        } else if action_reverify {
            self.queue_verify(vec![path]);
        } else if action_remove {
            self.files.remove(index);
            self.selected = self
                .files
                .get(index)
                .or_else(|| self.files.last())
                .map(|e| e.path.clone());
        } else if let Some(signer) = action_trust {
            self.trust_value(&signer);
        } else if let Some(signer) = action_untrust {
            self.untrust_value(&signer);
        } else if action_load_ranges {
            self.queue_ranges(path);
        }
    }

    fn show_trust_tab(&mut self, ui: &mut egui::Ui) {
        let locked = self.is_locked();
        let ctx = ui.ctx().clone();

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("trust_scroll")
                .show(ui, |ui| {
                    ui.heading("This Device");
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        if let Some(dir) = &self.key_dir {
                            ui.small(format!("Key directory: {}", dir.display()));
                        }
                        if let Some(id) = self.own_fingerprint.clone() {
                            let formatted = format!("sha256:{id}");
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Fingerprint:");
                                ui.monospace(&formatted);
                                if ui.button("Copy").clicked() {
                                    ctx.copy_text(formatted);
                                    self.notice = Some(Notice::info("Copied device fingerprint"));
                                }
                                if ui
                                    .add_enabled(!locked, egui::Button::new("Export CA (.pem)…"))
                                    .clicked()
                                {
                                    let dialog = rfd::AsyncFileDialog::new()
                                        .set_file_name("device-ca.pem")
                                        .add_filter("PEM certificate", &["pem"]);
                                    self.open_dialog(
                                        &ctx,
                                        DialogKind::ExportAuthority,
                                        async move {
                                            dialog.save_file().await.into_iter().collect()
                                        },
                                    );
                                }
                            });
                        } else {
                            ui.colored_label(
                                COLOR_MUTED,
                                "No signing key yet. One is created automatically when you sign, or generate one below.",
                            );
                        }

                        ui.add_space(6.0);
                        ui.add_enabled_ui(!locked, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Certificate name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.key_name_input)
                                        .hint_text("Optional Common Name")
                                        .desired_width(200.0),
                                );
                                if self.own_fingerprint.is_none() {
                                    if ui.button("Generate Key").clicked() {
                                        self.generate_key(false);
                                    }
                                } else if !self.confirm_replace_key {
                                    if ui.button("Replace Key…").clicked() {
                                        self.confirm_replace_key = true;
                                    }
                                } else {
                                    if ui
                                        .button(
                                            egui::RichText::new("Confirm Replace")
                                                .color(COLOR_FAILED),
                                        )
                                        .clicked()
                                    {
                                        self.generate_key(true);
                                    }
                                    if ui.button("Cancel").clicked() {
                                        self.confirm_replace_key = false;
                                    }
                                }
                            });
                        });
                    });

                    ui.add_space(12.0);
                    ui.heading("Trusted Devices");
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.add_enabled_ui(!locked, |ui| {
                            ui.horizontal(|ui| {
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut self.device_input)
                                        .hint_text("sha256:…")
                                        .desired_width(420.0),
                                );
                                let submit = ui.button("Trust Device").clicked()
                                    || (response.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                                if submit && !self.device_input.trim().is_empty() {
                                    let value = self.device_input.trim().to_owned();
                                    self.device_input.clear();
                                    self.trust_value(&value);
                                }
                            });
                        });

                        let devices: Vec<String> = self.trust.devices().iter().cloned().collect();
                        if devices.is_empty() {
                            ui.colored_label(COLOR_MUTED, "No trusted devices.");
                        } else {
                            let mut remove_id = None;
                            for id in devices {
                                let formatted = format!("sha256:{id}");
                                ui.horizontal(|ui| {
                                    ui.monospace(&formatted);
                                    if ui.button("Copy").clicked() {
                                        ctx.copy_text(formatted.clone());
                                        self.notice = Some(Notice::info("Copied fingerprint"));
                                    }
                                    if ui
                                        .add_enabled(!locked, egui::Button::new("Remove"))
                                        .clicked()
                                    {
                                        remove_id = Some(formatted);
                                    }
                                });
                            }
                            if let Some(target) = remove_id {
                                self.untrust_value(&target);
                            }
                        }
                    });

                    ui.add_space(12.0);
                    ui.heading("Trusted Certificate Authorities");
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.add_enabled_ui(!locked, |ui| {
                            if ui.button("Import PEM…").clicked() {
                                let dialog = rfd::AsyncFileDialog::new()
                                    .add_filter("PEM certificate", &["pem", "crt", "cer"]);
                                self.open_dialog(&ctx, DialogKind::ImportAuthority, async move {
                                    dialog.pick_file().await.into_iter().collect()
                                });
                            }
                        });

                        let authorities = self.authority_fingerprints.clone();
                        if authorities.is_empty() {
                            ui.colored_label(COLOR_MUTED, "No trusted certificate authorities.");
                        } else {
                            let mut remove_id = None;
                            for id in authorities {
                                let formatted = format!("sha256:{id}");
                                ui.horizontal(|ui| {
                                    ui.monospace(&formatted);
                                    if ui.button("Copy").clicked() {
                                        ctx.copy_text(formatted.clone());
                                        self.notice = Some(Notice::info("Copied fingerprint"));
                                    }
                                    if ui
                                        .add_enabled(!locked, egui::Button::new("Remove"))
                                        .clicked()
                                    {
                                        remove_id = Some(formatted);
                                    }
                                });
                            }
                            if let Some(target) = remove_id {
                                self.untrust_value(&target);
                            }
                        }
                    });
                });
        });
    }
}

impl eframe::App for SignificantApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.poll_dialog();
        self.handle_dropped_files(ui.ctx());

        if self.busy.is_some() {
            ui.ctx().request_repaint_after(REPAINT_INTERVAL);
        }

        self.show_header(ui);
        self.show_notice_bar(ui);

        match self.tab {
            Tab::Files => self.show_files_tab(ui),
            Tab::Trust => self.show_trust_tab(ui),
        }
    }
}

fn status_badge(status: &FileStatus) -> (&'static str, egui::Color32) {
    match status {
        FileStatus::Pending => ("…", COLOR_MUTED),
        FileStatus::Unsigned => ("○", COLOR_MUTED),
        FileStatus::Error(_) => ("●", COLOR_FAILED),
        FileStatus::Verified(result) => match (result.intact, result.trusted) {
            (true, true) => ("●", COLOR_TRUSTED),
            (true, false) => ("●", COLOR_UNKNOWN),
            (false, _) => ("●", COLOR_FAILED),
        },
    }
}

fn collect_supported_files(dir: &Path, seen: &mut BTreeSet<PathBuf>, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    children.sort();
    for path in children {
        if path.is_dir() {
            collect_supported_files(&path, seen, out);
        } else if path.is_file() && significant::is_supported(&path) && seen.insert(path.clone()) {
            out.push(path);
        }
    }
}

fn verify_status(path: &Path, trust: &Trust) -> FileStatus {
    match significant::verify_with(path, trust) {
        Ok(Some(result)) => FileStatus::Verified(Box::new(result)),
        Ok(None) => FileStatus::Unsigned,
        Err(error) => FileStatus::Error(error.to_string()),
    }
}

fn spawn_worker(rx: Receiver<WorkKind>, tx: Sender<WorkEvent>, ctx: egui::Context) {
    thread::spawn(move || {
        while let Ok(job) = rx.recv() {
            match job {
                WorkKind::Verify(paths, trust) => {
                    let total = paths.len();
                    for (index, path) in paths.into_iter().enumerate() {
                        let _ = tx.send(WorkEvent::Progress {
                            label: "Verifying".to_owned(),
                            done: index + 1,
                            total,
                        });
                        let status = verify_status(&path, &trust);
                        let _ = tx.send(WorkEvent::FileStatus { path, status });
                        ctx.request_repaint();
                    }
                }
                WorkKind::Sign {
                    paths,
                    key_dir,
                    options,
                    trust,
                } => match FileKey::load_or_create(&key_dir) {
                    Ok((key, created)) => {
                        if let Some(id) = created {
                            let _ = tx.send(WorkEvent::KeyCreated(id));
                        }
                        let key: Arc<dyn DeviceKey> = Arc::new(key);
                        let total = paths.len();
                        let mut signed = 0usize;
                        for (index, path) in paths.into_iter().enumerate() {
                            let _ = tx.send(WorkEvent::Progress {
                                label: "Signing".to_owned(),
                                done: index + 1,
                                total,
                            });
                            let status =
                                match significant::sign_with(&path, Arc::clone(&key), &options) {
                                    Ok(()) => {
                                        signed += 1;
                                        verify_status(&path, &trust)
                                    }
                                    Err(error) => FileStatus::Error(error.to_string()),
                                };
                            let _ = tx.send(WorkEvent::FileStatus { path, status });
                            ctx.request_repaint();
                        }
                        if signed > 0 {
                            let _ = tx.send(WorkEvent::Notice(Notice::info(format!(
                                "Signed {signed} file(s)"
                            ))));
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        for path in paths {
                            let _ = tx.send(WorkEvent::FileStatus {
                                path,
                                status: FileStatus::Error(message.clone()),
                            });
                        }
                        let _ = tx.send(WorkEvent::Notice(Notice::error(message)));
                    }
                },
                WorkKind::Unsign {
                    path,
                    discard,
                    force,
                    trust,
                } => {
                    let sidecar = (!discard).then(|| significant::sidecar_path(&path));
                    let status = match significant::unsign(&path, sidecar.as_deref(), force) {
                        Ok(removed) => {
                            let msg = if !removed {
                                "File had no signature".to_owned()
                            } else if let Some(sidecar) = &sidecar {
                                format!("Unsigned; manifest saved to {}", sidecar.display())
                            } else {
                                "Unsigned (manifest discarded)".to_owned()
                            };
                            let _ = tx.send(WorkEvent::Notice(Notice::info(msg)));
                            verify_status(&path, &trust)
                        }
                        Err(error) => {
                            let _ = tx.send(WorkEvent::Notice(Notice::error(error.to_string())));
                            verify_status(&path, &trust)
                        }
                    };
                    let _ = tx.send(WorkEvent::FileStatus { path, status });
                }
                WorkKind::Restore {
                    path,
                    manifest,
                    trust,
                } => {
                    let status = match significant::restore(&path, &manifest) {
                        Ok(()) => {
                            let _ = tx.send(WorkEvent::Notice(Notice::info(format!(
                                "Restored signature on {}",
                                path.display()
                            ))));
                            verify_status(&path, &trust)
                        }
                        Err(error) => {
                            let _ = tx.send(WorkEvent::Notice(Notice::error(error.to_string())));
                            verify_status(&path, &trust)
                        }
                    };
                    let _ = tx.send(WorkEvent::FileStatus { path, status });
                }
                WorkKind::Ranges(path) => {
                    let result =
                        significant::manifest_ranges(&path).map_err(|error| error.to_string());
                    let _ = tx.send(WorkEvent::Ranges { path, result });
                }
            }
            let _ = tx.send(WorkEvent::BatchDone);
            ctx.request_repaint();
        }
    });
}

/// Runs a future to completion on the current thread (used for waiting on async
/// file dialogs off the UI thread without pulling in an async runtime).
fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(thread::Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut context = TaskContext::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}
