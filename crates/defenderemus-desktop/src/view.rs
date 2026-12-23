#![forbid(unsafe_code)]

use crate::{AuditBar, Dashboard, Metric, ResultRow};
use defenderemus::desktop::{self, Page, Query, Scan, Summary};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::{
    cell::{Cell, RefCell},
    io,
    path::PathBuf,
    rc::Rc,
    sync::mpsc::Sender,
    thread,
};

const PAGE_SIZE: i64 = 100;
const CATEGORIES: &[&str] = &[
    "",
    "audit",
    "finding",
    "check",
    "package",
    "triage",
    "lan",
    "investigation",
    "exploitability",
    "exploitability_finding",
    "k8s_software",
    "k8s_image",
    "k8s_exposure",
];

pub(crate) enum Message {
    Opened(io::Result<Summary>),
    Refreshed(io::Result<Summary>),
    Page(u64, io::Result<Page>),
    Document(i64, io::Result<String>),
    Compared(io::Result<String>),
    Exported(io::Result<()>),
    Scanned(io::Result<()>),
    Error(String),
}

pub(crate) struct Controller {
    path: PathBuf,
    sender: Sender<Message>,
    query: RefCell<Query>,
    revision: Cell<u64>,
}

impl Controller {
    pub(crate) fn new(path: PathBuf, sender: Sender<Message>) -> Self {
        Self {
            path,
            sender,
            query: RefCell::default(),
            revision: Cell::new(0),
        }
    }

    fn background(&self, operation: impl FnOnce(PathBuf) -> Message + Send + 'static) {
        let path = self.path.clone();
        let sender = self.sender.clone();
        if let Err(error) = thread::Builder::new()
            .name("defenderemus-worker".into())
            .spawn(move || {
                let _ = sender.send(operation(path));
            })
        {
            let _ = self.sender.send(Message::Error(error.to_string()));
        }
    }

    pub(crate) fn open_database(&self) {
        self.background(|path| {
            Message::Opened(desktop::initialize(&path).and_then(|()| desktop::summary(&path)))
        });
    }

    fn refresh(&self, ui: &Dashboard) {
        self.background(|path| Message::Refreshed(desktop::summary(&path)));
        let query = self.query.borrow().clone();
        self.load_page(ui, query);
    }

    pub(crate) fn connect(self: &Rc<Self>, ui: &Dashboard) {
        let weak = ui.as_weak();
        let controller = Rc::clone(self);
        ui.on_search(move |direction| {
            if let Some(ui) = weak.upgrade() {
                controller.search(&ui, direction);
            }
        });

        let weak = ui.as_weak();
        let controller = Rc::clone(self);
        ui.on_refresh(move || {
            if let Some(ui) = weak.upgrade() {
                controller.refresh(&ui);
            }
        });

        let weak = ui.as_weak();
        let controller = Rc::clone(self);
        ui.on_open_audit(move |id| {
            if let Some(ui) = weak.upgrade() {
                ui.set_audit_filter(id);
                ui.set_search_text(SharedString::default());
                ui.set_category(0);
                ui.set_section(1);
                controller.search(&ui, 0);
            }
        });

        let weak = ui.as_weak();
        let controller = Rc::clone(self);
        ui.on_select(move |key, title, kind, report| {
            if let Some(ui) = weak.upgrade() {
                controller.select(&ui, key, title, &kind, &report);
            }
        });

        let controller = Rc::clone(self);
        let weak = ui.as_weak();
        ui.on_compare(move |older, newer| {
            if let Some(ui) = weak.upgrade() {
                controller.compare(&ui, &older, &newer);
            }
        });

        let controller = Rc::clone(self);
        let weak = ui.as_weak();
        ui.on_export_file(move |json, path| {
            if let Some(ui) = weak.upgrade() {
                controller.export(&ui, json, &path);
            }
        });

        let controller = Rc::clone(self);
        let weak = ui.as_weak();
        ui.on_run_scan(move |kind, first, second, third, protocol| {
            if let Some(ui) = weak.upgrade() {
                controller.scan(&ui, kind, &first, &second, &third, protocol);
            }
        });
    }

    fn search(&self, ui: &Dashboard, direction: i32) {
        if !ui.get_ready() {
            return;
        }
        let query = if direction == 0 {
            let filter = ui.get_audit_filter();
            let report_id = match optional_id(&filter) {
                Ok(result) => result,
                Err(error) => {
                    ui.set_status(error.into());
                    return;
                }
            };
            let category = usize::try_from(ui.get_category())
                .ok()
                .and_then(|index| CATEGORIES.get(index))
                .copied()
                .unwrap_or_default();
            Query {
                text: ui.get_search_text().to_string(),
                category: category.into(),
                report_id,
                advanced: ui.get_advanced(),
                newest_first: ui.get_newest(),
                offset: 0,
            }
        } else {
            let mut query = self.query.borrow().clone();
            query.offset = (query.offset + i64::from(direction) * PAGE_SIZE).max(0);
            query
        };
        self.load_page(ui, query);
    }

    fn load_page(&self, ui: &Dashboard, query: Query) {
        *self.query.borrow_mut() = query.clone();
        let revision = self.revision.get().wrapping_add(1);
        self.revision.set(revision);
        ui.set_previous(false);
        ui.set_next(false);
        ui.set_page_label("Searching…".into());
        self.background(move |path| Message::Page(revision, desktop::search(&path, &query)));
    }

    fn select(
        &self,
        ui: &Dashboard,
        key: SharedString,
        title: SharedString,
        kind: &str,
        report: &str,
    ) {
        let Ok(id) = key.parse::<i64>() else { return };
        ui.set_selected_key(key);
        ui.set_detail_title(title);
        ui.set_detail_caption(format!("{kind} · Report #{report}").into());
        ui.set_detail("Loading record…".into());
        self.background(move |path| Message::Document(id, desktop::document(&path, id)));
    }

    fn compare(&self, ui: &Dashboard, older: &str, newer: &str) {
        if let (Ok(Some(older)), Ok(Some(newer))) = (optional_id(older), optional_id(newer)) {
            ui.set_comparison("Comparing audits…".into());
            self.background(move |path| Message::Compared(desktop::compare(&path, older, newer)));
        } else {
            ui.set_comparison("Enter two positive host audit IDs.".into());
        }
    }

    fn export(&self, ui: &Dashboard, json: bool, path: &str) {
        if path.trim().is_empty() {
            ui.set_status("Enter a new file path for the export.".into());
            return;
        }
        let output = PathBuf::from(path.trim());
        let id = ui.get_selected_key().parse::<i64>().ok();
        let query = self.query.borrow().clone();
        self.background(move |database| {
            Message::Exported(if json {
                id.ok_or_else(|| io::Error::other("Select a record to export."))
                    .and_then(|id| desktop::export_json(&database, id, &output))
            } else {
                desktop::export_csv(&database, &query, &output)
            })
        });
    }

    fn scan(
        &self,
        ui: &Dashboard,
        kind: i32,
        first: &str,
        second: &str,
        third: &str,
        protocol: i32,
    ) {
        if ui.get_busy_scan() {
            return;
        }
        let first = first.trim().to_owned();
        let second = second.trim().to_owned();
        let scan = match kind {
            0 => Scan::Localhost {
                ssh_ports: first,
                tls_ports: second,
            },
            1 => Scan::Kubernetes { registries: first },
            2 => Scan::LanDiscovery {
                interface: first,
                source: second,
            },
            3 => Scan::LanCapture {
                interface: first,
                source: second,
            },
            4 => Scan::LanCrypto {
                interface: first,
                target: second,
                protocol: if protocol == 0 { "tls" } else { "ssh" }.into(),
                server_name: third.trim().to_owned(),
            },
            5 => Scan::Github { owner: first },
            6 => Scan::Forgejo {
                host: first,
                owner: second,
                organization: protocol == 1,
            },
            7 => Scan::LocalRepositories { root: first },
            8 => Scan::Exploitability {
                interface: first,
                target: second,
                ports: if third.trim().is_empty() {
                    "22,80,443,8080,8443".to_owned()
                } else {
                    third.to_owned()
                },
                profile: match protocol {
                    0 => "inventory".to_owned(),
                    1 => "fingerprint".to_owned(),
                    _ => "safe".to_owned(),
                },
            },
            _ => return,
        };
        ui.set_busy_scan(true);
        ui.set_status("Scan running. You can continue reviewing saved reports.".into());
        self.background(move |path| Message::Scanned(desktop::scan(&path, scan)));
    }

    pub(crate) fn apply(&self, ui: &Dashboard, message: Message) {
        match message {
            Message::Opened(Ok(summary)) => {
                ui.set_ready(true);
                ui.set_status("Database ready".into());
                show_summary(ui, summary);
            }
            Message::Refreshed(Ok(summary)) => show_summary(ui, summary),
            Message::Opened(Err(error))
            | Message::Refreshed(Err(error))
            | Message::Exported(Err(error)) => set_error(ui, &error),
            Message::Page(revision, result) if revision == self.revision.get() => match result {
                Ok(page) => show_page(ui, page, self.query.borrow().offset),
                Err(error) => {
                    ui.set_page_label("Search failed".into());
                    ui.set_results(ModelRc::default());
                    set_error(ui, &error);
                }
            },
            Message::Document(id, result) if ui.get_selected_key().parse::<i64>() == Ok(id) => {
                let detail = result.unwrap_or_else(|error| error.to_string());
                let preview = if detail.len() > 120_000 {
                    format!(
                        "{}\n\nPreview truncated. Export record JSON for the full report.",
                        &detail[..detail.floor_char_boundary(120_000)]
                    )
                } else {
                    detail
                };
                ui.set_detail(preview.into());
            }
            Message::Compared(result) => {
                ui.set_comparison(result.unwrap_or_else(|error| error.to_string()).into());
            }
            Message::Exported(Ok(())) => ui.set_status("Report exported".into()),
            Message::Scanned(result) => {
                ui.set_busy_scan(false);
                if let Err(error) = result {
                    set_error(ui, &error);
                } else {
                    ui.set_status("Scan finished and saved to the database".into());
                    self.refresh(ui);
                }
            }
            Message::Error(error) => {
                ui.set_busy_scan(false);
                ui.set_status(error.into());
            }
            Message::Page(..) | Message::Document(..) => (),
        }
    }
}

fn optional_id(text: &str) -> Result<Option<i64>, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        Ok(None)
    } else {
        text.parse::<i64>()
            .ok()
            .filter(|&id| id > 0)
            .map(Some)
            .ok_or("Enter a positive host audit ID.")
    }
}

fn set_error(ui: &Dashboard, error: &io::Error) {
    ui.set_status(error.to_string().replace('\n', " ").into());
}

fn model<T: Clone + 'static>(items: impl Iterator<Item = T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items.collect::<Vec<_>>()))
}

fn show_page(ui: &Dashboard, page: Page, offset: i64) {
    let last = offset + i64::try_from(page.documents.len()).unwrap_or_default();
    ui.set_page_label(if page.documents.is_empty() {
        "0 results".into()
    } else {
        format!("{}–{last} of {}", offset + 1, page.total).into()
    });
    ui.set_previous(offset > 0);
    ui.set_next(last < page.total && !page.documents.is_empty());
    ui.set_results(model(page.documents.into_iter().map(|row| ResultRow {
        key: row.id.to_string().into(),
        kind: row.category.into(),
        report: row.report_id.to_string().into(),
        title: row.title.into(),
        subtitle: row.summary.into(),
        date: row.date.into(),
    })));
}

fn show_summary(ui: &Dashboard, summary: Summary) {
    let metrics = [
        ("Host audits", "audit"),
        ("Findings", "finding"),
        ("Packages", "package"),
        ("LAN scans", "lan"),
        ("Investigations", "investigation"),
        ("Exploitability scans", "exploitability"),
    ];
    ui.set_metrics(model(metrics.into_iter().map(|(label, category)| {
        Metric {
            label: label.into(),
            value: summary
                .counts
                .iter()
                .find(|(kind, _)| kind == category)
                .map_or(0, |(_, count)| *count)
                .to_string()
                .into(),
        }
    })));
    ui.set_check_summary(
        summary
            .check_outcomes
            .iter()
            .map(|(status, count)| format!("{} {}", count, status.replace('_', " ")))
            .collect::<Vec<_>>()
            .join("  ·  ")
            .into(),
    );
    let outcome = |name: &str| {
        summary
            .kubernetes_outcomes
            .iter()
            .find(|(kind, _)| kind == name)
            .map_or(0, |(_, n)| *n)
    };
    ui.set_kubernetes_summary(if summary.kubernetes_outcomes.is_empty() {
        "No Kubernetes scan records".into()
    } else {
        format!("{} component updates  ·  {} image updates  ·  {} TLS-configured exposures  ·  {} SSH hints",
            outcome("k8s_software:update_available"), outcome("k8s_image:update_available"),
            outcome("k8s_exposure:tls_configured") + outcome("k8s_exposure:tls_passthrough_configured"),
            outcome("k8s_exposure:ssh_hint")).into()
    });
    let max = summary
        .recent_audits
        .iter()
        .map(|audit| audit.findings)
        .max()
        .unwrap_or(0)
        .max(1);
    ui.set_trend(model(summary.recent_audits.into_iter().map(|audit| {
        AuditBar {
            id: audit.audit_id.to_string().into(),
            date: audit.date.into(),
            host: audit.hostname.into(),
            findings: audit.findings.to_string().into(),
            gaps: audit.gaps.to_string().into(),
            fraction: f32::from(
                u16::try_from(audit.findings.saturating_mul(1000) / max).unwrap_or(1000),
            ) / 1000.,
        }
    })));
}

#[cfg(test)]
mod tests {
    use super::CATEGORIES;
    use defenderemus::desktop::{Scan, scan};

    #[test]
    fn exposes_exploitability_categories_in_search() {
        assert!(CATEGORIES.contains(&"exploitability"));
        assert!(CATEGORIES.contains(&"exploitability_finding"));
    }

    #[test]
    fn desktop_exploitability_scan_uses_cli_validation() {
        let error = scan(
            std::path::Path::new("/nonexistent/defenderemus.sqlite3"),
            Scan::Exploitability {
                interface: "unused0".to_owned(),
                target: "192.0.2.5".to_owned(),
                ports: "80".to_owned(),
                profile: "safe".to_owned(),
            },
        )
        .expect_err("unused interface must be rejected before network collection");
        // LAN access is refused off Linux before the interface is looked up.
        let expected = if cfg!(target_os = "linux") {
            "Ethernet interface"
        } else {
            "requires Linux"
        };
        assert!(error.to_string().contains(expected), "{error}");
    }
}
