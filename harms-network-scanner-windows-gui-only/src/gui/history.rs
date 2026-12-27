use std::cell::Cell;

use harms_network_scanner_windows_gui_only::json::Json;
use harms_network_scanner_windows_gui_only::ports::PortSet;
use harms_network_scanner_windows_gui_only::{
    APP_NAME, Error, Liveness, Proto, Result, ScanRecord, ScanStatus, compare, report,
};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONINFORMATION;

use super::device::{SHOW, Show};
use super::scan::combo;
use super::win::{BAD, Control, GOOD, MUTED, Table, TableRow, ask, ask_where_to_save, message};
use super::{App, EDGE, Layout, button, device, id, label};

/// The newest ones; the command line can list any number.
const MOST_SCANS: usize = 5000;

pub struct HistoryPage {
    heading: Control,
    hint: Control,
    pub scans: Table,
    actions: [Control; 7],
    summary: Control,
    pub only_open: Control,
    pub adapters: Control,
    show: [Control; 2],
    /// The two scans in the lower list, if it shows a comparison.
    comparing: Cell<Option<(i64, i64)>>,
    pub details: Table,
    /// What the comparison buttons would compare the chosen scan with: the last one and the original.
    older: Cell<(Option<i64>, Option<i64>)>,
}

impl HistoryPage {
    pub fn new(page: HWND) -> Self {
        let new = Self {
            heading: label(page, "Saved scans", id::HEADING),
            hint: label(
                page,
                "Click a scan to see it. Hold Ctrl and click a second one to see what changed between the two.",
                id::MUTED,
            ),
            scans: Table::new(page, id::SCANS, "Saved scans", true),
            actions: [
                button(page, "Changes since the scan &before", id::COMPARE_LAST),
                button(page, "Since the &original", id::COMPARE_ORIGINAL),
                button(page, "&Keep as original", id::MARK_ORIGINAL),
                button(page, "Export CS&V…", id::EXPORT_CSV),
                button(page, "Export &JSON…", id::EXPORT_JSON),
                button(page, "&Delete", id::DELETE_SCAN),
                button(page, "Scan a&gain…", id::USE_AGAIN),
            ],
            summary: label(page, "", id::MUTED),
            show: [label(page, "Show", id::MUTED), combo(page, id::COMPARE_CHOICE, false)],
            comparing: Cell::new(None),
            only_open: super::only_open(page),
            adapters: super::show_adapters(page),
            details: Table::new(page, id::DETAILS, "Details", true),
            older: Cell::default(),
        };
        new.show[1].set_items(&SHOW.map(|s| s.1));
        new.show[1].choose(1);
        new.scans.set_columns(&[
            ("Started", 17),
            ("Name", 27),
            ("Site", 12),
            ("Status", 12),
            ("Alive", 8),
            ("Open ports", 10),
            ("Original", 10),
            ("Number", 8),
        ]);
        new.scans.set_empty_text("No scans are saved yet. Start one on the Scan page.");
        new
    }
}

impl App {
    pub fn arrange_history(&self, to: &Layout, (width, height): (i32, i32)) {
        let p = &self.history;
        to.put(p.heading, EDGE, 18, width - 290, 36);
        to.put(p.hint, EDGE, 58, width, 20);
        let list = (height - 84) * 42 / 100;
        to.put(p.scans.control, EDGE, 84, width, list);
        p.scans.fit();
        let mut x = EDGE;
        let y = 84 + list + 10;
        for (control, wide) in p.actions.into_iter().zip([220, 130, 130, 100, 106, 80, 110]) {
            // Wide windows give the words more room; narrow ones squeeze the first button.
            let wide = if x == EDGE { wide.min(width - 704) } else { wide };
            to.put(control, x, y, wide, 32);
            x += wide + 8;
        }
        to.put(p.summary, EDGE, y + 40, width, 52);
        to.put(p.show[0], EDGE, y + 98, 42, 20);
        to.put(p.show[1], EDGE + 44, y + 94, 180, 240);
        to.put(p.only_open, EDGE + 240, y + 96, 220, 22);
        to.put(p.adapters, EDGE + 470, y + 96, 260, 22);
        to.put(p.details.control, EDGE, y + 126, width, height - (y + 126));
        p.details.fit();
    }

    pub fn show_scans(&self) {
        let Some(scans) = self.told(self.store.scans(MOST_SCANS)) else { return };
        let rows = scans
            .into_iter()
            .map(|s| TableRow {
                id: s.id,
                cells: vec![
                    s.started_at.local(),
                    s.name,
                    s.site,
                    s.status.to_string(),
                    s.alive.to_string(),
                    s.open.to_string(),
                    if s.original { "original" } else { "" }.into(),
                    s.id.to_string(),
                ],
                color: Some(match s.status {
                    ScanStatus::Complete => (3, GOOD),
                    ScanStatus::Running => (3, MUTED),
                    _ => (3, BAD),
                }),
                place: None,
            })
            .collect();
        self.history.scans.set_rows(rows, true);
        // Something to look at from the start: the newest scan.
        if self.history.scans.selected().is_empty() {
            self.history.scans.select(0);
        }
        self.show_chosen_scans();
    }

    /// One scan shows its devices, two show their differences.
    pub fn show_chosen_scans(&self) {
        let p = &self.history;
        let mut chosen = p.scans.selected();
        chosen.sort_unstable();
        p.older.set((None, None));
        p.comparing.set(None);
        p.show[1].enable(false);
        let mut original = false;
        match chosen[..] {
            [id] => {
                let found = self
                    .store
                    .scan(id)
                    .and_then(|scan| Ok((scan, self.store.previous_scan(id)?, self.store.original_scan(id)?)));
                if let Some((scan, last, first)) = self.told(found) {
                    p.older.set((last, first));
                    original = scan.summary.original;
                    p.summary.set_text(&format!("{}{}", describe(&scan), self.site_of(&scan)));
                    p.details.set_empty_text("No device answered.");
                    let rows = device::rows(&scan, None, Show::Everything, self.settings.borrow().only_open);
                    self.show_devices(&p.details, rows, &device::adapters(&scan, None, &self.makers.borrow()), false);
                }
            }
            [before, after] => self.show_changes(before, after),
            _ => {
                let text = if chosen.is_empty() { "" } else { "Choose one or two scans to see them here." };
                p.summary.set_text(text);
                p.details.set_empty_text("");
                p.details.set_rows(Vec::new(), false);
            }
        }
        let one = chosen.len() == 1;
        let (last, first) = p.older.get();
        p.actions[2].set_text(if original { "Not the original" } else { "&Keep as original" });
        for (control, enabled) in
            p.actions.iter().zip([last.is_some(), first.is_some(), one, one, one, !chosen.is_empty(), one])
        {
            control.enable(enabled);
        }
    }

    fn show_changes(&self, before: i64, after: i64) {
        let both = self.store.scan(before).and_then(|before| Ok((before, self.store.scan(after)?)));
        let Some((before, after)) = self.told(both) else { return };
        let diff = compare::compare(&before, &after);
        let mut text = format!("Scan {}. {}", after.summary.id, device::headline(&diff, &before));
        if before.summary.targets != after.summary.targets || before.summary.site != after.summary.site {
            text.push_str(" They are not of the same target.");
        }
        if diff.ports_not_comparable > 0 {
            text.push_str(&format!(" {} ports were checked in only one of them.", diff.ports_not_comparable));
        }
        let p = &self.history;
        p.comparing.set(Some((before.summary.id, after.summary.id)));
        let show = p.show[1].chosen().map_or(Show::Changes, |i| SHOW[i].0);
        let only_open = self.settings.borrow().only_open;
        p.show[1].enable(true);
        p.summary.set_text(&text);
        p.details.set_empty_text("Nothing to show here for these two scans.");
        let rows = device::rows(&after, Some(&diff), show, only_open);
        self.show_devices(&p.details, rows, &device::adapters(&after, Some(&diff), &self.makers.borrow()), false);
    }

    /// The choice of what to show, or of only open ports, has changed.
    pub fn refresh_details(&self) {
        match self.history.comparing.get() {
            Some((before, after)) => self.show_changes(before, after),
            None => self.show_chosen_scans(),
        }
    }

    pub fn compare_chosen(&self, with_original: bool) {
        let (last, first) = self.history.older.get();
        let before = if with_original { first } else { last };
        if let (Some(before), Some(after)) = (before, self.history.scans.selected().first()) {
            self.show_changes(before, *after);
        }
    }

    pub fn mark_original(&self) {
        let Some(id) = self.history.scans.selected().first().copied() else { return };
        let done = self.store.scans(MOST_SCANS).and_then(|scans| {
            let is_original = scans.iter().any(|s| s.id == id && s.original);
            self.store.set_original(id, !is_original)
        });
        if self.told(done).is_some() {
            self.show_scans();
        }
    }

    /// The site with the notes of its profile, which may be newer than the scan.
    fn site_of(&self, scan: &ScanRecord) -> String {
        let settings = &scan.snapshot.settings;
        let profiles = &self.settings.borrow().profiles;
        let notes = profiles.get(&scan.summary.name).map_or(&settings.notes, |profile| &profile.notes);
        let parts: Vec<&str> =
            [&settings.site, notes].into_iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if parts.is_empty() { String::new() } else { format!("\nSite: {}", parts.join(". ").replace('\n', ", ")) }
    }

    /// Puts the settings of a saved scan on the Scan page, to change them, scan again, or save them
    /// as a profile.
    pub fn use_scan_again(&self) {
        let Some(id) = self.history.scans.selected().first().copied() else { return };
        let Some(scan) = self.told(self.store.scan(id)) else { return };
        let mut settings = scan.snapshot.settings;
        let profile = self.settings.borrow().profiles.get(&scan.summary.name).cloned();
        if let Some(profile) = &profile {
            settings.notes.clone_from(&profile.notes);
        }
        self.scan.show_profile_name(if profile.is_some() { &scan.summary.name } else { "" });
        self.fill_form(&settings);
        self.open_page(super::Page::Scan);
    }

    pub fn export(&self, extension: &str) {
        let Some(id) = self.history.scans.selected().first().copied() else { return };
        let Some(path) = ask_where_to_save(self.main.0, &format!("{APP_NAME}-scan-{id}.{extension}"), extension) else {
            return;
        };
        let written: Result<()> = self.store.scan(id).and_then(|scan| {
            // The mark at the start tells Excel that the text is UTF-8.
            let text = if extension == "csv" {
                format!("\u{feff}{}", report::scan_csv(&scan, &self.makers.borrow()))
            } else {
                Json::from(&scan).pretty()
            };
            std::fs::write(&path, text).map_err(Error::from)
        });
        if self.told(written).is_some() {
            message(self.main.0, &format!("Saved to {}", path.display()), MB_ICONINFORMATION);
        }
    }

    pub fn delete_scans(&self) {
        let chosen = self.history.scans.selected();
        let question = match chosen[..] {
            [] => return,
            [id] => format!("Delete scan {id} for good?"),
            _ => format!("Delete these {} scans for good?", chosen.len()),
        };
        if ask(self.main.0, &question) {
            // Stops at the first one that cannot be deleted and says why.
            let _ = self.told(chosen.iter().try_for_each(|id| self.store.delete_scan(*id)));
            self.show_scans();
        }
    }
}

fn describe(scan: &ScanRecord) -> String {
    let (s, options) = (&scan.summary, &scan.snapshot.settings);
    let of = |wanted| scan.results.iter().filter(|h| h.liveness == wanted).count();
    let mut ports = scan.snapshot.tcp_ports.clone();
    if ports.chars().count() > 40 {
        ports = format!("{} ({} ports)", options.tcp, PortSet::parse(&ports, Proto::Tcp).map_or(0, |set| set.count()));
    }
    format!(
        "Scan {} of {}: {} alive, {} silent, {} down. Started by {}.\n\
         TCP {ports}, UDP {}, {} method, {} ms timeout{}.",
        s.id,
        s.targets,
        of(Liveness::Alive),
        of(Liveness::Unknown),
        of(Liveness::Down),
        s.trigger,
        options.udp,
        options.technique,
        options.timeout_ms,
        scan.snapshot.outbound.as_ref().map(|i| format!(", through {i}")).unwrap_or_default()
    )
}
