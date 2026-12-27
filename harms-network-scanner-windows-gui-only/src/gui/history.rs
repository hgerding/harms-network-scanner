use std::cell::Cell;

use harms_network_scanner_windows_gui_only::json::Json;
use harms_network_scanner_windows_gui_only::ports::PortSet;
use harms_network_scanner_windows_gui_only::{
    APP_NAME, Error, Liveness, Proto, Result, ScanRecord, ScanStatus, compare, report,
};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONINFORMATION;

use super::device::{SHOW, Show};
use super::look::{self, BAD, GOOD, MUTED, PAGE, Surface};
use super::scan::combo;
use super::win::{Control, Table, TableRow, ask, ask_where_to_save, message};
use super::{App, CARD, EDGE, GAP, Layout, PAD, button, device, id, label};

/// The newest ones; the command line can list any number.
const MOST_SCANS: usize = 5000;
const TICK_TWO: &str = "Tick two scans to compare";

/// What the History page shows in place of the list.
#[derive(Clone, Copy, PartialEq)]
pub enum View {
    Scan(i64),
    /// What is different in the second scan.
    Changes(i64, i64),
}

pub struct HistoryPage {
    heading: Control,
    pub scans: Table,
    compare: Control,
    pub view: Cell<Option<View>>,
    back: Control,
    title: Control,
    summary: Control,
    /// Compare with the one before, with the original, make it the original, export twice, scan again.
    actions: [Control; 6],
    pub only_open: Control,
    pub adapters: Control,
    pub search: Control,
    show: [Control; 2],
    pub details: Table,
    /// What the comparison buttons would compare this scan with: the last one and the original.
    older: Cell<(Option<i64>, Option<i64>)>,
}

impl HistoryPage {
    pub fn new(page: HWND) -> Self {
        let new = Self {
            heading: label(page, "Saved scans", id::HEADING),
            compare: button(page, TICK_TWO, id::COMPARE_TWO),
            scans: Table::new(page, id::SCANS, "Saved scans", false).with_ticks(),
            view: Cell::new(None),
            back: button(page, "\u{2190} &All scans", id::BACK),
            title: label(page, "", id::HEADING),
            summary: label(page, "", id::MUTED),
            actions: [
                button(page, "&What changed?", id::COMPARE_LAST),
                button(page, "Since the &original", id::COMPARE_ORIGINAL),
                button(page, "&Keep as original", id::MARK_ORIGINAL),
                button(page, "Export CS&V…", id::EXPORT_CSV),
                button(page, "Export &JSON…", id::EXPORT_JSON),
                button(page, "Scan a&gain…", id::USE_AGAIN),
            ],
            only_open: super::only_open(page),
            adapters: super::show_adapters(page),
            show: [label(page, "Show", id::LABEL), combo(page, id::COMPARE_CHOICE, false)],
            search: super::search(page, "Search these devices"),
            details: Table::new(page, id::DETAILS, "Devices", true).by_device(),
            older: Cell::default(),
        };
        new.show[1].set_items(&SHOW.map(|s| s.1));
        new.show[1].choose(1);
        new.scans.set_columns(&[
            ("", 0),
            ("Started", 18),
            ("Name", 34),
            ("Site", 14),
            ("Status", 12),
            ("Alive", 7),
            ("Open", 7),
            ("Original", 8),
            ("", 0),
        ]);
        new.scans.set_empty_text("No scans are saved yet. Start one on the Scan page.");
        new
    }
}

impl App {
    pub fn arrange_history(&self, to: &Layout, (width, height): (i32, i32)) {
        let p = &self.history;
        let (x, inner) = (EDGE + PAD, width - 2 * PAD);
        let view = p.view.get();
        let list = [p.heading, p.compare, p.scans.control, self.search[1], self.page_help[1]];
        list.iter().for_each(|control| control.show(view.is_none()));
        let details = [p.back, p.title, p.summary, p.only_open, p.adapters, p.search, p.details.control];
        details.iter().for_each(|control| control.show(view.is_some()));
        let cards = if view.is_none() {
            let table = p.scans.height(height - CARD - 52 - PAD);
            self.put_heading(to, 1, p.heading, &[p.compare], width);
            to.put(p.scans.control, x, CARD + 52, inner, table);
            p.scans.fit();
            [p.actions.as_slice(), &p.show].concat().iter().for_each(|control| control.show(false));
            vec![to.area(EDGE, CARD, width, 52 + table + PAD)]
        } else {
            to.row(EDGE, CARD, 32, &[p.back]);
            let top = CARD + 32 + 14;
            let one = matches!(view, Some(View::Scan(_)));
            let (last, first) = p.older.get();
            let wanted = [one && last.is_some(), one && first.is_some(), one, one, one, one];
            p.actions.iter().zip(wanted).for_each(|(control, wanted)| control.show(wanted));
            let actions: Vec<Control> = p.actions.iter().zip(wanted).filter(|a| a.1).map(|a| *a.0).collect();
            let start = to.row_right(x + inner, top + 12, 32, &actions);
            to.put(p.title, x, top + 17, start - x - 12, 22);
            let tall = to.units(p.summary.text_height(to.px(inner))).min(80);
            to.put(p.summary, x, top + 52, inner, tall);
            let upper = 52 + tall + PAD;
            let mut cards = vec![to.area(EDGE, top, width, upper)];

            let top = top + upper + GAP;
            let mut at = to.row(x, top + 15, 24, &[p.only_open, p.adapters]);
            p.show.iter().for_each(|control| control.show(!one));
            if !one {
                to.put(p.show[0], at + 4, top + 19, 36, 18);
                to.put(p.show[1], at + 42, top + 12, 190, 240);
                at += 42 + 190 + 12;
            }
            to.put(p.search, at, top + 12, 280.min(x + inner - at), 30);
            let table = p.details.height(height - top - 54 - PAD);
            to.put(p.details.control, x, top + 54, inner, table);
            p.details.fit();
            cards.push(to.area(EDGE, top, width, 54 + table + PAD));
            cards
        };
        look::set_surface(self.pages[1], Surface { back: PAGE, cards, lines: Vec::new() });
    }

    pub fn show_scans(&self) {
        let Some(scans) = self.told(self.store.scans(MOST_SCANS)) else { return };
        let rows = scans
            .into_iter()
            .map(|s| TableRow {
                id: s.id,
                cells: vec![
                    String::new(),
                    s.started_at.local(),
                    s.name,
                    s.site,
                    s.status.to_string(),
                    s.alive.to_string(),
                    s.open.to_string(),
                    if s.original { "original" } else { "" }.into(),
                    String::new(),
                ],
                color: Some(match s.status {
                    ScanStatus::Complete => (4, GOOD),
                    ScanStatus::Running => (4, MUTED),
                    _ => (4, BAD),
                }),
                buttons: vec!["Open", "Delete"],
                ..Default::default()
            })
            .collect();
        self.history.scans.set_rows(rows, true);
        self.enable_compare();
        self.refresh_details();
        self.arrange();
    }

    pub fn enable_compare(&self) {
        let two = self.history.scans.ticked().len() == 2;
        self.history.compare.set_text(if two { "&Compare the two" } else { TICK_TWO });
        self.history.compare.enable(two);
        self.arrange();
    }

    /// Shows one scan, a comparison, or with `None` the list again.
    pub fn view(&self, view: Option<View>) {
        self.history.search.set_text("");
        self.history.view.set(view);
        self.refresh_details();
        self.arrange();
        if view.is_some() { self.history.back.focus() } else { self.history.scans.control.focus() }
    }

    fn show_scan(&self, id: i64) {
        let p = &self.history;
        let found = self
            .store
            .scan(id)
            .and_then(|scan| Ok((scan, self.store.previous_scan(id)?, self.store.original_scan(id)?)));
        // It may have been deleted meanwhile.
        let Ok((scan, last, first)) = found else { return p.view.set(None) };
        p.older.set((last, first));
        p.actions[2].set_text(if scan.summary.original { "Not the original" } else { "&Keep as original" });
        p.title.set_text(&format!("Scan {id}: {}", scan.summary.name));
        p.summary.set_text(&format!("{}{}", describe(&scan), self.site_of(&scan)));
        p.details.set_empty_text("No device answered.");
        let only_open = self.settings.borrow().only_open;
        let (rows, hidden) = device::listed(only_open, |only| device::rows(&scan, None, Show::Everything, only));
        self.tell_hidden(p.only_open, hidden);
        let mut about = device::adapters(&scan, None, &self.makers.borrow());
        about.others = device::other_ports(&scan);
        self.show_devices(&p.details, rows, &about, false);
    }

    fn show_changes(&self, before: i64, after: i64) {
        let both = self.store.scan(before).and_then(|before| Ok((before, self.store.scan(after)?)));
        let Ok((before, after)) = both else { return self.history.view.set(None) };
        let diff = compare::compare(&before, &after);
        let mut text = device::headline(&diff, &before);
        if before.summary.targets != after.summary.targets || before.summary.site != after.summary.site {
            text.push_str(" They are not of the same target.");
        }
        if diff.ports_not_comparable > 0 {
            text.push_str(&format!(" {} ports were checked in only one of them.", diff.ports_not_comparable));
        }
        let p = &self.history;
        p.title.set_text(&format!("What changed in scan {}: {}", after.summary.id, after.summary.name));
        let show = p.show[1].chosen().map_or(Show::Changes, |i| SHOW[i].0);
        let only_open = self.settings.borrow().only_open;
        p.summary.set_text(&text);
        p.details.set_empty_text("Nothing to show here for these two scans.");
        let (rows, hidden) = device::listed(only_open, |only| device::rows(&after, Some(&diff), show, only));
        self.tell_hidden(p.only_open, hidden);
        self.show_devices(&p.details, rows, &device::adapters(&after, Some(&diff), &self.makers.borrow()), false);
    }

    /// Fills the page again, after a choice of what to show has changed.
    pub fn refresh_details(&self) {
        match self.history.view.get() {
            Some(View::Scan(id)) => self.show_scan(id),
            Some(View::Changes(before, after)) => self.show_changes(before, after),
            None => {}
        }
    }

    /// The scan that the page is about.
    fn viewed(&self) -> Option<i64> {
        match self.history.view.get()? {
            View::Scan(id) => Some(id),
            View::Changes(..) => None,
        }
    }

    pub fn compare_viewed(&self, with_original: bool) {
        let (last, first) = self.history.older.get();
        let before = if with_original { first } else { last };
        if let (Some(before), Some(after)) = (before, self.viewed()) {
            self.view(Some(View::Changes(before, after)));
        }
    }

    pub fn compare_two(&self) {
        let mut two = self.history.scans.ticked();
        two.sort_unstable();
        if let [before, after] = two[..] {
            self.view(Some(View::Changes(before, after)));
        }
    }

    pub fn mark_original(&self) {
        let Some(id) = self.viewed() else { return };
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
        let Some(id) = self.viewed() else { return };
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
        let Some(id) = self.viewed() else { return };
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

    pub fn delete_scan(&self, id: i64) {
        if ask(self.main.0, &format!("Delete scan {id} for good?")) {
            self.told(self.store.delete_scan(id));
            self.history.scans.untick(id);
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
