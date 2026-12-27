use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::Path;
use std::thread::JoinHandle;

use harms_network_scanner_windows_gui_only::backups::{Backup, Kind};
use harms_network_scanner_windows_gui_only::makers::{Makers, SOURCE_NAME};
use harms_network_scanner_windows_gui_only::ports::{LISTS, PortList, PortSet};
use harms_network_scanner_windows_gui_only::settings::Settings;
use harms_network_scanner_windows_gui_only::time::Time;
use harms_network_scanner_windows_gui_only::{DISPLAY_NAME, Error, Proto, Result, backups, report, services};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::look::{self, PAGE, Scroll, Surface};
use super::scan::combo;
use super::win::{
    Control, Table, TableRow, ask, ask_careful, ask_what_to_open, ask_where_to_save, message, open_outside,
};
use super::{App, CARD, EDGE, GAP, Layout, PAD, Page, button, id, label};
use crate::guide::purpose;

const HINT: &str = "A list works for both TCP and UDP, and comes first in both on the Scan page. The lists that come with the \
                    program stay as they are.";
const TICK_HINT: &str = "Click a port to add it to the list, or to take it out again. You can also type any other number \
                         in the fields.";
const START_HINT: &str = "Without the check mark, the Scan page opens the way you left it. Reset on the Scan page goes back to the defaults once.";
const GATEWAY_HINT: &str = "Some firewalls block a computer that scans them, and then it loses the internet or the whole \
                            network. The gateway is filled in under \"Leave out\" on the Scan page, where you can empty \
                            the field to scan it once. Profiles keep what they were saved with.";
const ABOUT: &str = "Every feature is included for everyone. Nothing is locked behind a payment, and nothing ever will \
                     be. If the program saves you time and you would like to say thanks, donations are welcome, but you \
                     never have to.\n\nCopyright (C) 2026 hgerding. Free software under the GNU Affero General Public \
                     License, version 3 or later. It comes without any warranty. See the file LICENSE.";
/// Added to the number of a UDP port to tell its row from the TCP one.
const UDP: i64 = 1 << 16;

/// A field for ports, where nothing means the same ports as the other one.
fn typed(ports: &str) -> String {
    if ports == "none" { String::new() } else { ports.to_string() }
}

fn shown(ports: &str) -> String {
    if ports == "none" { "the same".into() } else { ports.to_string() }
}

pub struct SettingsPage {
    /// This page is taller than the window.
    pub scroll: Scroll,
    /// One for each card.
    headings: [Control; 8],
    start_fresh: Control,
    /// Under the check marks about the start and about the gateway.
    hints: [Control; 2],
    menu: [Control; 2],
    leave_out_gateway: Control,
    /// An explanation, update and import.
    makers: [Control; 3],
    /// An explanation, clear the settings, erase the scans, show the backups.
    start_over: [Control; 4],
    pub backups: Table,
    showing_backups: Cell<bool>,
    places: Control,
    open_folder: Control,
    about: Control,
    about_buttons: [Control; 2],
    update: RefCell<Option<JoinHandle<Result<Makers>>>>,
    list_hint: Control,
    pub lists: Table,
    /// Export and import.
    list_actions: [Control; 2],
    /// Name, TCP and UDP, each a label and its field.
    fields: [Control; 6],
    /// Save, empty the fields, and a list of the program to start from.
    actions: [Control; 3],
    tick_hint: Control,
    /// All ports with a name, to tick those that belong in the list.
    pub ticks: Table,
    /// How far down the lists are, in units.
    lists_at: Cell<i32>,
}

impl SettingsPage {
    pub fn new(page: HWND, settings: &Settings, database: &Path) -> Self {
        let field = |id| {
            let style = WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            Control::new(page, "EDIT", "", style, 0, id)
        };
        let about = |text: &str| label(page, text, id::MUTED);
        let name = |text| label(page, text, id::LABEL);
        let folder = database.with_file_name("");
        let new = Self {
            scroll: Scroll::new(Control(page)),
            headings: [
                "When the program opens",
                "Your router or firewall",
                "Makers of network adapters",
                "Start over",
                "Files",
                "About",
                "My port lists",
                "New list",
            ]
            .map(|text| label(page, text, id::HEADING)),
            start_fresh: check(page, "Start with the defaults, not with the last setup", id::START_FRESH),
            hints: [about(START_HINT), about(GATEWAY_HINT)],
            menu: [name("Menu"), combo(page, id::MENU_PLACE, false)],
            leave_out_gateway: check(page, "Leave out the gateway in new scans", id::LEAVE_OUT_GATEWAY),
            makers: [
                label(page, "", 0),
                button(page, "&Update list…", id::UPDATE_MAKERS),
                button(page, "&Import file…", id::IMPORT_MAKERS),
            ],
            start_over: [
                about("Both ask first and make a backup, which you can restore or delete here."),
                button(page, "Clear settings…", id::CLEAR_SETTINGS),
                button(page, "Erase all scans…", id::ERASE_SCANS),
                button(page, "&Backups…", id::BACKUPS),
            ],
            backups: Table::new(page, id::LISTS, "Backups", false),
            showing_backups: Cell::new(false),
            places: label(page, &format!("Settings, profiles, port lists and saved scans: {}", folder.display()), 0),
            open_folder: button(page, "&Open folder", id::OPEN_FOLDER),
            about: label(page, &format!("{DISPLAY_NAME} {}\n\n{ABOUT}", env!("CARGO_PKG_VERSION")), 0),
            about_buttons: [
                button(page, "Responsible use", id::RESPONSIBLE),
                button(page, "About this program", id::ABOUT),
            ],
            update: RefCell::default(),
            list_hint: about(HINT),
            lists: Table::new(page, id::LISTS, "My port lists", false),
            list_actions: [
                button(page, "Export to a file…", id::EXPORT_LISTS),
                button(page, "Import from a file…", id::IMPORT_LISTS),
            ],
            fields: [
                name("Name"),
                field(0),
                name("Ports"),
                field(id::LIST_PORTS),
                name("Other ports for UDP (optional)"),
                field(id::LIST_PORTS),
            ],
            actions: [
                button(page, "Sa&ve list", id::SAVE_LIST),
                button(page, "Empty the fields", id::EMPTY_LIST),
                combo(page, id::READY_MADE, false),
            ],
            tick_hint: about(TICK_HINT),
            ticks: Table::new(page, id::LISTS, "Ports to choose from", false),
            lists_at: Cell::new(0),
        };
        new.menu[1].set_items(&["along the top", "at the side"]);
        new.menu[1].choose(settings.menu_at_side.into());
        new.start_fresh.set_checked(settings.start_fresh);
        new.leave_out_gateway.set_checked(!settings.include_gateway);
        new.ticks.set_columns(&[("Port", 9), ("Kind", 8), ("What it is for", 70), ("In the list", 13)]);
        new.backups.set_columns(&[("Made", 18), ("Holds", 14), ("Size", 10), ("File", 58), ("", 0)]);
        new.backups.set_empty_text("No backups yet. Clearing the settings or erasing the scans makes one.");
        new.backups.control.show(false);
        new.lists.set_columns(&[("Name", 30), ("Ports", 45), ("Other ports for UDP", 25), ("", 0)]);
        new.lists.set_empty_text("No lists of your own yet.");
        let names: Vec<&str> = [READY_MADE].into_iter().chain(ready_made().map(|list| list.title)).collect();
        new.actions[2].set_items(&names);
        new.actions[2].choose(0);
        new.fields[1].hint("Such as: door cameras");
        new.fields[3].hint("80,554,8000-8010");
        new.fields[5].hint("the same");
        new
    }
}

fn check(page: HWND, text: &str, id: u16) -> Control {
    Control::new(page, "BUTTON", text, WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32, 0, id)
}

/// The first line of the pull-down list with the lists that come with the program.
const READY_MADE: &str = "Start from a ready-made list…";

fn ready_made() -> impl Iterator<Item = &'static PortList> {
    LISTS.iter().filter(|list| list.word != "none")
}

fn ports_in(field: Control, proto: Proto) -> Result<PortSet> {
    let text = field.text();
    PortSet::parse(if text.trim().is_empty() { "none" } else { &text }, proto)
}

fn today() -> String {
    Time::now().local().chars().take(10).collect()
}

impl App {
    pub fn arrange_settings(&self, page: &Layout, _: (i32, i32)) {
        let p = &self.options;
        // Everything is placed twice when the bar comes or goes, because that changes the width.
        for _ in 0..2 {
            let width = page.units(p.scroll.panel.size().0) - 1;
            let height = self.place_settings(&Layout { dpi: page.dpi, up: p.scroll.at() }, width - 2 * EDGE);
            p.scroll.set_content(page.px(height));
        }
    }

    /// Places the cards below each other and says how tall they are together.
    fn place_settings(&self, to: &Layout, width: i32) -> i32 {
        let p = &self.options;
        let (x, inner) = (EDGE + PAD, width - 2 * PAD);
        let mut cards = Vec::new();
        let mut top = CARD;
        // Places the heading of a card and says where the rest begins.
        let begin = |index: usize, top: i32| {
            to.put(p.headings[index], x, top + 14, to.text(p.headings[index]) + 4, 22);
            top + 46
        };
        let mut end = |top: &mut i32, bottom: i32| {
            cards.push(to.area(EDGE, *top, width, bottom + PAD - *top));
            *top = bottom + PAD + GAP;
        };
        let words = |control: Control, y: i32| {
            let tall = to.units(control.text_height(to.px(inner))) + 2;
            // A little wider than measured, because Windows rounds differently when it draws.
            to.put(control, x, y, inner + 6, tall);
            y + tall
        };

        to.put(self.page_help[4], x + inner - 24, top + 13, 24, 24);
        let y = begin(0, top);
        to.row(x, y, 24, &[p.start_fresh]);
        let y = words(p.hints[0], y + 30) + 10;
        to.put(p.menu[0], x, y + 7, 40, 18);
        to.put(p.menu[1], x + 44, y, 180, 120);
        end(&mut top, y + 30);

        let y = begin(1, top);
        to.row(x, y, 24, &[p.leave_out_gateway]);
        end(&mut top, words(p.hints[1], y + 30));

        let y = words(p.makers[0], begin(2, top)) + 10;
        to.row(x, y, 32, &p.makers[1..]);
        end(&mut top, y + 32);

        let mut y = words(p.start_over[0], begin(3, top)) + 10;
        to.row(x, y, 32, &p.start_over[1..]);
        y += 32;
        if p.showing_backups.get() {
            let table = p.backups.height(260);
            to.put(p.backups.control, x, y + 12, inner, table);
            p.backups.fit();
            y += 12 + table;
        }
        end(&mut top, y);

        let y = words(p.places, begin(4, top)) + 10;
        to.row(x, y, 32, &[p.open_folder]);
        end(&mut top, y + 32);

        let y = words(p.about, begin(5, top)) + 10;
        to.row(x, y, 32, &p.about_buttons);
        end(&mut top, y + 32);

        p.lists_at.set(top - CARD);
        let y = begin(6, top);
        to.put(self.search[4], x + to.text(p.headings[6]) + 14, top + 10, 280, 30);
        let y = words(p.list_hint, y + 4) + 6;
        let table = p.lists.height(330);
        to.put(p.lists.control, x, y, inner, table);
        p.lists.fit();
        to.row(x, y + table + 12, 32, &p.list_actions);
        end(&mut top, y + table + 44);

        let y = begin(7, top);
        let half = (inner - 12) / 2;
        for (pair, (x, y, wide)) in
            p.fields.chunks(2).zip([(x, y, inner), (x, y + 58, half), (x + half + 12, y + 58, half)])
        {
            to.put(pair[0], x, y, wide, 18);
            to.put(pair[1], x, y + 19, wide, 30);
        }
        let next = to.row(x, y + 118, 32, &p.actions[..2]);
        to.put(p.actions[2], next, y + 119, 260, 300);
        let y = words(p.tick_hint, y + 162) + 6;
        to.put(p.ticks.control, x, y, inner, 330);
        p.ticks.fit();
        end(&mut top, y + 330);

        look::set_surface(self.pages[4], Surface { back: PAGE, cards, lines: Vec::new() });
        top - GAP + CARD
    }

    /// Fills the fields with the ports of a list that comes with the program. The name stays.
    pub fn start_from_list(&self) {
        let p = &self.options;
        let Some(list) = p.actions[2].chosen().and_then(|place| ready_made().nth(place.checked_sub(1)?)) else {
            return;
        };
        // As numbers, so that single ports can be taken out.
        let ports = |proto| PortSet::parse(list.ports(proto), proto).unwrap_or_default().to_string();
        let (tcp, udp) = (ports(Proto::Tcp), ports(Proto::Udp));
        p.fields[5].set_text(if tcp == udp { "" } else { &udp });
        p.fields[3].set_text(&tcp);
        p.actions[2].choose(0);
        self.show_ticks();
    }

    /// Opens the page at the port lists. Ports that were typed on the Scan page come along, to save them.
    pub fn open_lists(&self) {
        let p = &self.options;
        if let Some((tcp, udp)) = self.typed_ports() {
            self.empty_list_fields();
            p.fields[3].set_text(&tcp);
            p.fields[5].set_text(if udp == "none" { "" } else { &udp });
            self.show_ticks();
            self.open_page(Page::Settings);
            p.scroll.to(self.main.dpi() * 100_000 / 96);
            p.scroll.reveal(p.fields[1]);
            return p.fields[1].focus();
        }
        self.open_page(Page::Settings);
        let to = Layout { dpi: self.main.dpi(), up: 0 };
        self.options.scroll.to(to.px(self.options.lists_at.get()));
    }

    pub fn move_menu(&self, closed: bool) {
        let list = self.options.menu[1];
        let at_side = list.chosen() == Some(1);
        let open = !closed && list.send(CB_GETDROPPEDSTATE, 0, 0) != 0;
        if open || at_side == self.settings.borrow().menu_at_side {
            return;
        }
        self.change_settings(|s| {
            s.menu_at_side = at_side;
            Ok(())
        });
        self.arrange();
    }

    pub fn open_folder(&self) {
        let folder = self.paths.database.parent().unwrap_or(Path::new("."));
        if !open_outside(self.main.0, &folder.display().to_string(), "") {
            message(self.main.0, &format!("Windows could not open {}.", folder.display()), MB_ICONWARNING);
        }
    }

    pub fn show_list_age(&self) {
        let makers = self.makers.borrow();
        self.options.makers[0].set_text(&format!(
            "The list from IEEE of {}, with {} blocks of MAC addresses. It names who made the adapter of each device.",
            makers.date,
            makers.count()
        ));
    }

    /// Fetches the list on a thread of its own, because that takes a while.
    pub fn update_makers(&self) {
        let question = format!(
            "Fetch the newest list of adapter makers from {SOURCE_NAME}? It is about 5 MB. \
             Nothing about your network is sent."
        );
        if self.options.update.borrow().is_some() || !ask(self.main.0, &question) {
            return;
        }
        let folder = self.paths.data_folder().to_path_buf();
        *self.options.update.borrow_mut() = Some(std::thread::spawn(move || Makers::update(&folder, &today())));
        self.options.makers[0].set_text("Fetching the newest list from IEEE…");
        self.options.makers[1].enable(false);
        self.options.makers[2].enable(false);
    }

    pub fn follow_update(&self) {
        let done = self.options.update.borrow().as_ref().is_some_and(JoinHandle::is_finished);
        if let Some(thread) = done.then(|| self.options.update.take()).flatten() {
            self.options.makers[1].enable(true);
            self.options.makers[2].enable(true);
            self.use_makers(thread.join().unwrap_or_else(|_| Err(Error::Update("the update failed".into()))));
        }
    }

    pub fn import_makers(&self) {
        if let Some(file) = ask_what_to_open(self.main.0, "csv") {
            self.use_makers(Makers::import(self.paths.data_folder(), &today(), &[file]));
        }
    }

    fn use_makers(&self, new: Result<Makers>) {
        // Shown first, because the message below waits for the person.
        let new = self.told(new).map(|new| *self.makers.borrow_mut() = new);
        self.show_list_age();
        if new.is_some() {
            self.show_page_again();
        }
    }

    pub fn show_own_lists(&self) {
        let lists = self.settings.borrow().port_lists.clone();
        let rows = (0..)
            .zip(lists)
            .map(|(id, (name, ports))| TableRow {
                id,
                cells: vec![name, shown(&ports.tcp), shown(&ports.udp), String::new()],
                buttons: vec!["Change", "Remove"],
                ..Default::default()
            })
            .collect();
        self.options.lists.set_rows(rows, true);
        self.show_ticks();
        self.show_backups();
    }

    fn show_backups(&self) {
        // A folder that cannot be read is reported when something is written to it.
        let found = backups::list(&self.paths).unwrap_or_default();
        let made = |b: &Backup| b.made.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        let rows = (0..)
            .zip(&found)
            .map(|(id, b)| TableRow {
                id,
                cells: vec![
                    Time(made(b)).local(),
                    b.kind.title().into(),
                    b.size(),
                    b.path.display().to_string(),
                    String::new(),
                ],
                buttons: vec!["Restore", "Delete"],
                ..Default::default()
            })
            .collect();
        self.options.backups.set_rows(rows, true);
        self.arrange();
    }

    pub fn flip_backups(&self) {
        let p = &self.options;
        let show = !p.showing_backups.get();
        p.showing_backups.set(show);
        p.backups.control.show(show);
        p.start_over[3].set_text(if show { "Hide &backups" } else { "&Backups…" });
        self.show_backups();
    }

    fn chosen_backup(&self) -> Option<Backup> {
        let path = self.options.backups.selected_cell(3)?;
        self.told(backups::list(&self.paths))?.into_iter().find(|b| b.path.display().to_string() == path)
    }

    pub fn restore_backup(&self) {
        let Some(backup) = self.chosen_backup() else { return };
        let (what, name) = (backup.kind.title(), backup.name());
        let question = format!(
            "RESTORE THIS BACKUP?\n\n\
             All your {what} go back to how they were in {name}. The {what} that you have now are replaced, \
             and saved as another backup first.\n\n\
             Yes: restore the backup.\nNo: change nothing. Choose this if you are not sure."
        );
        if !ask_careful(self.main.0, &question) {
            return;
        }
        let done = match backup.kind {
            Kind::Scans => self.store.restore(&backup.path, &backups::new_name(&self.paths.database)),
            Kind::Settings => Settings::restore(&self.paths.settings, &backup.path).map(drop),
        };
        if self.told(done).is_some() {
            match backup.kind {
                Kind::Scans => self.use_other_scans(),
                Kind::Settings => self.use_other_settings(),
            }
            message(self.main.0, &format!("Your {what} are restored."), MB_ICONINFORMATION);
        }
    }

    pub fn delete_backup(&self) {
        let Some(backup) = self.chosen_backup() else { return };
        let question = format!(
            "DELETE THIS BACKUP FOR GOOD?\n\n\
             {}\nIt holds {}. Nobody can bring it back after this, and no other copy is made. What you see in \
             the program now stays.\n\n\
             Yes: delete it.\nNo: keep it. Choose this if you are not sure.",
            backup.path.display(),
            backup.kind.title()
        );
        if ask_careful(self.main.0, &question) {
            self.told(backup.delete());
            self.show_backups();
        }
    }

    /// After the settings file was replaced.
    fn use_other_settings(&self) {
        let Some(settings) = self.told(Settings::load(&self.paths.settings)) else { return };
        self.options.menu[1].choose(settings.menu_at_side.into());
        self.options.start_fresh.set_checked(settings.start_fresh);
        self.options.leave_out_gateway.set_checked(!settings.include_gateway);
        *self.settings.borrow_mut() = settings;
        self.scan.show_profile_name("");
        self.start_scan_page();
        self.show_profiles();
        self.show_only_open();
        self.show_port_lists();
        self.show_own_lists();
        self.arrange();
    }

    /// After the history was replaced.
    fn use_other_scans(&self) {
        self.forget_result();
        self.show_scans();
        self.show_profiles();
        self.show_backups();
    }

    /// Puts the chosen list into the fields, so that it can be changed.
    pub fn change_own_list(&self) {
        let p = &self.options;
        let name = p.lists.selected_name();
        let found = name.and_then(|name| self.settings.borrow().port_lists.get(&name).cloned().map(|l| (name, l)));
        if let Some((name, ports)) = found {
            p.headings[7].set_text("Change list");
            p.fields[1].set_text(&name);
            p.fields[3].set_text(&typed(&ports.tcp));
            p.fields[5].set_text(&typed(&ports.udp));
            p.fields[3].focus();
            // The buttons below the fields come into view with them.
            p.scroll.to(self.main.dpi() * 100_000 / 96);
            p.scroll.reveal(p.fields[1]);
            self.arrange();
        }
    }

    pub fn empty_list_fields(&self) {
        let p = &self.options;
        [1, 3, 5].iter().for_each(|index| p.fields[*index].set_text(""));
        p.headings[7].set_text("New list");
        self.show_ticks();
        self.arrange();
    }

    pub fn show_ticks(&self) {
        let p = &self.options;
        let mut rows = Vec::new();
        for (proto, field, kind) in [(Proto::Tcp, 3, "TCP"), (Proto::Udp, 5, "UDP")] {
            // While something is mistyped nothing is ticked; saving will name the mistake.
            let chosen: HashSet<u16> = ports_in(p.fields[field], proto).map(|p| p.iter().collect()).unwrap_or_default();
            for port in services::common(proto) {
                let mark = if chosen.contains(&port) { "added" } else { "" };
                let service = purpose(proto, port).unwrap_or_default();
                let cells = vec![port.to_string(), kind.to_string(), service.to_string(), mark.to_string()];
                rows.push(TableRow {
                    id: i64::from(port) + if kind == "UDP" { UDP } else { 0 },
                    cells,
                    color: Some((3, look::GOOD)),
                    ..Default::default()
                });
            }
        }
        p.ticks.set_rows(rows, true);
    }

    pub fn flip_port(&self) {
        let p = &self.options;
        let Some(id) = p.ticks.selected().first().copied() else { return };
        let (field, proto) = if id >= UDP { (p.fields[5], Proto::Udp) } else { (p.fields[3], Proto::Tcp) };
        if let Some(ports) = self.told(ports_in(field, proto)) {
            field.set_text(&ports.flip((id % UDP) as u16).to_string());
            self.show_ticks();
        }
    }

    pub fn change_start(&self) {
        let fresh = self.options.start_fresh.checked();
        self.change_settings(|s| {
            s.start_fresh = fresh;
            Ok(())
        });
    }

    pub fn clear_settings(&self) {
        let lost = self.settings.borrow().contents();
        let question = format!(
            "CLEAR ALL SETTINGS?\n\n\
             This removes {lost}. The program will look the way it did the first time you opened it. \
             Schedules stop working, because they need their profiles.\n\n\
             Your saved scans stay.\n\n\
             Yes: clear the settings.\nNo: change nothing. Choose this if you are not sure."
        );
        if !ask_careful(self.main.0, &question) {
            return;
        }
        let Some(copy) = self.told(Settings::clear(&self.paths.settings)) else { return };
        self.use_other_settings();
        let copy = copy.map_or(String::new(), |c| {
            format!(
                "\n\nThe old settings are in:\n{}\n\nPress Backups on this page to restore or delete them.",
                c.display()
            )
        });
        message(self.main.0, &format!("The settings are cleared.{copy}"), MB_ICONINFORMATION);
    }

    pub fn erase_scans(&self) {
        let Some(counts) = self.told(self.store.counts()) else { return };
        let backup = backups::new_name(&self.paths.database);
        let question = format!(
            "ERASE ALL SAVED SCANS?\n\n\
             This erases {}, for every network and every client. You will not see them in this program \
             any more, and there will be nothing to compare new scans with.\n\n\
             Your profiles, port lists and settings stay. A backup is saved first.\n\n\
             Yes: erase them all.\nNo: keep everything. Choose this if you are not sure.",
            report::erased(counts)
        );
        if !ask_careful(self.main.0, &question) || self.told(self.store.erase_all(&backup)).is_none() {
            return;
        }
        self.use_other_scans();
        let text = format!(
            "All saved scans are erased.\n\nThe backup is:\n{}\n\n\
             Press Backups on this page to restore it, or to delete it too if nobody may see these scans again.",
            backup.display()
        );
        message(self.main.0, &text, MB_ICONINFORMATION);
    }

    pub fn change_gateway(&self) {
        let include = !self.options.leave_out_gateway.checked();
        self.change_settings(|s| {
            s.include_gateway = include;
            Ok(())
        });
        self.gateway_setting_changed();
    }

    pub fn export_lists(&self) {
        if let Some(path) = ask_where_to_save(self.main.0, "my-port-lists.json", "json") {
            self.told(std::fs::write(path, self.settings.borrow().exported_lists()).map_err(Error::from));
        }
    }

    pub fn import_lists(&self) {
        let Some(path) = ask_what_to_open(self.main.0, "json") else { return };
        let Some(text) = self.told(std::fs::read_to_string(path).map_err(Error::from)) else { return };
        let mut new = Settings::default();
        let Some(names) = self.told(new.import_lists(&text)) else { return };
        let known: Vec<String> =
            names.iter().filter(|name| self.settings.borrow().port_lists.contains_key(*name)).cloned().collect();
        let question = format!("You already have {}. Replace with the lists from the file?", known.join(", "));
        if (known.is_empty() || ask(self.main.0, &question))
            && self.change_settings(|s| s.import_lists(&text).map(drop))
        {
            self.show_own_lists();
            self.show_port_lists();
        }
    }

    pub fn save_own_list(&self) {
        let [name, tcp, udp] = [1, 3, 5].map(|i| self.options.fields[i].text());
        if self.change_settings(|s| s.set_port_list(&name, &tcp, &udp)) {
            self.empty_list_fields();
            self.show_own_lists();
            self.show_port_lists();
        }
    }

    pub fn remove_own_list(&self) {
        let Some(name) = self.options.lists.selected_name() else { return };
        if ask(self.main.0, &format!("Remove the port list \"{name}\"?"))
            && self.change_settings(|s| s.remove_port_list(&name))
        {
            self.show_own_lists();
            self.show_port_lists();
        }
    }
}
