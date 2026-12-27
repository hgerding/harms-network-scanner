use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::Path;
use std::thread::JoinHandle;

use harms_network_scanner_windows_gui_only::backups::{Backup, Kind};
use harms_network_scanner_windows_gui_only::makers::{Makers, SOURCE_NAME};
use harms_network_scanner_windows_gui_only::ports::PortSet;
use harms_network_scanner_windows_gui_only::settings::Settings;
use harms_network_scanner_windows_gui_only::time::Time;
use harms_network_scanner_windows_gui_only::{Error, Proto, Result, backups, report, services};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::scan::combo;
use super::win::{
    Control, Table, TableRow, ask, ask_careful, ask_what_to_open, ask_where_to_save, message, open_outside,
};
use super::{App, EDGE, Layout, button, id, label, win};
use crate::guide::purpose;

const HINT: &str =
    "A list works for both TCP and UDP, and comes first in both on the Scan page. Click a list to change it.";
const TICK_HINT: &str =
    "Click a port to put it in the list below or take it out. Then give the list a name and save it.";
const BACKUP_HINT: &str = "Click a backup, then restore or delete it. \"Open folder\" shows where the files are.";
const TICK: &str = "&Choose ports…";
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
    headings: [Control; 2],
    menu: [Control; 2],
    start_fresh: Control,
    leave_out_gateway: Control,
    hint: Control,
    place: Control,
    open_folder: Control,
    makers: [Control; 3],
    /// An explanation, clear the settings, erase the scans, show the backups.
    start_over: [Control; 4],
    update: RefCell<Option<JoinHandle<Result<Makers>>>>,
    pub lists: Table,
    /// All ports with a name, to tick those that belong in the list below. Takes the place of `lists`.
    pub ticks: Table,
    ticking: Cell<bool>,
    /// Also takes the place of `lists`, with its own buttons: restore and delete.
    pub backups: Table,
    showing_backups: Cell<bool>,
    backup_actions: [Control; 2],
    /// Tick ports, import, export.
    list_actions: [Control; 3],
    /// Name, TCP and UDP, each a label and its field.
    fields: [Control; 6],
    actions: [Control; 2],
}

impl SettingsPage {
    pub fn new(page: HWND, settings: &Settings, database: &Path) -> Self {
        let field = || {
            let style = WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            Control::new(page, "EDIT", "", style, WS_EX_CLIENTEDGE, 0)
        };
        let name = |text| label(page, text, id::LABEL);
        let new = Self {
            headings: [label(page, "Settings", id::HEADING), label(page, "My port lists", id::HEADING)],
            menu: [name("Menu"), combo(page, id::MENU_PLACE, false)],
            start_fresh: Control::new(
                page,
                "BUTTON",
                "Start with the defaults, not with the last setup",
                WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                0,
                id::START_FRESH,
            ),
            leave_out_gateway: Control::new(
                page,
                "BUTTON",
                "Leave out the gateway (router or firewall) in new scans",
                WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                0,
                id::LEAVE_OUT_GATEWAY,
            ),
            hint: label(page, HINT, id::MUTED),
            place: label(page, &format!("Every scan is saved in {}", database.display()), id::MUTED),
            open_folder: button(page, "&Open folder", id::OPEN_FOLDER),
            makers: [
                label(page, "", id::MUTED),
                button(page, "&Update list", id::UPDATE_MAKERS),
                button(page, "&Import file…", id::IMPORT_MAKERS),
            ],
            start_over: [
                label(page, "Start over. Both ask first and make a backup, which you can restore or delete", id::MUTED),
                button(page, "Clear settings…", id::CLEAR_SETTINGS),
                button(page, "Erase all scans…", id::ERASE_SCANS),
                button(page, "&Backups…", id::BACKUPS),
            ],
            update: RefCell::default(),
            lists: Table::new(page, id::LISTS, "My port lists", false),
            ticks: Table::new(page, id::LISTS, "Ports to choose from", false),
            ticking: Cell::new(false),
            backups: Table::new(page, id::LISTS, "Backups", false),
            showing_backups: Cell::new(false),
            backup_actions: [
                button(page, "Restore…", id::RESTORE),
                button(page, "Delete for good…", id::DELETE_BACKUP),
            ],
            list_actions: [
                button(page, TICK, id::TICK_PORTS),
                button(page, "Import lists…", id::IMPORT_LISTS),
                button(page, "Export lists…", id::EXPORT_LISTS),
            ],
            fields: [name("Name"), field(), name("Ports"), field(), name("Other ports for UDP"), field()],
            actions: [button(page, "Sa&ve list", id::SAVE_LIST), button(page, "&Remove", id::REMOVE_LIST)],
        };
        new.menu[1].set_items(&["along the top", "at the side"]);
        new.menu[1].choose(settings.menu_at_side.into());
        new.start_fresh.set_checked(settings.start_fresh);
        new.leave_out_gateway.set_checked(!settings.include_gateway);
        new.ticks.set_columns(&[("Port", 9), ("Kind", 8), ("What it is for", 70), ("In the list", 13)]);
        new.ticks.control.show(false);
        new.backups.set_columns(&[("Made", 18), ("Holds", 14), ("Size", 10), ("File", 58)]);
        new.backups.set_empty_text("No backups yet. Clearing the settings or erasing the scans makes one.");
        new.backups.control.show(false);
        new.backup_actions.iter().for_each(|c| c.show(false));
        new.lists.set_columns(&[("Name", 30), ("Ports", 45), ("Other ports for UDP", 25)]);
        new.lists.set_empty_text("No lists of your own yet.");
        new.fields[1].hint("Door cameras");
        new.fields[3].hint("80,554,8000-8010");
        new.fields[5].hint("the same");
        new
    }
}

fn ports_in(field: Control, proto: Proto) -> Result<PortSet> {
    let text = field.text();
    PortSet::parse(if text.trim().is_empty() { "none" } else { &text }, proto)
}

fn today() -> String {
    Time::now().local().chars().take(10).collect()
}

impl App {
    pub fn arrange_settings(&self, to: &Layout, (width, height): (i32, i32)) {
        let p = &self.options;
        to.put(p.headings[0], EDGE, 18, width - 290, 36);
        to.put(p.menu[0], EDGE, 70, 60, 20);
        to.put(p.menu[1], EDGE + 64, 66, 180, 120);
        to.put(p.start_fresh, EDGE + 270, 56, 400, 22);
        to.put(p.leave_out_gateway, EDGE + 270, 80, 400, 22);
        to.put(p.place, EDGE, 113, width - 120, 34);
        to.put(p.open_folder, EDGE + width - 110, 104, 110, 30);
        to.put(p.makers[0], EDGE, 151, width - 240, 34);
        to.put(p.makers[1], EDGE + width - 228, 142, 110, 30);
        to.put(p.makers[2], EDGE + width - 110, 142, 110, 30);
        to.put(p.start_over[0], EDGE, 189, width - 390, 20);
        to.put(p.start_over[3], EDGE + width - 376, 180, 110, 30);
        to.put(p.start_over[1], EDGE + width - 258, 180, 125, 30);
        to.put(p.start_over[2], EDGE + width - 125, 180, 125, 30);
        to.put(p.headings[1], EDGE, 230, width - 400, 36);
        for (index, button) in (0..).zip(p.list_actions) {
            to.put(button, EDGE + width - 386 + 132 * index, 230, 122, 30);
        }
        for (index, button) in (0..).zip(p.backup_actions) {
            to.put(button, EDGE + width - 254 + 132 * index, 230, 122, 30);
        }
        to.put(p.hint, EDGE, 268, width, 20);
        for table in [&p.lists, &p.ticks, &p.backups] {
            to.put(table.control, EDGE, 292, width, height - 292 - 68);
            table.fit();
        }
        let part = (width - 210 - 24) / 3;
        for (index, pair) in (0..).zip(p.fields.chunks(2)) {
            to.put(pair[0], EDGE + (part + 12) * index, height - 56, part, 20);
            to.put(pair[1], EDGE + (part + 12) * index, height - 32, part, 27);
        }
        to.put(p.actions[0], EDGE + width - 200, height - 34, 104, 32);
        to.put(p.actions[1], EDGE + width - 88, height - 34, 88, 32);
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
            "Makers of network adapters: IEEE's list of {}, with {} blocks of addresses",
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
                cells: vec![name, shown(&ports.tcp), shown(&ports.udp)],
                ..Default::default()
            })
            .collect();
        self.options.lists.set_rows(rows, true);
        self.options.actions[1].enable(!self.options.lists.selected().is_empty());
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
                cells: vec![Time(made(b)).local(), b.kind.title().into(), b.size(), b.path.display().to_string()],
                ..Default::default()
            })
            .collect();
        self.options.backups.set_rows(rows, true);
        self.enable_backup_buttons();
    }

    fn enable_backup_buttons(&self) {
        let chosen = !self.options.backups.selected().is_empty();
        self.options.backup_actions.iter().for_each(|c| c.enable(chosen));
    }

    /// Swaps the person's lists for the backups, and back.
    pub fn flip_backups(&self) {
        let p = &self.options;
        if p.ticking.get() {
            self.flip_ticks();
        }
        let show = !p.showing_backups.get();
        p.showing_backups.set(show);
        self.show_backups();
        p.backups.control.show(show);
        p.lists.control.show(!show);
        p.backup_actions.iter().for_each(|c| c.show(show));
        p.list_actions.iter().chain(&p.fields).chain(&p.actions).for_each(|c| c.show(!show));
        p.headings[1].set_text(if show { "Backups" } else { "My port lists" });
        p.hint.set_text(if show { BACKUP_HINT } else { HINT });
        p.start_over[3].set_text(if show { "&Back to lists" } else { "&Backups…" });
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
        self.scan.show_notice(!settings.notice_dismissed);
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
    pub fn pick_own_list(&self) {
        let p = &self.options;
        if p.showing_backups.get() {
            return self.enable_backup_buttons();
        }
        let name = p.lists.selected_name();
        p.actions[1].enable(name.is_some());
        let found = name.and_then(|name| self.settings.borrow().port_lists.get(&name).cloned().map(|l| (name, l)));
        if let Some((name, ports)) = found {
            p.fields[1].set_text(&name);
            p.fields[3].set_text(&typed(&ports.tcp));
            p.fields[5].set_text(&typed(&ports.udp));
        }
    }

    /// Swaps the person's lists for all known ports, and back.
    pub fn flip_ticks(&self) {
        let p = &self.options;
        let show = !p.ticking.get();
        p.ticking.set(show);
        if show {
            self.show_ticks();
        }
        p.ticks.control.show(show);
        p.lists.control.show(!show);
        p.list_actions[0].set_text(if show { "&Back to my lists" } else { TICK });
        p.hint.set_text(if show { TICK_HINT } else { HINT });
    }

    fn show_ticks(&self) {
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
                    color: Some((3, win::GOOD)),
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
            format!("\n\nThe old settings are in:\n{}\n\nPress Backups to restore or delete them.", c.display())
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
             Press Backups to restore it, or to delete it too if nobody may see these scans again.",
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
            for index in [1, 3, 5] {
                self.options.fields[index].set_text("");
            }
            if self.options.ticking.get() {
                self.flip_ticks();
            }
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
