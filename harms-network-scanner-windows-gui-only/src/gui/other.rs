use std::cell::Cell;

use harms_network_scanner_windows_gui_only::store::Schedule;
use harms_network_scanner_windows_gui_only::{DONATE, Error, net, report};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::win::{BAD, Control, GOOD, MUTED, Table, TableRow, ask, copy_text, message, open_outside};
use super::{App, EDGE, Layout, Page, button, id, label};
use crate::guide::{ABOUT_PAGE, PORT_PAGE, PORT_REGISTRY, SYN_PAGE, topics};
use crate::outside;

const SHOW_COMMAND: &str = "Show &command line";

pub struct OtherPages {
    pub profiles: Table,
    pub schedules: Table,
    pub adapters: Table,
    topics: Control,
    pub topic: Control,
    /// Opens a website; only there on topics that have a website.
    registry: Control,
    headings: [Control; 5],
    profile_actions: [Control; 2],
    repeat: [Control; 4],
    schedule_hint: Control,
    schedule_actions: [Control; 3],
    /// For the commands of another scheduler: a label, the text and a copy button, four times.
    commands: [Control; 12],
    commands_hint: Control,
    commands_shown: Cell<bool>,
    adapter_actions: [Control; 2],
    adapter_notes: Control,
}

impl OtherPages {
    pub fn new(profiles: HWND, adapters: HWND, guide: HWND) -> Self {
        let field = |text| {
            let style = WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            Control::new(profiles, "EDIT", text, style, WS_EX_CLIENTEDGE, 0)
        };
        let line = || {
            let style = WS_VISIBLE | WS_TABSTOP | (ES_AUTOHSCROLL | ES_READONLY) as u32;
            Control::new(profiles, "EDIT", "", style, WS_EX_CLIENTEDGE, 0)
        };
        let guide_style = WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY) as u32;
        let topics_style = WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (LBS_NOTIFY | LBS_NOINTEGRALHEIGHT) as u32;
        let new = Self {
            headings: [
                label(profiles, "Profiles", id::HEADING),
                label(profiles, "Schedules", id::HEADING),
                label(adapters, "Network adapters", id::HEADING),
                label(guide, "Guide", id::HEADING),
                label(adapters, "Choose a network this computer is connected to and scan it.", id::MUTED),
            ],
            profiles: Table::new(profiles, id::PROFILES, "Profiles", false),
            profile_actions: [
                button(profiles, "&Use on the Scan page", id::LOAD_PROFILE),
                button(profiles, "&Remove", id::REMOVE_PROFILE),
            ],
            repeat: [
                label(profiles, "Repeat it every", 0),
                field("24"),
                label(profiles, "hours", 0),
                button(profiles, "&Add schedule", id::ADD_SCHEDULE),
            ],
            schedule_hint: label(
                profiles,
                "Schedules run while this window is open. Each result is saved in History.",
                id::MUTED,
            ),
            schedules: Table::new(profiles, id::SCHEDULES, "Schedules", false),
            schedule_actions: [
                button(profiles, "&Pause", id::PAUSE_SCHEDULE),
                button(profiles, "Remove", id::REMOVE_SCHEDULE),
                button(profiles, SHOW_COMMAND, id::SHOW_COMMAND),
            ],
            commands: [
                label(profiles, "Command line", id::LABEL),
                line(),
                button(profiles, "Copy", id::COPY_COMMAND),
                label(profiles, "Task Scheduler", id::LABEL),
                line(),
                button(profiles, "Copy", id::COPY_TASK),
                label(profiles, "On Linux", id::LABEL),
                line(),
                button(profiles, "Copy", id::COPY_LINUX),
                label(profiles, "Linux cron", id::LABEL),
                line(),
                button(profiles, "Copy", id::COPY_CRON),
            ],
            commands_hint: label(
                profiles,
                "The first line scans once; any scheduler can run it. The second, pasted in a terminal, makes a task in \
                 Windows Task Scheduler that repeats it. The Linux lines do the same on another computer. Pause the \
                 schedule here if another one takes over.",
                id::MUTED,
            ),
            commands_shown: Cell::new(false),
            adapters: Table::new(adapters, id::ADAPTERS, "Network adapters", false),
            adapter_actions: [
                button(adapters, "&Scan this network", id::SCAN_ADAPTER),
                button(adapters, "&Refresh", id::REFRESH_ADAPTERS),
            ],
            adapter_notes: label(adapters, "", id::MUTED),
            topics: Control::new(guide, "LISTBOX", "Topics", topics_style, 0, id::TOPICS),
            registry: button(guide, "Open the official list", id::PORT_REGISTRY),
            topic: Control::new(guide, "EDIT", "", guide_style, 0, 0),
        };
        new.show_commands(false);
        new.topics.fill_list(&topics().map(|(title, _)| title).collect::<Vec<_>>());
        new.profiles.set_columns(&[("Name", 20), ("Site", 14), ("Targets", 36), ("TCP ports", 18), ("UDP ports", 12)]);
        new.profiles.set_empty_text("Set up a scan on the Scan page, type a name under Profile and press Save.");
        new.schedules.set_columns(&[("Profile", 22), ("Every", 16), ("Next", 20), ("Last result", 42)]);
        new.schedules.set_empty_text("Choose a profile above and add a schedule to repeat it.");
        new.adapters.set_columns(&[
            ("Adapter", 18),
            ("State", 9),
            ("Addresses", 27),
            ("Gateway", 14),
            ("Notes", 14),
            ("Device", 18),
        ]);
        new
    }

    fn show_commands(&self, show: bool) {
        self.commands_shown.set(show);
        self.commands.iter().chain([&self.commands_hint]).for_each(|c| c.show(show));
        self.schedule_actions[2].set_text(if show { "Hide command line" } else { SHOW_COMMAND });
    }
}

/// The button that a topic of the guide has, and where it leads.
fn link_of(title: &str) -> Option<(&'static str, &'static str)> {
    match title {
        PORT_PAGE => Some(("Open the official list", PORT_REGISTRY)),
        SYN_PAGE => Some(("Get Npcap", net::NPCAP_SITE)),
        ABOUT_PAGE => DONATE.map(|link| ("Donate", link)),
        _ => None,
    }
}

impl App {
    /// Opens the guide at the topic with this title.
    pub fn open_guide(&self, title: &str) {
        self.open_page(Page::Guide);
        self.other.topics.choose_line(topics().position(|topic| topic.0 == title).unwrap_or(0));
        self.show_topic();
    }

    /// Opens the website that belongs to the topic.
    pub fn open_topic_link(&self) {
        let title = self.other.topics.chosen_line().and_then(|i| topics().nth(i)).map_or("", |(title, _)| title);
        if let Some((_, link)) = link_of(title)
            && !open_outside(self.main.0, link, "")
        {
            message(self.main.0, &format!("Windows could not open {link}."), MB_ICONWARNING);
        }
    }

    pub fn show_topic(&self) {
        if self.other.topics.chosen_line().is_none() {
            self.other.topics.choose_line(0);
        }
        if let Some((title, text)) = self.other.topics.chosen_line().and_then(|i| topics().nth(i)) {
            self.other.headings[3].set_text(title);
            self.other.topic.set_text(text);
            let link = link_of(title);
            self.other.registry.show(link.is_some());
            self.other.registry.set_text(link.map_or("", |(label, _)| label));
        }
    }

    pub fn arrange_other(&self, to: &Layout, (width, height): (i32, i32)) {
        let p = &self.other;
        to.put(p.headings[0], EDGE, 18, width - 290, 36);
        let list = (height - 260) / 2;
        to.put(p.profiles.control, EDGE, 64, width, list);
        let y = 64 + list + 10;
        to.put(p.profile_actions[0], EDGE, y, 170, 32);
        to.put(p.profile_actions[1], EDGE + 178, y, 90, 32);
        let right = EDGE + width;
        to.put(p.repeat[0], right - 330, y + 7, 105, 20);
        to.put(p.repeat[1], right - 222, y + 4, 50, 25);
        to.put(p.repeat[2], right - 164, y + 7, 45, 20);
        to.put(p.repeat[3], right - 120, y, 120, 32);
        to.put(p.headings[1], EDGE, y + 50, width, 36);
        to.put(p.schedule_hint, EDGE, y + 88, width, 20);
        let commands = if p.commands_shown.get() { 192 } else { 0 };
        to.put(p.schedules.control, EDGE, y + 114, width, height - 42 - commands - (y + 114));
        for (row, line) in (0..).zip(p.commands.chunks(3)) {
            let y = height - 34 - commands + 34 * row;
            to.put(line[0], EDGE, y + 5, 100, 20);
            to.put(line[1], EDGE + 104, y, width - 104 - 78, 27);
            to.put(line[2], right - 70, y - 1, 70, 29);
        }
        to.put(p.commands_hint, EDGE, height - 34 - commands + 138, width, 40);
        to.put(p.schedule_actions[0], EDGE, height - 32, 100, 32);
        to.put(p.schedule_actions[1], EDGE + 108, height - 32, 90, 32);
        to.put(p.schedule_actions[2], EDGE + 206, height - 32, 160, 32);
        p.profiles.fit();
        p.schedules.fit();

        to.put(p.headings[2], EDGE, 18, width - 290, 36);
        to.put(p.headings[4], EDGE, 58, width, 20);
        to.put(p.adapters.control, EDGE, 84, width, height - 84 - 92);
        p.adapters.fit();
        to.put(p.adapter_actions[0], EDGE, height - 82, 160, 32);
        to.put(p.adapter_actions[1], EDGE + 168, height - 82, 90, 32);
        to.put(p.adapter_notes, EDGE, height - 40, width, 40);

        to.put(p.headings[3], EDGE + 214, 18, width - 214 - 190, 36);
        to.put(p.registry, EDGE + width - 180, 18, 180, 32);
        to.put(p.topics, EDGE, 24, 190, height - 24);
        p.topics.set_line_height(to.px(30));
        to.put(p.topic, EDGE + 214, 64, width - 214, height - 64);
    }

    pub fn enable_other_buttons(&self) {
        let p = &self.other;
        let profile = !p.profiles.selected().is_empty();
        for control in p.profile_actions.iter().chain([&p.repeat[3]]) {
            control.enable(profile);
        }
        let schedule = self.chosen_schedule();
        p.schedule_actions.iter().for_each(|c| c.enable(schedule.is_some()));
        if let Some(schedule) = &schedule {
            self.fill_commands(schedule);
        }
        let paused = schedule.is_some_and(|s| !s.enabled);
        p.schedule_actions[0].set_text(if paused { "Res&ume" } else { "&Pause" });
        p.adapter_actions[0].enable(self.chosen_network().is_some());
    }

    /// Shows profiles here and on the Scan page, and the schedules.
    pub fn show_profiles(&self) {
        let profiles = self.settings.borrow().profiles.clone();
        let rows = profiles
            .iter()
            .enumerate()
            .map(|(index, (name, s))| {
                let targets = s.targets.replace('\n', ", ");
                let cells = vec![name.clone(), s.site.clone(), targets, s.tcp.clone(), s.udp.clone()];
                TableRow { id: index as i64, cells, ..Default::default() }
            })
            .collect();
        self.other.profiles.set_rows(rows, true);
        self.scan.set_profiles(&profiles.keys().map(String::as_str).collect::<Vec<_>>());
        let Some(schedules) = self.told(self.store.schedules()) else { return };
        let rows = schedules
            .into_iter()
            .map(|s| {
                let (last, color) = match (&s.last_error, s.last_scan_id) {
                    (Some(error), _) => (error.clone(), BAD),
                    (None, Some(id)) => (format!("saved as scan {id}"), GOOD),
                    (None, None) => ("has not run yet".into(), MUTED),
                };
                let next = if s.enabled { s.next_due_at.local() } else { "paused".into() };
                TableRow {
                    id: s.id,
                    cells: vec![s.profile, report::duration(s.every_minutes as f64 * 60.0), next, last],
                    color: Some((3, color)),
                    place: None,
                }
            })
            .collect();
        self.other.schedules.set_rows(rows, true);
        self.enable_other_buttons();
    }

    pub fn load_profile(&self) {
        let Some(name) = self.other.profiles.selected_name() else { return };
        let settings = self.settings.borrow().profiles.get(&name).cloned();
        if let Some(settings) = settings {
            self.fill_form(&settings);
            self.scan.show_profile_name(&name);
            self.open_page(Page::Scan);
        }
    }

    pub fn remove_profile(&self) {
        let Some(name) = self.other.profiles.selected_name() else { return };
        if ask(self.main.0, &format!("Remove the profile \"{name}\"? Saved scans stay.")) {
            self.change_settings(|s| s.remove_profile(&name));
        }
    }

    fn chosen_schedule(&self) -> Option<Schedule> {
        let id = *self.other.schedules.selected().first()?;
        self.store.schedules().ok()?.into_iter().find(|s| s.id == id)
    }

    pub fn add_schedule(&self) {
        let Some(name) = self.other.profiles.selected_name() else { return };
        let hours = self.other.repeat[1].text().trim().replace(',', ".").parse::<f64>().ok();
        let minutes = hours.map(|h| (h * 60.0).round()).filter(|m| (1.0..=525_600.0).contains(m));
        let added = minutes
            .ok_or_else(|| Error::Invalid("Enter the hours between scans as a number, such as 24 or 0.5.".into()))
            .and_then(|minutes| self.store.add_schedule(&name, minutes as u32));
        if self.told(added).is_some() {
            self.show_profiles();
            self.start_due_schedule();
        }
    }

    pub fn pause_schedule(&self) {
        if let Some(schedule) = self.chosen_schedule() {
            let _ = self.told(self.store.enable_schedule(schedule.id, !schedule.enabled));
            self.show_profiles();
        }
    }

    fn fill_commands(&self, schedule: &Schedule) {
        let Ok(program) = std::env::current_exe() else { return };
        let command = outside::scan_command(&program, self.paths.chosen_folder(), &schedule.profile);
        let task = outside::task_command(&command, &schedule.profile, schedule.every_minutes);
        let lines = &self.other.commands;
        lines[1].set_text(&command);
        lines[4].set_text(task.as_deref().unwrap_or("Not possible for this one; make the task by hand."));
        lines[5].enable(task.is_some());
        let settings = self.settings.borrow();
        let linux = settings.profile(&schedule.profile).map(|s| outside::linux_command(s, &schedule.profile));
        let linux = linux.unwrap_or_default();
        let cron = outside::cron_line(&linux, schedule.every_minutes);
        lines[7].set_text(&linux);
        lines[10].set_text(cron.as_deref().unwrap_or("cron cannot keep this pace. Use one such as 6, 12 or 24 hours."));
        lines[11].enable(cron.is_some());
    }

    /// Copies the line in this row of the panel.
    pub fn copy_command(&self, row: usize) {
        copy_text(&self.other.commands[row * 3 + 1].text());
    }

    pub fn flip_commands(&self) {
        self.other.show_commands(!self.other.commands_shown.get());
        self.arrange();
    }

    pub fn remove_schedule(&self) {
        let Some(schedule) = self.chosen_schedule() else { return };
        if ask(self.main.0, &format!("Stop repeating \"{}\"? Saved scans stay.", schedule.profile)) {
            let _ = self.told(self.store.remove_schedule(schedule.id));
            self.show_profiles();
        }
    }

    pub fn show_adapters(&self) {
        if !self.find_adapters() {
            return;
        }
        let list = self.adapters.borrow().clone();
        let rows = list
            .into_iter()
            .map(|i| {
                let join = |list: Vec<String>| list.join(", ");
                let mut notes = i.notes.clone();
                if i.default {
                    notes.insert(0, "main connection".into());
                }
                TableRow {
                    id: i.index.into(),
                    color: Some((1, if i.up { GOOD } else { MUTED })),
                    cells: vec![
                        i.name,
                        i.state,
                        join(i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect()),
                        join(i.gateways.iter().map(ToString::to_string).collect()),
                        join(notes),
                        i.label,
                    ],
                    place: None,
                }
            })
            .collect();
        self.other.adapters.set_rows(rows, true);
        let notes: String = net::capabilities().notes.iter().map(|note| format!("Note: {note}.\n")).collect();
        self.other.adapter_notes.set_text(notes.trim_end());
        self.enable_other_buttons();
    }

    /// Name and network of the chosen adapter.
    fn chosen_network(&self) -> Option<(String, String)> {
        let index = *self.other.adapters.selected().first()?;
        let adapter = net::interfaces().ok()?.into_iter().find(|i| i64::from(i.index) == index)?;
        adapter.suggested_target().map(|target| (adapter.name, target))
    }

    pub fn scan_adapter(&self) {
        if let Some((name, target)) = self.chosen_network() {
            self.use_network(&target, &name);
            self.soon();
            self.open_page(Page::Scan);
        }
    }
}
