use std::cell::Cell;

use harms_network_scanner_windows_gui_only::store::Schedule;
use harms_network_scanner_windows_gui_only::{DONATE, Error, Result, net, report};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::look::{self, BAD, GOOD, MUTED, PAGE, Surface};
use super::scan::combo;
use super::win::{Control, Table, TableRow, ask, copy_text, message, open_outside};
use super::{App, CARD, EDGE, GAP, Layout, PAD, Page, button, id, label};
use crate::guide::{ABOUT_PAGE, PORT_PAGE, PORT_REGISTRY, SYN_PAGE, topics};
use crate::outside;

const PROFILE_FIRST: &str = "Choose a profile…";
const HOURS_WRONG: &str = "Enter the hours between scans as a number, such as 24 or 0.5.";

/// What the commands on the Profiles page are for.
#[derive(Clone, Copy, PartialEq)]
pub enum Source {
    /// The chosen profile and the hours beside it, before anything is saved.
    Profile,
    Schedule(i64),
}

pub struct OtherPages {
    pub profiles: Table,
    pub schedules: Table,
    pub adapters: Table,
    topics: Control,
    pub topic: Control,
    /// Opens a website; only there on topics that have a website.
    registry: Control,
    /// Profiles, schedules, adapters, guide.
    headings: [Control; 4],
    /// The profile, words, the hours, words, then the buttons to add a schedule and to see its commands.
    repeat: [Control; 6],
    schedule_hint: Control,
    /// For the commands of another scheduler: a label, the text and a copy button, four times.
    commands: [Control; 12],
    commands_hint: Control,
    commands_title: Control,
    commands_close: Control,
    source: Cell<Option<Source>>,
    refresh: Control,
    adapter_notes: Control,
}

impl OtherPages {
    pub fn new(profiles: HWND, adapters: HWND, guide: HWND) -> Self {
        let field = |text| {
            let style = WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            Control::new(profiles, "EDIT", text, style, 0, id::HOURS)
        };
        let line = || {
            let style = WS_VISIBLE | WS_TABSTOP | (ES_AUTOHSCROLL | ES_READONLY) as u32;
            Control::new(profiles, "EDIT", "", style, 0, 0)
        };
        let guide_style = WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY) as u32;
        let topics_style = WS_VISIBLE
            | WS_TABSTOP
            | WS_VSCROLL
            | (LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS) as u32;
        let new = Self {
            headings: [
                label(profiles, "Profiles", id::HEADING),
                label(profiles, "Schedules", id::HEADING),
                label(adapters, "Network adapters", id::HEADING),
                label(guide, "Guide", id::HEADING),
            ],
            profiles: Table::new(profiles, id::PROFILES, "Profiles", false),
            repeat: [
                combo(profiles, id::REPEAT_PROFILE, false),
                label(profiles, "every", 0),
                field("24"),
                label(profiles, "hours", 0),
                button(profiles, "&Add schedule", id::ADD_SCHEDULE),
                button(profiles, "See command &line", id::SEE_COMMAND),
            ],
            schedule_hint: label(
                profiles,
                "Schedules run while this window is open. Each result is saved in History.",
                id::MUTED,
            ),
            schedules: Table::new(profiles, id::SCHEDULES, "Schedules", false),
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
            commands_title: label(profiles, "", id::HEADING),
            commands_close: button(profiles, "Close", id::CLOSE_COMMANDS),
            source: Cell::new(None),
            adapters: Table::new(adapters, id::ADAPTERS, "Network adapters", false),
            refresh: button(adapters, "&Refresh", id::REFRESH_ADAPTERS),
            adapter_notes: label(adapters, "", id::MUTED),
            topics: Control::new(guide, "LISTBOX", "Topics", topics_style, 0, id::TOPICS),
            registry: button(guide, "Open the official list", id::PORT_REGISTRY),
            topic: Control::new(guide, "EDIT", "", guide_style, 0, 0),
        };
        new.show_commands(None);
        new.topics.fill_list(&topics().map(|(title, _)| title).collect::<Vec<_>>());
        new.profiles.set_columns(&[
            ("Name", 20),
            ("Site", 14),
            ("Targets", 36),
            ("TCP ports", 18),
            ("UDP ports", 12),
            ("", 0),
        ]);
        new.profiles.set_empty_text(
            "Set up a scan on the Scan page and save it as a profile. You can then load it or repeat it on a schedule.",
        );
        new.schedules.set_columns(&[("Profile", 22), ("Every", 16), ("Next", 20), ("Last result", 42), ("", 0)]);
        new.schedules.set_empty_text("Choose a profile below and add a schedule to repeat it.");
        new.adapters.set_columns(&[
            ("Adapter", 18),
            ("State", 9),
            ("Addresses", 27),
            ("Gateway", 14),
            ("Notes", 14),
            ("Device", 18),
            ("", 0),
        ]);
        new
    }

    fn show_commands(&self, source: Option<Source>) {
        self.source.set(source);
        let all = self.commands.iter().chain([&self.commands_title, &self.commands_hint, &self.commands_close]);
        all.for_each(|c| c.show(source.is_some()));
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
        let (x, inner) = (EDGE + PAD, width - 2 * PAD);
        let right = x + inner;
        let one =
            |page: usize, cards| look::set_surface(self.pages[page], Surface { back: PAGE, cards, lines: Vec::new() });

        // The commands take a card of their own, and the two lists get lower.
        let commands = if p.source.get().is_some() { 236 } else { 0 };
        let room = height - CARD - GAP - if commands > 0 { commands + GAP } else { 0 };
        // What the two cards need besides the rows of their lists.
        let (above, below) = (52 + PAD, 74 + 30 + 12 + PAD);
        let rows = room - above - below;
        let lower = p.schedules.height((rows / 2).max(rows - p.profiles.height(rows)));
        let upper = p.profiles.height(rows - lower);
        self.put_heading(to, 2, p.headings[0], &[], width);
        to.put(p.profiles.control, x, CARD + 52, inner, upper);
        let mut cards = vec![to.area(EDGE, CARD, width, above + upper)];

        let top = CARD + above + upper + GAP;
        to.put(p.headings[1], x, top + 14, 200, 22);
        to.put(p.schedule_hint, x, top + 42, inner, 20);
        to.put(p.schedules.control, x, top + 70, inner, lower);
        let y = top + 70 + lower + 14;
        to.put(p.repeat[0], x, y, 240, 240);
        let mut at = x + 250;
        for (control, down, wide) in
            [(p.repeat[1], 7, to.text(p.repeat[1])), (p.repeat[2], 0, 60), (p.repeat[3], 7, to.text(p.repeat[3]))]
        {
            to.put(control, at, y + down, wide, if down > 0 { 20 } else { 30 });
            at += wide + 8;
        }
        to.row(at + 4, y - 1, 32, &p.repeat[4..]);
        p.profiles.fit();
        p.schedules.fit();
        cards.push(to.area(EDGE, top, width, below + lower));
        if commands > 0 {
            let top = top + below + lower + GAP;
            cards.push(to.area(EDGE, top, width, commands));
            let start = to.row_right(right, top + 8, 30, &[p.commands_close]);
            to.put(p.commands_title, x, top + 14, start - x - 12, 22);
            for (row, line) in (0..).zip(p.commands.chunks(3)) {
                let y = top + 46 + 35 * row;
                let start = to.row_right(right, y, 30, &line[2..]);
                to.put(line[0], x, y + 7, 100, 18);
                to.put(line[1], x + 100, y, start - x - 108, 30);
            }
            to.put(p.commands_hint, x, top + 190, inner, 38);
        }
        one(2, cards);

        self.put_heading(to, 3, p.headings[2], &[p.refresh], width);
        let notes =
            if p.adapter_notes.text().is_empty() { 0 } else { to.units(p.adapter_notes.text_height(to.px(inner))) + 8 };
        let table = p.adapters.height(height - CARD - 52 - notes - PAD);
        to.put(p.adapters.control, x, CARD + 52, inner, table);
        p.adapters.fit();
        to.put(p.adapter_notes, x, CARD + 52 + table + 8, inner, (notes - 8).max(0));
        one(3, vec![to.area(EDGE, CARD, width, 52 + table + notes + PAD)]);

        let list = 232;
        to.put(p.topics, EDGE + 1, CARD + 8, list - 2, height - CARD - 16);
        p.topics.set_line_height(to.px(32));
        let left = EDGE + list + GAP;
        let wide = width - list - GAP;
        to.put(p.headings[3], left + PAD, CARD + 16, wide - 2 * PAD - 200, 22);
        to.row_right(left + wide - PAD, CARD + 10, 30, &[p.registry]);
        // No box around this field, because nobody types in it.
        let text = to.area(left + PAD, CARD + 48, wide - PAD - 4, height - CARD - 48 - 8);
        p.topic.place(text.left, text.top, text.right - text.left, text.bottom - text.top);
        one(5, vec![to.area(EDGE, CARD, list, height - CARD), to.area(left, CARD, wide, height - CARD)]);
    }

    pub fn enable_other_buttons(&self) {
        let p = &self.other;
        let chosen = self.profile_to_repeat().is_some();
        p.repeat[4..].iter().for_each(|control| control.enable(chosen));
        self.fill_commands();
    }

    /// The profile that is picked below the schedules.
    fn profile_to_repeat(&self) -> Option<String> {
        let list = self.other.repeat[0];
        (list.chosen()? > 0).then(|| list.text())
    }

    fn fill_repeat(&self, names: &[&str]) {
        let list = self.other.repeat[0];
        let chosen = self.profile_to_repeat();
        list.set_items(&[&[PROFILE_FIRST], names].concat());
        list.choose(names.iter().position(|name| chosen.as_deref() == Some(*name)).map_or(0, |i| i + 1));
    }

    /// Shows profiles here and on the Scan page, and the schedules.
    pub fn show_profiles(&self) {
        let profiles = self.settings.borrow().profiles.clone();
        let rows = profiles
            .iter()
            .enumerate()
            .map(|(index, (name, s))| {
                let targets = s.targets.replace('\n', ", ");
                let cells = vec![name.clone(), s.site.clone(), targets, s.tcp.clone(), s.udp.clone(), String::new()];
                TableRow { id: index as i64, cells, buttons: vec!["Load", "Remove"], ..Default::default() }
            })
            .collect();
        self.other.profiles.set_rows(rows, true);
        let names: Vec<&str> = profiles.keys().map(String::as_str).collect();
        self.fill_repeat(&names);
        self.scan.set_profiles(&names);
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
                    cells: vec![s.profile, report::duration(s.every_minutes as f64 * 60.0), next, last, String::new()],
                    buttons: vec![if s.enabled { "Pause" } else { "Resume" }, "See command line", "Remove"],
                    color: Some((3, color)),
                    ..Default::default()
                }
            })
            .collect();
        self.other.schedules.set_rows(rows, true);
        self.enable_other_buttons();
        self.arrange();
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

    fn schedule(&self, id: i64) -> Option<Schedule> {
        self.store.schedules().ok()?.into_iter().find(|s| s.id == id)
    }

    /// The pace that is filled in.
    fn minutes(&self) -> Result<u32> {
        let hours = self.other.repeat[2].text().trim().replace(',', ".").parse::<f64>().ok();
        let minutes = hours.map(|h| (h * 60.0).round()).filter(|m| (1.0..=525_600.0).contains(m));
        minutes.map(|m| m as u32).ok_or_else(|| Error::Invalid(HOURS_WRONG.into()))
    }

    pub fn add_schedule(&self) {
        let Some(name) = self.profile_to_repeat() else { return };
        let added = self.minutes().and_then(|minutes| self.store.add_schedule(&name, minutes));
        if self.told(added).is_some() {
            self.show_profiles();
            self.start_due_schedule();
        }
    }

    pub fn pause_schedule(&self, id: i64) {
        if let Some(schedule) = self.schedule(id) {
            let _ = self.told(self.store.enable_schedule(schedule.id, !schedule.enabled));
            self.show_profiles();
        }
    }

    /// The profile and pace that the commands are for: a saved schedule, or what is filled in now. The pace is
    /// missing while the hours hold no number.
    fn wanted_commands(&self) -> Option<(String, Option<u32>)> {
        match self.other.source.get()? {
            Source::Profile => Some((self.profile_to_repeat()?, self.minutes().ok())),
            Source::Schedule(id) => self.schedule(id).map(|s| (s.profile, Some(s.every_minutes))),
        }
    }

    pub fn fill_commands(&self) {
        let p = &self.other;
        let Some((profile, minutes)) = self.wanted_commands() else {
            return self.see_commands(None);
        };
        let Ok(program) = std::env::current_exe() else { return };
        let every = minutes.map(|m| format!(", every {}", report::duration(f64::from(m) * 60.0)));
        let saved = if p.source.get() == Some(Source::Profile) { " (no schedule is added)" } else { "" };
        p.commands_title.set_text(&format!("Commands for \"{profile}\"{}{saved}", every.unwrap_or_default()));
        let command = outside::scan_command(&program, self.paths.chosen_folder(), &profile);
        let settings = self.settings.borrow();
        let linux = settings.profile(&profile).map(|s| outside::linux_command(s, &profile)).unwrap_or_default();
        let task = minutes.and_then(|m| outside::task_command(&command, &profile, m));
        let cron = minutes.and_then(|m| outside::cron_line(&linux, m));
        let or = |line: &Option<String>, why| match line {
            Some(line) => line.clone(),
            None if minutes.is_none() => HOURS_WRONG.to_string(),
            None => String::from(why),
        };
        let lines = &p.commands;
        lines[1].set_text(&command);
        lines[4].set_text(&or(&task, "Not possible for this one; make the task by hand."));
        lines[5].enable(task.is_some());
        lines[7].set_text(&linux);
        lines[10].set_text(&or(&cron, "cron cannot keep this pace. Use one such as 6, 12 or 24 hours."));
        lines[11].enable(cron.is_some());
    }

    /// Copies the line in this row of the panel.
    pub fn copy_command(&self, row: usize) {
        copy_text(&self.other.commands[row * 3 + 1].text());
    }

    /// Shows the commands for what is filled in or for a schedule, or hides them.
    pub fn see_commands(&self, source: Option<Source>) {
        if self.other.source.get() == source {
            return;
        }
        self.other.show_commands(source);
        if source.is_some() {
            self.fill_commands();
        }
        self.arrange();
    }

    pub fn remove_schedule(&self, id: i64) {
        let Some(schedule) = self.schedule(id) else { return };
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
                let can_scan = i.suggested_target().is_some();
                TableRow {
                    id: i.index.into(),
                    buttons: if can_scan { vec!["Scan this network"] } else { Vec::new() },
                    color: Some((1, if i.up { GOOD } else { MUTED })),
                    cells: vec![
                        i.name,
                        i.state,
                        join(i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect()),
                        join(i.gateways.iter().map(ToString::to_string).collect()),
                        join(notes),
                        i.label,
                        String::new(),
                    ],
                    ..Default::default()
                }
            })
            .collect();
        self.other.adapters.set_rows(rows, true);
        let notes: String = net::capabilities().notes.iter().map(|note| format!("Note: {note}.\n")).collect();
        self.other.adapter_notes.set_text(notes.trim_end());
        self.arrange();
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
