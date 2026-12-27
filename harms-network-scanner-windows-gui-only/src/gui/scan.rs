use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use harms_network_scanner_windows_gui_only::ipv6::{self, Neighbour};
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::plan::{self, Plan};
use harms_network_scanner_windows_gui_only::ports::{LISTS, PortList};
use harms_network_scanner_windows_gui_only::runner::{self, Finished};
use harms_network_scanner_windows_gui_only::settings::Settings;
use harms_network_scanner_windows_gui_only::target::TargetSpec;
use harms_network_scanner_windows_gui_only::time::Time;
use harms_network_scanner_windows_gui_only::{
    Cancel, Discovery, Error, HostReport, Liveness, PortRun, Progress, Proto, Result, ScanEvent, ScanSettings,
    ScanStatus, Technique, compare, net, report,
};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::{PBM_SETPOS, PBM_SETRANGE32};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::device::{SHOW, Show};
use super::history::View;
use super::look::{self, PAGE, Scroll, Surface, WHITE};
use super::win::{Control, SS_OWNERDRAW, Table, TableRow, ask, ask_or_cancel, message, open_outside};
use super::{App, CARD, EDGE, GAP, Layout, PAD, PAGE_CLASS, Page, button, device, id, label};

pub const START: &str = "Start scan";
pub const STOP: &str = "Stop";
const MORE: &str = "&More options";
const FEWER: &str = "&Fewer options";
const TARGET_HELP: &str = "\
Type what to scan, one per line or with commas between:

192.168.1.0/24 \u{2013} a whole network, 256 addresses
192.168.1.10-20 \u{2013} a part of it, from .10 to .20
192.168.1.10 \u{2013} one device
printer.local \u{2013} one device by name

The number after the slash is the size of the network. Most home and office networks use /24.
The Adapters page can fill in your own network. \"Find IPv6 devices\" adds the devices nearby that \
have an IPv6 address.

Click for more in the guide.";
const PORT_HELP: &str = "\
Pick a list for what you are looking for, such as web servers or Remote Desktop, \
or type ports below: 80,443,8000-8100

TCP is what most services use. A few use UDP, such as DNS, VPNs and SNMP. UDP is slow to scan, \
so it starts at none.

A port is a numbered door of a device: 443 is for web pages, 3389 for Remote Desktop. \
The guide says what each one is for.

You can make your own lists on the Settings page.

Click for more in the guide.";
const FIND_HELP: &str = "\
Automatically: ARP on your own network (Neighbor Discovery for IPv6), together with ping and a few ports. This also finds devices \
whose firewall hides everything.

ARP only: a quick, quiet list of what is plugged in. It works on your own network, \
not through a router.

TCP only: a few ports, for networks where ping is unwelcome.

Click for more in the guide.";
/// The last line of the port lists, for ports typed by hand.
const OWN_PORTS: &str = "Typed by hand below";
const FIND_IPV6: &str = "Find IPv6 devices";
const AUTOMATIC: &str = "Automatic";
/// Choices for what a finished scan is compared with.
const COMPARE: [&str; 3] = ["the scan before it", "the original", "nothing"];

const DISCOVERY: [(Discovery, &str); 4] = [
    (Discovery::Auto, "Automatically"),
    (Discovery::Arp, "ARP only"),
    (Discovery::Tcp, "TCP only"),
    (Discovery::Off, "Skip, scan all"),
];
const TECHNIQUE: [(Technique, &str); 2] = [(Technique::Connect, "Connect"), (Technique::Syn, net::SYN_LABEL)];

type Ipv6Search = JoinHandle<Result<Vec<Neighbour>>>;

/// A scan on its own thread. The window only looks at what it left here.
struct Job {
    stop: Cancel,
    news: Arc<Mutex<Vec<ScanEvent>>>,
    /// `None` inside means another copy of the program took the schedule first.
    thread: JoinHandle<Result<Option<Finished>>>,
}

#[derive(Default)]
struct Live {
    progress: Progress,
    /// Hosts that are alive or have an open port. Addresses without a host are only counted.
    hosts: BTreeMap<IpAddr, (Option<HostReport>, Vec<PortRun>)>,
    warnings: Vec<String>,
}

/// Width of the cards at the left.
const LEFT: i32 = 350;
/// Where the options that open below the form begin.
const OPTIONS_AT: i32 = 432;
const CHOOSE: &str = "Choose what to scan, then press Start scan. Every scan is saved in History.";

pub struct ScanPage {
    /// Holds the form, and scrolls when that is too tall.
    pub form: Scroll,
    /// What every scan needs. The last four, for the profile, are in a card of their own.
    basics: [Control; 13],
    /// The question marks beside the targets and the port list.
    /// For the targets, the ports and finding hosts.
    help: [Control; 3],
    /// The label and the list for UDP, beside the ones for TCP.
    udp_list: [Control; 2],
    find_ipv6: Control,
    clear: Control,
    /// Puts the gateway under "Leave out".
    use_gateway: Control,
    reset: Control,
    /// The first four, for the site and what to leave out, stand among the basics. "More options" shows the others.
    options: [Control; 23],
    refresh: Control,
    /// The names behind the lines of "Send from", after the automatic choice.
    adapter_names: RefCell<Vec<String>>,
    more: Control,
    plan: Control,
    start: Control,
    status: Control,
    tiles: [Control; 4],
    bar: Control,
    warnings: Control,
    pub only_open: Control,
    pub adapters: Control,
    show: [Control; 2],
    compare: [Control; 2],
    pub open: Control,
    /// Opens the page with the person's own lists.
    my_lists: Control,
    /// Under the title: what the result means, or what to do first.
    note: Control,
    /// Whether there is a scan to show.
    begun: Cell<bool>,
    pub results: Table,
    options_shown: Cell<bool>,
    job: RefCell<Option<Job>>,
    /// The adapter it looks on, and the thread.
    ipv6_search: RefCell<Option<(String, Ipv6Search)>>,
    live: RefCell<Live>,
    finished: Cell<Option<i64>>,
    outcome: RefCell<String>,
    /// The profile that was picked or saved last, which Save updates without asking.
    profile: RefCell<String>,
    /// The gateway of the adapter that is chosen, as last put under "Leave out".
    gateway: RefCell<String>,
    /// What "Leave out" held at the last look, to notice that the person emptied it.
    left_out: RefCell<String>,
    emptied: Cell<bool>,
}

fn field(page: HWND) -> Control {
    Control::new(page, "EDIT", "", WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32, 0, id::FIELD)
}

pub fn combo(page: HWND, id: u16, editable: bool) -> Control {
    let kind = if editable { CBS_DROPDOWN | CBS_AUTOHSCROLL } else { CBS_DROPDOWNLIST } as u32;
    let list = Control::new(page, "COMBOBOX", "", WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | kind, 0, id);
    look::dress_combo(list);
    list
}

fn check(page: HWND, text: &str) -> Control {
    Control::new(page, "BUTTON", text, WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32, 0, id::FIELD)
}

impl ScanPage {
    pub fn new(page: HWND) -> Self {
        let profile = [
            label(page, "Profile", id::HEADING),
            combo(page, id::PROFILE, true),
            button(page, "Sa&ve", id::SAVE_PROFILE),
            label(page, "", id::LABEL),
        ];
        let panel =
            Control::new(page, PAGE_CLASS, "", WS_VISIBLE | WS_CLIPCHILDREN | WS_VSCROLL, WS_EX_CONTROLPARENT, 0);
        let form = panel.0;
        // The order in which controls are made is the order in which Tab visits them, and a label
        // names the field made after it for screen readers.
        let name = |text| label(form, text, id::LABEL);
        let beside = |text| label(page, text, id::LABEL);
        let targets_style =
            WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL) as u32;
        let results_page = Self {
            form: Scroll::new(panel),
            basics: [
                name("What to scan"),
                Control::new(form, "EDIT", "", targets_style, 0, id::FIELD),
                name("Ports to look for"),
                name("TCP list"),
                combo(form, id::PORT_LIST, false),
                name("TCP ports"),
                field(form),
                name("UDP ports"),
                field(form),
                profile[0],
                profile[1],
                profile[2],
                profile[3],
            ],
            help: [(id::TARGET_HELP, TARGET_HELP), (id::PORT_HELP, PORT_HELP), (id::FIND_HELP, FIND_HELP)].map(
                |(id, text)| {
                    let mark = button(form, "Help", id);
                    mark.tip(form, text);
                    mark
                },
            ),
            udp_list: [name("UDP list"), combo(form, id::UDP_LIST, false)],
            find_ipv6: button(form, FIND_IPV6, id::FIND_IPV6),
            clear: button(form, "Clear", id::CLEAR),
            use_gateway: button(form, "Gateway", id::USE_GATEWAY),
            reset: button(page, "Rese&t", id::RESET),
            options: [
                name("Site (optional)"),
                field(form),
                name("Leave out"),
                field(form),
                name("Send from"),
                combo(form, id::FIELD, false),
                name("Find hosts"),
                combo(form, id::FIELD, false),
                name("TCP method"),
                combo(form, id::TECHNIQUE, false),
                name("Timeout (ms)"),
                field(form),
                name("Extra tries"),
                field(form),
                name("Probes at once"),
                field(form),
                name("Per second (0: any)"),
                field(form),
                name("Site notes: address, contact…"),
                Control::new(form, "EDIT", "", targets_style, 0, id::FIELD),
                check(form, "Read greetings from open ports"),
                check(form, "Look up device names"),
                check(form, "Check ports of silent addresses too"),
            ],
            refresh: button(form, "Refresh", id::REFRESH_SEND),
            adapter_names: RefCell::default(),
            more: button(form, MORE, id::MORE),
            plan: label(page, "", id::LABEL),
            start: button(page, START, id::START),
            status: label(page, "Results", id::HEADING),
            tiles: ["0 checked", "0 alive", "0 open ports", "0 silent"]
                .map(|text| Control::new(page, "STATIC", text, WS_VISIBLE | SS_OWNERDRAW, 0, id::TILE)),
            bar: Control::new(page, "msctls_progress32", "Progress", WS_VISIBLE, 0, 0),
            warnings: label(page, "", id::WARNING),
            show: [beside("Show"), combo(page, id::COMPARE_CHOICE, false)],
            only_open: super::only_open(page),
            adapters: super::show_adapters(page),
            compare: [beside("Compare with"), combo(page, id::COMPARE_CHOICE, false)],
            results: Table::new(page, id::RESULTS, "Results", true).by_device(),
            open: button(page, "&Open in History", id::OPEN_IN_HISTORY),
            my_lists: button(form, "My lists…", id::MY_LISTS),
            note: label(page, CHOOSE, id::MUTED),
            begun: Cell::new(false),
            options_shown: Cell::new(false),
            job: RefCell::default(),
            ipv6_search: RefCell::default(),
            live: RefCell::default(),
            finished: Cell::new(None),
            outcome: RefCell::default(),
            profile: RefCell::default(),
            gateway: RefCell::default(),
            left_out: RefCell::default(),
            emptied: Cell::new(false),
        };
        // In the order in which they stand on the page.
        let p = &results_page;
        let (b, o) = (&p.basics, &p.options);
        let order = [
            b[1],
            p.help[0],
            p.clear,
            p.find_ipv6,
            o[2],
            o[3],
            p.use_gateway,
            b[2],
            p.help[1],
            p.my_lists,
            b[3],
            b[4],
            p.udp_list[0],
            p.udp_list[1],
            b[5],
            b[6],
            b[7],
            b[8],
            o[0],
            o[1],
            p.more,
            o[4],
            o[5],
            p.refresh,
            o[6],
            o[7],
            p.help[2],
        ];
        order.windows(2).for_each(|pair| pair[1].follow(pair[0]));
        p.reset.follow(p.start);
        results_page.fill_choices();
        results_page
    }

    fn fill_choices(&self) {
        self.basics[8].hint("none");
        look::dress_bar(self.bar);
        self.basics[10].combo_hint("Pick one, or name a new one");
        self.options[1].hint("Where this network is");
        self.options[7].set_items(&DISCOVERY.map(|d| d.1));
        self.options[9].set_items(&TECHNIQUE.map(|t| t.1));
        self.options[4..].iter().chain([&self.refresh, &self.help[2]]).for_each(|c| c.show(false));
        self.bar.send(PBM_SETRANGE32, 0, 1000);
        self.compare[1].set_items(&COMPARE);
        self.compare[1].choose(0);
        self.show[1].set_items(&SHOW.map(|s| s.1));
        self.show[1].choose(0);
        self.results.set_empty_text("Hosts and open ports appear here while the scan runs.");
    }

    /// Keeps the name the person typed.
    pub fn set_profiles(&self, names: &[&str]) {
        let typed = self.basics[10].text();
        self.basics[10].set_items(names);
        self.basics[10].set_text(&typed);
    }

    pub fn show_profile_name(&self, name: &str) {
        *self.profile.borrow_mut() = name.to_string();
        self.basics[10].set_text(name);
    }

    pub fn focus(&self) {
        self.basics[1].focus();
    }
}

impl App {
    pub fn start_scan_page(&self) {
        // Offers the network this computer is on, so the first scan needs no typing.
        self.find_adapters();
        let last = self.settings.borrow();
        match last.last.clone().filter(|_| !last.start_fresh) {
            Some((profile, settings)) => {
                self.scan.show_profile_name(&profile);
                self.fill_form(&settings);
            }
            None => self.fill_form(&self.usual_setup()),
        }
    }

    fn usual_setup(&self) -> ScanSettings {
        let targets = self.adapters.borrow().iter().filter(|i| i.default).find_map(|i| i.suggested_target());
        let include = self.settings.borrow().include_gateway;
        let exclude = if include { String::new() } else { net::gateway_to_leave_out(&self.adapters.borrow(), "") };
        ScanSettings { targets: targets.unwrap_or_default(), exclude, ..Default::default() }
    }

    /// Back to how the page looks the very first time. Everything saved stays.
    pub fn reset_form(&self) {
        let question = "Set the Scan page back to the defaults? Your profiles, port lists and saved scans stay.";
        if ask(self.main.0, question) {
            self.scan.show_profile_name("");
            self.fill_form(&self.usual_setup());
        }
    }

    /// Remembers the page for the next time. A form with a mistake in it leaves the last one as it was.
    pub fn keep_form(&self) {
        if let Ok(settings) = self.read_form() {
            let profile = self.scan.profile.borrow().clone();
            // The window may be closing, so a full disk must not hold it open with a message.
            let _ = Settings::remember(&self.paths.settings, |s| s.last = Some((profile, settings)));
        }
    }

    pub fn arrange_scan(&self, to: &Layout, (width, height): (i32, i32)) {
        let p = &self.scan;
        let b = &p.basics;
        let inner = LEFT - 2 * PAD;
        // The line about the profile only takes room when it has something to say.
        let first = 84 + if b[12].text().is_empty() { 0 } else { 20 };
        let mut cards = vec![to.area(EDGE, CARD, LEFT, first)];
        to.put(b[9], EDGE + PAD, CARD + 12, inner, 20);
        let save = to.wide(b[11]);
        to.put(b[10], EDGE + PAD, CARD + 40, inner - save - 8, 300);
        to.put(b[11], EDGE + PAD + inner - save, CARD + 40, save, 30);
        to.put(b[12], EDGE + PAD, CARD + 76, inner, first - 84);

        // The form scrolls. What the scan would do and the button to start it stay in view below it.
        let open = p.options_shown.get();
        let top = CARD + first + GAP;
        cards.push(to.area(EDGE, top, LEFT, height - top));
        let content = if open { OPTIONS_AT + 404 } else { OPTIONS_AT };
        let room = height - top - 4 - 34 - PAD;
        let plan = 70;
        let view = (room - plan - 8).min(content);
        to.put(p.form.panel, EDGE + 1, top + 4, LEFT - 2, view);
        self.arrange_form(to, content, view < content);
        let line = to.area(EDGE + 1, top + 4 + view, LEFT - 2, if view < content { 1 } else { 0 });
        to.put(p.plan, EDGE + PAD, top + 4 + view + 6, inner, room - view - 12);
        to.put(p.start, EDGE + PAD, height - PAD - 34, 120, 34);
        to.row_right(EDGE + PAD + inner, height - PAD - 34, 34, &[p.reset]);

        let left = EDGE + LEFT + GAP;
        let width = EDGE + width - left;
        let (x, inner) = (left + PAD, width - 2 * PAD);
        let (begun, finished) = (p.begun.get(), p.finished.get().is_some());
        let live = [p.bar, p.only_open, p.adapters, self.search[0], p.results.control];
        live.iter().chain(&p.tiles).for_each(|control| control.show(begun));
        p.compare.iter().chain(&p.show).chain([&p.open]).for_each(|control| control.show(finished));
        let mut right = x + inner - 24;
        to.put(self.page_help[0], right, CARD + 13, 24, 24);
        if finished {
            right = to.row_right(right - 10, CARD + 10, 30, &[p.open]);
        }
        to.put(p.status, x, CARD + 15, right - x - 12, 22);
        let said = if p.note.text().is_empty() { 0 } else { to.units(p.note.text_height(to.px(inner))).min(64) + 2 };
        to.put(p.note, x, CARD + 44, inner, said);
        let warned = if p.warnings.text().is_empty() { 0 } else { 44 };
        let mut upper = 44 + said + if said > 0 { 8 } else { 0 };
        if begun {
            to.put(p.warnings, x, CARD + upper, inner, warned);
            to.put(p.bar, x, CARD + upper + warned + 2, inner, 7);
            let mut at = x;
            for tile in p.tiles {
                // Room for a few more digits than there are now.
                let wide = to.units(tile.text_width()) + 36;
                to.put(tile, at, CARD + upper + warned + 19, wide, 22);
                at += wide;
            }
            upper += warned + 41 + 6;
        }
        cards.push(to.area(left, CARD, width, upper + 6));

        if begun {
            let top = CARD + upper + 6 + GAP;
            let at = to.row(x, top + 15, 24, &[p.only_open, p.adapters]) + 4;
            to.put(self.search[0], at, top + 12, 280.min(x + inner - at), 30);
            let mut table = top + 54;
            if finished {
                let compare = to.text(p.compare[0]) + 6;
                to.put(p.compare[0], x, top + 57, compare, 18);
                to.put(p.compare[1], x + compare, top + 50, 180, 200);
                let next = x + compare + 180 + 16;
                to.put(p.show[0], next, top + 57, 36, 18);
                to.put(p.show[1], next + 38, top + 50, 190, 240);
                table += 38;
            }
            let tall = p.results.height(height - table - PAD);
            to.put(p.results.control, x, table, inner, tall);
            p.results.fit();
            cards.push(to.area(left, top, width, table + tall + PAD - top));
        }
        look::set_surface(self.pages[0], Surface { back: PAGE, cards, lines: vec![line] });
    }

    /// The part that scrolls: `height` is how tall it is inside.
    fn arrange_form(&self, page: &Layout, height: i32, scrolls: bool) {
        let p = &self.scan;
        p.form.set_content(page.px(height));
        let to = &Layout { dpi: page.dpi, up: p.form.at() };
        let (b, o) = (&p.basics, &p.options);
        // As in the cards, but from the edge of the panel.
        let x = PAD - 1;
        let width = LEFT - 2 * PAD - if scrolls { 12 } else { 0 };
        let half = (width - 12) / 2;
        let (right, end) = (x + half + 12, x + width);

        let named = |label: Control, help: Option<Control>, y: i32| {
            to.put(label, x, y, to.text(label), 18);
            if let Some(help) = help {
                to.put(help, x + to.text(label) + 6, y - 2, 20, 20);
            }
        };
        named(b[0], Some(p.help[0]), 12);
        to.row_right(end, 7, 24, &[p.clear]);
        to.put(b[1], x, 36, width, 68);
        to.put(p.find_ipv6, x, 111, to.wide(p.find_ipv6) - 8, 24);
        named(o[2], None, 148);
        to.row_right(end, 142, 24, &[p.use_gateway]);
        to.put(o[3], x, 169, width, 30);
        named(b[2], Some(p.help[1]), 210);
        to.row_right(end, 205, 24, &[p.my_lists]);
        to.put(b[3], x, 234, half, 18);
        to.put(b[4], x, 253, half, 400);
        to.put(p.udp_list[0], right, 234, half, 18);
        to.put(p.udp_list[1], right, 253, half, 400);
        // The names are longer than the boxes, so the open lists are wider.
        for list in [b[4], p.udp_list[1]] {
            list.send(CB_SETDROPPEDWIDTH, to.px(LEFT) as usize, 0);
        }
        for (x, label, field) in [(x, b[5], b[6]), (right, b[7], b[8])] {
            to.put(label, x, 290, half, 18);
            to.put(field, x, 309, half, 30);
        }
        to.put(o[0], x, 346, width, 18);
        to.put(o[1], x, 365, width, 30);
        to.put(p.more, x - 4, 402, to.text(p.more) + 34, 24);

        let top = OPTIONS_AT;
        named(o[4], None, top + 6);
        to.row_right(end, top, 24, &[p.refresh]);
        // A pull-down list takes the height of its open list.
        to.put(o[5], x, top + 27, width, 240);
        for (index, pair) in o[6..18].chunks(2).enumerate() {
            let (x, y) = (if index % 2 == 0 { x } else { right }, top + 64 + 58 * (index as i32 / 2));
            to.put(pair[0], x, y, if index == 0 { to.text(pair[0]) } else { half }, 18);
            to.put(pair[1], x, y + 19, half, if index < 2 { 240 } else { 30 });
        }
        to.put(p.help[2], x + to.text(o[6]) + 6, top + 61, 20, 20);
        to.put(o[18], x, top + 238, width, 18);
        to.put(o[19], x, top + 257, width, 58);
        for (index, check) in (0..).zip(&o[20..]) {
            to.put(*check, x, top + 323 + 25 * index, width, 24);
        }
        look::set_surface(p.form.panel, Surface { back: WHITE, ..Default::default() });
    }

    pub fn flip_options(&self) {
        let p = &self.scan;
        let shown = !p.options_shown.get();
        p.options_shown.set(shown);
        p.options[4..].iter().chain([&p.refresh, &p.help[2]]).for_each(|c| c.show(shown));
        p.more.set_text(if shown { FEWER } else { MORE });
        self.arrange();
        if shown {
            // They open below; this brings as many of them into view as fit.
            let layout = Layout { dpi: self.main.dpi(), up: 0 };
            p.form.to(layout.px(OPTIONS_AT - 34));
        }
    }

    pub fn is_open(&self) -> bool {
        self.scan.options_shown.get()
    }

    /// Says how it stands, and what that means.
    fn say(&self, title: &str, note: &str) {
        self.scan.status.set_text(title);
        self.scan.note.set_text(note);
        self.arrange();
    }

    pub fn fill_form(&self, s: &ScanSettings) {
        let (b, o) = (&self.scan.basics, &self.scan.options);
        b[1].set_text(&s.targets);
        b[6].set_text(&s.tcp);
        b[8].set_text(&s.udp);
        o[1].set_text(&s.site);
        o[3].set_text(&s.exclude);
        o[19].set_text(&s.notes);
        self.show_adapter_choices(&s.interface);
        // These belong to the setup that is filled in, so the check below must not replace them.
        *self.scan.gateway.borrow_mut() = net::gateway_to_leave_out(&self.adapters.borrow(), &s.interface);
        *self.scan.left_out.borrow_mut() = s.exclude.clone();
        self.scan.emptied.set(false);
        self.hint_gateway();
        o[7].choose(DISCOVERY.iter().position(|d| d.0 == s.discovery).unwrap_or(0));
        o[9].choose(TECHNIQUE.iter().position(|t| t.0 == s.technique).unwrap_or(0));
        o[11].set_text(&s.timeout_ms.to_string());
        o[13].set_text(&s.retries.to_string());
        o[15].set_text(&s.concurrency.to_string());
        o[17].set_text(&s.rate.to_string());
        o[20].set_checked(s.banners);
        o[21].set_checked(s.resolve_names);
        o[22].set_checked(s.scan_unknown);
        self.soon();
    }

    fn chosen_adapter(&self) -> String {
        let chosen = self.scan.options[5].chosen().and_then(|i| i.checked_sub(1));
        chosen.and_then(|i| self.scan.adapter_names.borrow().get(i).cloned()).unwrap_or_default()
    }

    /// Lets a gateway that was filled in follow the adapter, and never touches what the person typed.
    fn follow_gateway(&self) {
        let p = &self.scan;
        let field = p.options[3];
        let now = field.text().trim().to_string();
        if now.is_empty() && !p.left_out.borrow().is_empty() {
            p.emptied.set(true);
            self.hint_gateway();
        }
        *p.left_out.borrow_mut() = now.clone();
        let new = net::gateway_to_leave_out(&self.adapters.borrow(), &self.chosen_adapter());
        let old = p.gateway.replace(new.clone());
        if old == new {
            return;
        }
        let filled_in = if old.is_empty() { !self.settings.borrow().include_gateway } else { true };
        if now == old && filled_in && !p.emptied.get() {
            *p.left_out.borrow_mut() = new.clone();
            field.set_text(&new);
        }
        self.hint_gateway();
    }

    fn hint_gateway(&self) {
        let gateway = self.scan.gateway.borrow();
        let offers = self.settings.borrow().include_gateway && !gateway.is_empty() && !self.scan.emptied.get();
        self.scan.options[3].hint(&if offers { format!("{gateway} (Tab)") } else { "nothing".to_string() });
    }

    /// Fills in the gateway when Tab is pressed in the empty field. An empty field stays empty when it
    /// was the person who emptied it, or when the gateway would have been filled in by itself.
    pub fn tab_fills_gateway(&self, window: HWND) -> bool {
        let p = &self.scan;
        let field = p.options[3];
        let wanted = window == field.0
            && field.text().trim().is_empty()
            && !p.gateway.borrow().is_empty()
            && !p.emptied.get()
            && self.settings.borrow().include_gateway;
        if wanted {
            self.use_gateway();
        }
        wanted
    }

    pub fn use_gateway(&self) {
        let p = &self.scan;
        let gateway = p.gateway.borrow().clone();
        if gateway.is_empty() {
            return message(self.main.0, "The network adapter of this scan has no gateway.", MB_ICONINFORMATION);
        }
        let now = p.options[3].text().trim().to_string();
        if !now.split([',', ' ']).any(|word| word == gateway) {
            p.options[3].set_text(&if now.is_empty() { gateway } else { format!("{gateway}, {now}") });
        }
        p.emptied.set(false);
        self.hint_gateway();
        p.options[3].focus();
        self.soon();
    }

    /// Fills or empties the field right away when the setting changes, unless it holds something else.
    pub fn gateway_setting_changed(&self) {
        let include = self.settings.borrow().include_gateway;
        let field = self.scan.options[3];
        let (now, gateway) = (field.text().trim().to_string(), self.scan.gateway.borrow().clone());
        if include && now == gateway {
            field.set_text("");
        } else if !include && now.is_empty() {
            field.set_text(&gateway);
        }
        *self.scan.left_out.borrow_mut() = field.text();
        self.scan.emptied.set(false);
        self.hint_gateway();
        self.soon();
    }

    /// Fills in a network of this computer and sends from its adapter.
    pub fn use_network(&self, target: &str, adapter: &str) {
        self.scan.basics[1].set_text(target);
        self.show_adapter_choices(adapter);
    }

    /// Fills "Send from" with the adapters that were found last and picks one by name. The scan
    /// itself looks again, so an adapter that has gone is noticed before anything is sent.
    fn show_adapter_choices(&self, wanted: &str) {
        let mut names = Vec::new();
        let default = self.adapters.borrow().iter().find(|a| a.default).map(|a| a.with_range());
        let mut lines = vec![default.map_or(AUTOMATIC.into(), |adapter| format!("{AUTOMATIC}: {adapter}"))];
        for adapter in self.adapters.borrow().iter().filter(|a| a.up || a.name == wanted) {
            lines.push(format!("{}{}", adapter.with_range(), if adapter.up { "" } else { " (not connected)" }));
            names.push(adapter.name.clone());
        }
        if !wanted.is_empty() && !names.iter().any(|name| name == wanted) {
            lines.push(format!("{wanted} (not found)"));
            names.push(wanted.to_string());
        }
        let choice = self.scan.options[5];
        choice.set_items(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        choice.choose(names.iter().position(|name| name == wanted).map_or(0, |i| i + 1));
        *self.scan.adapter_names.borrow_mut() = names;
    }

    pub fn refresh_adapter_choices(&self) {
        let wanted = self.chosen_adapter();
        if self.find_adapters() {
            self.show_adapter_choices(&wanted);
            self.soon();
        }
    }

    /// Reads the adapters of this computer and remembers them.
    pub fn find_adapters(&self) -> bool {
        self.told(net::interfaces()).map(|list| *self.adapters.borrow_mut() = list).is_some()
    }

    fn read_form(&self) -> Result<ScanSettings> {
        fn number<T: std::str::FromStr>(field: Control, name: &str) -> Result<T> {
            let text = field.text();
            text.trim().parse().map_err(|_| Error::Invalid(format!("{name} needs a whole number, not \"{text}\"")))
        }
        let (b, o) = (&self.scan.basics, &self.scan.options);
        Ok(ScanSettings {
            targets: b[1].text().trim().to_string(),
            exclude: o[3].text().trim().to_string(),
            tcp: b[6].text().trim().to_string(),
            udp: b[8].text().trim().to_string(),
            technique: o[9].chosen().map_or(Technique::Connect, |i| TECHNIQUE[i].0),
            discovery: o[7].chosen().map_or(Discovery::Auto, |i| DISCOVERY[i].0),
            scan_unknown: o[22].checked(),
            concurrency: number(o[15], "Probes at once")?,
            timeout_ms: number(o[11], "Timeout")?,
            retries: number(o[13], "Extra tries")?,
            rate: number(o[17], "Per second")?,
            banners: o[20].checked(),
            resolve_names: o[21].checked(),
            interface: self.chosen_adapter(),
            site: o[1].text().trim().to_string(),
            notes: o[19].text().trim().to_string(),
        })
    }

    /// The lists for one kind of ports, by the name they are shown with.
    fn port_lists(&self, proto: Proto) -> Vec<(String, String)> {
        // The person's own come first, because they made them for a reason. Only UDP starts with none.
        let (none, others): (Vec<_>, Vec<_>) = LISTS.iter().partition(|list| list.word == "none");
        let built_in = |list: &&PortList| (list.title.to_string(), list.ports(proto).to_string());
        let settings = self.settings.borrow();
        let own = settings.port_lists.iter().map(|(name, ports)| (name.clone(), ports.of(proto).to_string()));
        let lists = own.chain(others.iter().map(built_in));
        if proto == Proto::Udp {
            [("No UDP ports".to_string(), "none".to_string())].into_iter().chain(lists).collect()
        } else {
            lists.chain(none.iter().map(built_in)).collect()
        }
    }

    /// The pull-down list and the field below it.
    fn port_controls(&self, proto: Proto) -> (Control, Control) {
        let p = &self.scan;
        match proto {
            Proto::Tcp => (p.basics[4], p.basics[6]),
            _ => (p.udp_list[1], p.basics[8]),
        }
    }

    pub fn show_port_lists(&self) {
        for proto in [Proto::Tcp, Proto::Udp] {
            let lists = self.port_lists(proto);
            let names: Vec<&str> = lists.iter().map(|(name, _)| name.as_str()).chain([OWN_PORTS]).collect();
            self.port_controls(proto).0.set_items(&names);
        }
        self.match_port_lists();
    }

    /// Shows which lists the two port fields hold at the moment.
    fn match_port_lists(&self) {
        for proto in [Proto::Tcp, Proto::Udp] {
            let (choice, field) = self.port_controls(proto);
            let (now, lists) = (field.text(), self.port_lists(proto));
            let place = lists.iter().position(|(_, ports)| ports == now.trim()).unwrap_or(lists.len());
            if choice.chosen() != Some(place) {
                choice.choose(place);
            }
        }
        let text = if self.typed_ports().is_some() { "Save as list…" } else { "My lists…" };
        if self.scan.my_lists.text() != text {
            self.scan.my_lists.set_text(text);
            self.arrange();
        }
    }

    /// The TCP and UDP ports, if one of them was typed and is not a list yet.
    pub fn typed_ports(&self) -> Option<(String, String)> {
        let [(tcp, tcp_typed), (udp, udp_typed)] = [Proto::Tcp, Proto::Udp].map(|proto| {
            let text = self.port_controls(proto).1.text().trim().to_string();
            let typed = !text.is_empty() && !self.port_lists(proto).iter().any(|(_, ports)| *ports == text);
            (text, typed)
        });
        (tcp_typed || udp_typed).then_some((tcp, udp))
    }

    pub fn pick_port_list(&self, proto: Proto) {
        let (choice, field) = self.port_controls(proto);
        match choice.chosen().and_then(|i| self.port_lists(proto).into_iter().nth(i)) {
            Some((_, ports)) => {
                field.set_text(&ports);
                self.soon();
            }
            None => field.focus(),
        }
    }

    /// Tells whether the profile in use still matches the form, so nobody has to remember.
    fn describe_profile(&self) {
        let name = self.scan.profile.borrow().clone();
        let saved = self.settings.borrow().profiles.get(&name).cloned();
        let text = match (saved, self.read_form()) {
            (Some(saved), Ok(now)) if saved == now => format!("\"{name}\" is up to date"),
            (Some(_), _) => format!("\"{name}\" has changes. Press Save to keep them"),
            _ => String::new(),
        };
        let resized = self.scan.basics[12].text().is_empty() != text.is_empty();
        self.scan.basics[12].set_text(&text);
        if resized {
            self.arrange();
        }
    }

    /// Says what would be scanned, or what is wrong, without sending anything.
    pub fn describe(&self) {
        self.follow_gateway();
        self.match_port_lists();
        self.describe_profile();
        let text = if self.scan.basics[1].text().trim().is_empty() {
            "Enter what to scan. The Adapters page can fill it in for you.".to_string()
        } else {
            match self.read_form().and_then(|settings| plan::describe(&settings)) {
                Ok(plan) => summary(&plan),
                // The first line says it. Choosing or starting a SYN scan shows the rest.
                Err(error) => format!("Not ready: {}", error.to_string().lines().next().unwrap_or_default()),
            }
        };
        self.scan.plan.set_text(&text);
        look::fit_bar(self.scan.basics[1], 3);
        look::fit_bar(self.scan.options[19], 2);
    }

    /// Explains what a SYN scan needs when that is missing, and offers to open the website for it.
    pub fn may_use_technique(&self) -> bool {
        let chosen = self.scan.options[9].chosen().map(|i| TECHNIQUE[i].0);
        let Some(problem) = net::syn_problem().filter(|_| chosen == Some(Technique::Syn)) else { return true };
        if ask(self.main.0, &format!("{problem}\n\nOpen the website of Npcap now?"))
            && !open_outside(self.main.0, net::NPCAP_SITE, "")
        {
            message(self.main.0, &format!("Windows could not open {}.", net::NPCAP_SITE), MB_ICONWARNING);
        }
        false
    }

    pub fn start_or_stop(&self) {
        if let Some(job) = &*self.scan.job.borrow() {
            job.stop.stop();
            self.scan.status.set_text("Stopping…");
            return;
        }
        if !self.may_use_technique() {
            return;
        }
        let ready = self.read_form().and_then(|settings| plan::describe(&settings).map(|_| settings));
        let Some(settings) = self.told(ready) else { return };
        let profile = self.settings.borrow().profiles.iter().find(|(_, p)| **p == settings).map(|(n, _)| n.clone());
        self.keep_form();
        let store = self.store.clone();
        self.begin(move |stop, watch| {
            runner::run(&store, &settings, profile.as_deref(), "window", stop, watch).map(Some)
        });
    }

    fn begin(
        &self,
        work: impl FnOnce(&Cancel, &mut dyn FnMut(&ScanEvent)) -> Result<Option<Finished>> + Send + 'static,
    ) {
        let p = &self.scan;
        let (stop, news) = (Cancel::default(), Arc::<Mutex<Vec<ScanEvent>>>::default());
        let (thread_stop, thread_news) = (stop.clone(), news.clone());
        let thread = std::thread::spawn(move || {
            work(&thread_stop, &mut |event| {
                thread_news.lock().unwrap_or_else(|e| e.into_inner()).push(event.clone());
            })
        });
        *p.job.borrow_mut() = Some(Job { stop, news, thread });
        *p.live.borrow_mut() = Live::default();
        p.finished.set(None);
        p.warnings.set_text("");
        p.start.set_text(STOP);
        p.begun.set(true);
        self.say("Scanning", "");
        p.results.set_empty_text("Looking for hosts…");
        self.show_live();
        self.arrange();
    }

    /// Called several times a second.
    pub fn follow_scan(&self) {
        let p = &self.scan;
        // The thread may end between the two looks, so ask first and collect after.
        let (over, news) = match &*p.job.borrow() {
            None => return,
            Some(job) => {
                let over = job.thread.is_finished();
                (over, std::mem::take(&mut *job.news.lock().unwrap_or_else(|e| e.into_inner())))
            }
        };
        let warned = news.iter().any(|event| matches!(event, ScanEvent::Warning(_)));
        if !news.is_empty() {
            let mut live = p.live.borrow_mut();
            news.into_iter().for_each(|event| live.apply(event));
        }
        if warned {
            let text = p.live.borrow().warnings.join("\n");
            p.warnings.set_text(&text);
            self.arrange();
        }
        self.show_live();
        if over {
            let job = p.job.borrow_mut().take();
            if let Some(job) = job {
                let crashed = || Err(Error::Invalid("the scan crashed; this is a bug".into()));
                self.finish(job.thread.join().unwrap_or_else(|_| crashed()));
            }
        }
    }

    fn finish(&self, outcome: Result<Option<Finished>>) {
        let p = &self.scan;
        p.start.set_text(START);
        p.results.set_empty_text("No host answered.");
        match outcome {
            Ok(Some(finished)) => {
                p.finished.set(Some(finished.id));
                *p.outcome.borrow_mut() = match finished.status {
                    ScanStatus::Complete => "Scan complete",
                    _ => "Scan stopped, results kept",
                }
                .into();
                self.show_result();
            }
            Ok(None) => self.forget_result(),
            Err(error) => self.say("The scan did not finish", &error.to_string()),
        }
        match self.page.get() {
            Page::History => self.show_scans(),
            Page::Profiles => self.show_profiles(),
            _ => {}
        }
    }

    /// Shows a finished scan again with what changed since the scan the person chose to compare with.
    pub fn show_result(&self) {
        let p = &self.scan;
        let Some(id) = p.finished.get() else { return };
        let only_open = self.settings.borrow().only_open;
        let show = p.show[1].chosen().map_or(Show::Everything, |i| SHOW[i].0);
        let choice = p.compare[1].chosen().unwrap_or(0);
        let before = match choice {
            0 => self.store.previous_scan(id),
            1 => self.store.original_scan(id),
            _ => Ok(None),
        };
        let found = before.and_then(|before| {
            let after = self.store.scan(id)?;
            let before = before.map(|before| self.store.scan(before)).transpose()?;
            Ok((before, after))
        });
        let Some((before, after)) = self.told(found) else { return };
        let outcome = p.outcome.borrow().clone();
        let note = match (&before, choice) {
            (Some(before), _) => {
                let diff = compare::compare(before, &after);
                let (rows, hidden) = device::listed(only_open, |only| device::rows(&after, Some(&diff), show, only));
                self.tell_hidden(p.only_open, hidden);
                self.show_devices(
                    &p.results,
                    rows,
                    &device::adapters(&after, Some(&diff), &self.makers.borrow()),
                    false,
                );
                device::headline(&diff, before)
            }
            (None, 0) => "This is the first scan of this target, so there is nothing to compare yet.".into(),
            (None, 1) => "No original yet. Mark a scan as the original in History.".into(),
            _ => String::new(),
        };
        if before.is_none() {
            let (rows, hidden) = device::listed(only_open, |only| device::rows(&after, None, Show::Everything, only));
            self.tell_hidden(p.only_open, hidden);
            self.show_devices(&p.results, rows, &device::adapters(&after, None, &self.makers.borrow()), false);
        }
        self.say(&outcome, &note);
    }

    /// After the history is erased. A scan that is running cannot be there, because then it is not.
    pub fn forget_result(&self) {
        let p = &self.scan;
        *p.live.borrow_mut() = Live::default();
        p.finished.set(None);
        p.warnings.set_text("");
        p.begun.set(false);
        self.show_live();
        self.say("Results", CHOOSE);
    }

    fn show_live(&self) {
        let p = &self.scan;
        let (progress, (rows, hidden), adapters) = {
            let live = p.live.borrow();
            let rows = device::listed(self.settings.borrow().only_open, |only| live.rows(only));
            (live.progress, rows, live.adapters(&self.makers.borrow()))
        };
        self.tell_hidden(p.only_open, hidden);
        let texts = [
            format!("{} of {} addresses", progress.hosts_done, progress.hosts_total),
            format!("{} alive", progress.alive),
            format!("{} open ports", progress.open),
            format!("{} silent", progress.unknown),
        ];
        for (tile, text) in p.tiles.iter().zip(&texts) {
            tile.set_text(text);
        }
        let started = progress.hosts_total > 0;
        p.bar.send(PBM_SETPOS, if started { (progress.fraction() * 1000.0) as usize } else { 0 }, 0);
        self.show_devices(&p.results, rows, &adapters, true);
        if p.begun.get() {
            self.arrange();
        }
    }

    pub fn start_due_schedule(&self) {
        if self.scan.job.borrow().is_some() || !matches!(self.store.has_due_schedule(Time::now()), Ok(true)) {
            return;
        }
        let (store, settings) = (self.store.clone(), self.paths.settings.clone());
        self.begin(move |stop, watch| match runner::run_due(&store, &settings, stop, watch)? {
            Some((_, outcome)) => outcome.map(Some),
            None => Ok(None),
        });
    }

    pub fn open_in_history(&self) {
        if let Some(id) = self.scan.finished.get() {
            self.open_page(Page::History);
            self.view(Some(View::Scan(id)));
        }
    }

    pub fn save_profile(&self) {
        let ready = self.read_form().and_then(|settings| plan::describe(&settings).map(|_| settings));
        let Some(settings) = self.told(ready) else { return };
        let name = self.scan.basics[10].text().trim().to_string();
        let current = *self.scan.profile.borrow() == name;
        let replaces = !current && self.settings.borrow().profiles.contains_key(&name);
        if replaces && !ask(self.main.0, &format!("Replace the profile \"{name}\"?")) {
            return;
        }
        if current && self.targets_moved(&name, &settings) {
            let question = format!(
                "What to scan is not the same as in the profile \"{name}\".\n\nMake a new profile for it?\n\n\
                 Yes: keep \"{name}\" as it was, and type a new name.\nNo: change \"{name}\"."
            );
            match ask_or_cancel(self.main.0, &question) {
                Some(false) => {}
                Some(true) => {
                    self.scan.basics[10].set_text("");
                    return self.scan.basics[10].focus();
                }
                None => return,
            }
        }
        if self.change_settings(|s| s.set_profile(&name, settings)) {
            self.scan.show_profile_name(&name);
            self.describe();
        }
    }

    /// Whether the profile scans other addresses than these, however they are written.
    fn targets_moved(&self, profile: &str, now: &ScanSettings) -> bool {
        let addresses = |s: &ScanSettings| s.targets.parse::<TargetSpec>().map(|t| t.canonical()).ok();
        self.settings.borrow().profiles.get(profile).is_some_and(|saved| addresses(saved) != addresses(now))
    }

    pub fn clear_targets(&self) {
        self.scan.basics[1].set_text("");
        self.scan.focus();
        self.soon();
    }

    /// Looks for IPv6 devices on the adapter of this scan. The answers are collected later.
    pub fn find_ipv6(&self) {
        let p = &self.scan;
        if p.ipv6_search.borrow().is_some() {
            return;
        }
        self.find_adapters();
        let found = ipv6::adapter(&self.chosen_adapter(), &self.adapters.borrow()).cloned();
        let Some(adapter) = self.told(found) else { return };
        let name = adapter.name.clone();
        let thread = std::thread::spawn(move || ipv6::find(&adapter, &Cancel::default()));
        *p.ipv6_search.borrow_mut() = Some((name, thread));
        p.find_ipv6.set_text("Looking…");
        p.find_ipv6.enable(false);
    }

    /// Called several times a second.
    pub fn follow_ipv6_search(&self) {
        let p = &self.scan;
        if !p.ipv6_search.borrow().as_ref().is_some_and(|(_, thread)| thread.is_finished()) {
            return;
        }
        let Some((adapter, thread)) = p.ipv6_search.take() else { return };
        p.find_ipv6.set_text(FIND_IPV6);
        p.find_ipv6.enable(true);
        let crashed = || Err(Error::Invalid("the search crashed; this is a bug".into()));
        let Some(found) = self.told(thread.join().unwrap_or_else(|_| crashed())) else { return };
        let devices = ipv6::one_each(&found);
        if devices.is_empty() {
            let text = format!("No IPv6 device answered on \"{adapter}\".");
            return message(self.main.0, &text, MB_ICONINFORMATION);
        }
        let old = p.basics[1].text();
        let mut lines: Vec<String> = old.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        let new = devices.iter().map(|ip| ip.to_string()).filter(|ip| !old.contains(ip.as_str()));
        lines.extend(new.collect::<Vec<_>>());
        p.basics[1].set_text(&lines.join("\r\n"));
        // Addresses of the local network only mean something together with their adapter.
        self.show_adapter_choices(&adapter);
        self.soon();
        let devices = report::count(devices.len(), "IPv6 device", "IPv6 devices");
        let text = format!(
            "Found {devices} on \"{adapter}\" and added them under \"What to scan\". Press \"{START}\" to scan them."
        );
        message(self.main.0, &text, MB_ICONINFORMATION);
    }

    pub fn pick_profile(&self) {
        // The text of the box is still the old one at this point, but the choice is not.
        let chosen = self.scan.basics[10].chosen();
        let found = chosen.and_then(|i| {
            self.settings.borrow().profiles.iter().nth(i).map(|(name, settings)| (name.clone(), settings.clone()))
        });
        if let Some((name, settings)) = found {
            self.scan.show_profile_name(&name);
            self.fill_form(&settings);
        }
    }

    /// Asks before a running scan is lost, then waits until its results are saved.
    pub fn may_close(&self) -> bool {
        if self.scan.job.borrow().is_none() {
            return true;
        }
        if !ask(self.main.0, "A scan is still running. Stop it and close? What was found so far is kept.") {
            return false;
        }
        // It may have ended by itself while the question was open.
        let job = self.scan.job.borrow_mut().take();
        if let Some(job) = job {
            job.stop.stop();
            let _ = job.thread.join();
        }
        true
    }
}

impl Live {
    fn apply(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Progress(progress) => self.progress = progress,
            ScanEvent::Warning(text) => self.warnings.push(text),
            ScanEvent::Open { ip, port } => {
                let open = &mut self.hosts.entry(ip).or_default().1;
                open.push(port);
                open.sort_by_key(|p| (p.proto, p.start));
            }
            ScanEvent::Host(report) if report.liveness == Liveness::Alive => {
                let open = report.open().cloned().collect();
                self.hosts.insert(report.ip, (Some(report), open));
            }
            _ => {}
        }
    }

    fn adapters(&self, makers: &Makers) -> device::Adapters {
        let mut all = device::Adapters::default();
        self.hosts.values().filter_map(|(report, _)| report.as_ref()).for_each(|host| all.add(host, makers));
        all
    }

    fn rows(&self, only_open: bool) -> Vec<TableRow> {
        let mut rows = Vec::new();
        for (ip, (report, open)) in &self.hosts {
            let name = report.as_ref().and_then(|r| r.hostname.as_deref()).unwrap_or_default();
            device::host_rows(&mut rows, *ip, name, open, if report.is_some() { "none found" } else { "…" }, only_open);
        }
        rows
    }
}

fn summary(plan: &Plan) -> String {
    let mut text = String::new();
    let mut targets = report::count(plan.targets as usize, "address", "addresses");
    if !plan.hostnames.is_empty() {
        targets.push_str(&format!(" and {}", report::count(plan.hostnames.len(), "name", "names")));
    }
    text.push_str(&format!("{targets}, {} each.\n", report::count(plan.ports_per_host, "port", "ports")));
    for item in plan.items.iter().filter(|i| i.addresses.is_some_and(|n| n > 1)).take(3) {
        if let (Some(first), Some(last)) = (item.first, item.last) {
            text.push_str(&format!("{first} to {last}\n"));
        }
    }
    text.push_str(&format!("At most about {}, usually much less.", report::duration(plan.worst_case_seconds)));
    for warning in &plan.warnings {
        text.push_str(&format!("\nNote: {warning}."));
    }
    text
}
