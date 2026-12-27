use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use harms_network_scanner_windows_gui_only::ipv6::{self, Neighbour};
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::plan::{self, Plan};
use harms_network_scanner_windows_gui_only::ports::{LISTS, UDP_LISTS};
use harms_network_scanner_windows_gui_only::runner::{self, Finished};
use harms_network_scanner_windows_gui_only::settings::Settings;
use harms_network_scanner_windows_gui_only::target::TargetSpec;
use harms_network_scanner_windows_gui_only::time::Time;
use harms_network_scanner_windows_gui_only::{
    Cancel, Discovery, Error, HostReport, Liveness, NOTICE, PortRun, Progress, Proto, Result, ScanEvent, ScanSettings,
    ScanStatus, Technique, compare, net, report,
};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::{PBM_SETPOS, PBM_SETRANGE32};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::device::{SHOW, Show};
use super::win::{Control, SS_OWNERDRAW, Table, TableRow, ask, ask_or_cancel, message, open_outside};
use super::{App, EDGE, Layout, Page, button, device, id, label};

pub const START: &str = "Start scan";
pub const STOP: &str = "Stop";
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
const LEFT_WIDTH: i32 = 330;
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

pub struct ScanPage {
    notice: [Control; 2],
    heading: Control,
    /// The first half of the form, and the second, which takes its place.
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
    /// The first four, for the site and what to leave out, stand among the basics.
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
    /// Under the results: copy, copy with port, go to, open in History.
    actions: [Control; 4],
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
    Control::new(page, "EDIT", "", WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, id::FIELD)
}

pub fn combo(page: HWND, id: u16, editable: bool) -> Control {
    let kind = if editable { CBS_DROPDOWN | CBS_AUTOHSCROLL } else { CBS_DROPDOWNLIST } as u32;
    Control::new(page, "COMBOBOX", "", WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | kind, 0, id)
}

fn check(page: HWND, text: &str) -> Control {
    Control::new(page, "BUTTON", text, WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32, 0, id::FIELD)
}

impl ScanPage {
    pub fn new(page: HWND, notice: bool) -> Self {
        // The order in which controls are made is the order in which Tab visits them, and a label
        // names the field made after it for screen readers.
        let name = |text| label(page, text, id::LABEL);
        let shown = |control: Control| {
            control.show(notice);
            control
        };
        let targets_style =
            WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL) as u32;
        let results_page = Self {
            notice: [
                shown(label(page, &format!("   {NOTICE}"), id::NOTICE)),
                shown(button(page, "Do not show this again", id::NOTICE_SEEN)),
            ],
            heading: label(page, "Scan a network", id::HEADING),
            basics: [
                name("What to scan"),
                Control::new(page, "EDIT", "", targets_style, WS_EX_CLIENTEDGE, id::FIELD),
                name("A network, a range, an address or a name, one per line"),
                name("TCP port list"),
                combo(page, id::PORT_LIST, false),
                name("TCP ports"),
                combo(page, id::FIELD, true),
                name("UDP ports"),
                combo(page, id::FIELD, true),
                name("Profile"),
                combo(page, id::PROFILE, true),
                button(page, "Sa&ve", id::SAVE_PROFILE),
                name("Pick one to use it again, or type a name and save"),
            ],
            help: [(id::TARGET_HELP, TARGET_HELP), (id::PORT_HELP, PORT_HELP), (id::FIND_HELP, FIND_HELP)].map(
                |(id, text)| {
                    let mark = button(page, "Help", id);
                    mark.tip(page, text);
                    mark
                },
            ),
            udp_list: [name("UDP port list"), combo(page, id::UDP_LIST, false)],
            find_ipv6: button(page, FIND_IPV6, id::FIND_IPV6),
            clear: button(page, "Clear", id::CLEAR),
            use_gateway: button(page, "Gateway", id::USE_GATEWAY),
            reset: button(page, "Rese&t", id::RESET),
            options: [
                name("Site"),
                field(page),
                name("Leave out"),
                field(page),
                name("Send from"),
                combo(page, id::FIELD, false),
                name("Find hosts"),
                combo(page, id::FIELD, false),
                name("TCP method"),
                combo(page, id::TECHNIQUE, false),
                name("Timeout (ms)"),
                field(page),
                name("Extra tries"),
                field(page),
                name("Probes at once"),
                field(page),
                name("Per second (0: any)"),
                field(page),
                name("Site notes: address, contact…"),
                Control::new(page, "EDIT", "", targets_style, WS_EX_CLIENTEDGE, id::FIELD),
                check(page, "Read greetings from open ports"),
                check(page, "Look up device names"),
                check(page, "Check ports of silent addresses too"),
            ],
            refresh: button(page, "Refresh", id::REFRESH_SEND),
            adapter_names: RefCell::default(),
            more: button(page, "&More options", id::MORE),
            plan: label(page, "", id::MUTED),
            start: button(page, START, id::START),
            status: label(page, "Ready", id::STRONG),
            tiles: ["0 checked", "0 alive", "0 open ports", "0 silent"]
                .map(|text| Control::new(page, "STATIC", text, WS_VISIBLE | SS_OWNERDRAW, 0, id::TILE)),
            bar: Control::new(page, "msctls_progress32", "Progress", WS_VISIBLE, 0, 0),
            warnings: label(page, "", id::WARNING),
            show: [name("Show"), combo(page, id::COMPARE_CHOICE, false)],
            only_open: super::only_open(page),
            adapters: super::show_adapters(page),
            compare: [name("Compare with"), combo(page, id::COMPARE_CHOICE, false)],
            results: Table::new(page, id::RESULTS, "Results", true),
            actions: [
                button(page, "&Copy address", id::COPY_ADDRESS),
                button(page, "Copy address and p&ort", id::COPY_WITH_PORT),
                button(page, "Go &to…", id::GO_TO),
                button(page, "Open in History", id::OPEN_IN_HISTORY),
            ],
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
        results_page.udp_list[0].follow(results_page.basics[4]);
        results_page.udp_list[1].follow(results_page.udp_list[0]);
        results_page.fill_choices();
        results_page
    }

    fn fill_choices(&self) {
        self.basics[6].set_items(&["quick", "common", "well-known", "web", "all", "none"]);
        self.basics[8].set_items(&["none", "common"]);
        self.basics[10].combo_hint("Name");
        self.options[1].hint("Office, home…");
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

    pub fn show_notice(&self, show: bool) {
        self.notice.iter().for_each(|c| c.show(show));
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
        let mut top = 18;
        if !self.settings.borrow().notice_dismissed {
            to.put(p.notice[0], EDGE, top, width - 190, 30);
            to.put(p.notice[1], EDGE + width - 180, top, 180, 30);
            top += 42;
        }
        to.put(p.heading, EDGE, top, width - 290, 36);
        to.put(self.search[0], EDGE + width - 26 - 252, top + 1, 240, 25);
        to.put(self.page_help[0], EDGE + width - 26, top, 26, 26);
        top += 50;
        let half = (LEFT_WIDTH - 12) / 2;
        let right_half = EDGE + half + 12;

        let b = &p.basics;
        to.put(b[0], EDGE, top, 80, 20);
        to.put(p.find_ipv6, EDGE + LEFT_WIDTH - 60 - 8 - 130, top - 5, 130, 23);
        to.put(p.clear, EDGE + LEFT_WIDTH - 60, top - 5, 60, 23);
        to.put(p.help[0], EDGE + 82, top - 3, 20, 20);
        to.put(b[1], EDGE, top + 21, LEFT_WIDTH, 64);
        to.put(b[2], EDGE, top + 88, LEFT_WIDTH, 20);
        to.put(b[3], EDGE, top + 114, 80, 20);
        to.put(p.help[1], EDGE + 84, top + 111, 20, 20);
        to.put(b[4], EDGE, top + 135, half, 400);
        to.put(p.udp_list[0], right_half, top + 114, half, 20);
        to.put(p.udp_list[1], right_half, top + 135, half, 400);
        // The names are longer than the boxes, so the open lists are wider.
        for list in [b[4], p.udp_list[1]] {
            list.send(CB_SETDROPPEDWIDTH, to.px(LEFT_WIDTH) as usize, 0);
        }
        to.put(b[5], EDGE, top + 166, half, 20);
        to.put(b[6], EDGE, top + 187, half, 240);
        to.put(b[7], right_half, top + 166, half, 20);
        to.put(b[8], right_half, top + 187, half, 240);
        to.put(b[9], EDGE, top + 218, LEFT_WIDTH, 20);
        to.put(b[10], EDGE, top + 239, LEFT_WIDTH - 82, 300);
        to.put(b[11], EDGE + LEFT_WIDTH - 74, top + 238, 74, 28);
        to.put(b[12], EDGE, top + 268, LEFT_WIDTH, 20);

        let o = &p.options;
        to.put(o[0], EDGE, top + 296, half, 20);
        to.put(o[1], EDGE, top + 317, half, 25);
        to.put(o[2], right_half, top + 296, half - 68, 20);
        to.put(p.use_gateway, right_half + half - 64, top + 291, 64, 23);
        to.put(o[3], right_half, top + 317, half, 25);
        // Labels with their fields. A combo box takes the height of its open list.
        to.put(o[4], EDGE, top, LEFT_WIDTH, 20);
        to.put(o[5], EDGE, top + 21, LEFT_WIDTH - 82, 240);
        to.put(p.refresh, EDGE + LEFT_WIDTH - 74, top + 20, 74, 28);
        for (index, pair) in o[6..18].chunks(2).enumerate() {
            let (x, y) = (if index % 2 == 0 { EDGE } else { right_half }, top + 51 + 51 * (index as i32 / 2));
            // The first label leaves room for its help mark.
            to.put(pair[0], x, y, if index == 0 { 72 } else { half }, 20);
            to.put(pair[1], x, y + 21, half, if index < 2 { 240 } else { 25 });
        }
        to.put(o[18], EDGE, top + 204, LEFT_WIDTH, 20);
        to.put(o[19], EDGE, top + 225, LEFT_WIDTH, 48);
        to.put(p.help[2], EDGE + 74, top + 48, 20, 20);
        for (index, check) in o[20..].iter().enumerate() {
            to.put(*check, EDGE, top + 279 + 22 * index as i32, LEFT_WIDTH, 22);
        }
        let more = top + 354;
        to.put(p.more, EDGE, more, LEFT_WIDTH - 98, 30);
        to.put(p.reset, EDGE + LEFT_WIDTH - 90, more, 90, 30);
        to.put(p.start, EDGE, height - 42, LEFT_WIDTH, 42);
        to.put(p.plan, EDGE, more + 40, LEFT_WIDTH, height - 50 - (more + 40));

        let left = EDGE + LEFT_WIDTH + EDGE;
        let width = EDGE + width - left;
        to.put(p.status, left, top, width - 270, 44);
        to.put(p.compare[0], left + width - 262, top + 4, 92, 20);
        to.put(p.compare[1], left + width - 165, top, 165, 200);
        let tile = (width - 3 * 10) / 4;
        for (index, control) in p.tiles.into_iter().enumerate() {
            to.put(control, left + (tile + 10) * index as i32, top + 48, tile, 74);
        }
        to.put(p.bar, left, top + 132, width, 8);
        let warned = if p.warnings.text().is_empty() { 0 } else { 44 };
        to.put(p.warnings, left, top + 148, width, warned);
        to.put(p.show[0], left, top + 152 + warned, 42, 20);
        to.put(p.show[1], left + 44, top + 148 + warned, 180, 240);
        to.put(p.only_open, left + 240, top + 150 + warned, 220, 22);
        to.put(p.adapters, left + 470, top + 150 + warned, width - 470, 22);
        let table = top + 180 + warned;
        to.put(p.results.control, left, table, width, height - 42 - table);
        p.results.fit();
        let mut x = left;
        for (control, wide) in p.actions.into_iter().zip([120, 170, 90, 140]) {
            to.put(control, x, height - 32, wide, 32);
            x += wide + 8;
        }
        self.enable_scan_buttons();
    }

    pub fn flip_options(&self) {
        let p = &self.scan;
        let shown = !p.options_shown.get();
        p.options_shown.set(shown);
        p.basics.iter().for_each(|c| c.show(!shown));
        p.options[..4]
            .iter()
            .chain(&p.help[..2])
            .chain(&p.udp_list)
            .chain([&p.find_ipv6, &p.clear, &p.use_gateway])
            .for_each(|c| c.show(!shown));
        p.options[4..].iter().chain([&p.refresh, &p.help[2]]).for_each(|c| c.show(shown));
        p.more.set_text(if shown { "&Back" } else { "&More options" });
        self.arrange();
        if shown { p.options[5].focus() } else { p.basics[1].focus() }
    }

    pub fn hide_notice(&self) {
        let done = self.change_settings(|s| {
            s.notice_dismissed = true;
            Ok(())
        });
        if done {
            self.scan.notice.iter().for_each(|c| c.show(false));
            self.arrange();
        }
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
        let udp = proto == Proto::Udp;
        let built_in: Vec<_> = if udp {
            UDP_LISTS.iter().map(|(_, title, ports)| (title.to_string(), ports.to_string())).collect()
        } else {
            LISTS.iter().map(|list| (list.title.to_string(), list.tcp.to_string())).collect()
        };
        let own = self.settings.borrow().port_lists.clone();
        let own = own.into_iter().map(|(name, ports)| (name, if udp { ports.udp } else { ports.tcp }));
        // The person's own come first, because they made them for a reason. Only UDP starts with none.
        let none = usize::from(udp);
        let mut lists = built_in;
        lists.splice(none..none, own.filter(|(_, ports)| ports != "none"));
        lists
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
            _ => "Pick one to use it again, or type a name and save".into(),
        };
        self.scan.basics[12].set_text(&text);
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
        p.status.set_text("Scanning…");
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
                    ScanStatus::Complete => "Scan complete and saved.",
                    _ => "Stopped early. What was found is saved, but some devices may not have been checked.",
                }
                .into();
                self.show_result();
            }
            Ok(None) => p.status.set_text("Ready"),
            Err(error) => p.status.set_text(&format!("The scan did not finish: {error}")),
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
                let rows = device::rows(&after, Some(&diff), show, only_open);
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
            let rows = device::rows(&after, None, Show::Everything, only_open);
            self.show_devices(&p.results, rows, &device::adapters(&after, None, &self.makers.borrow()), false);
        }
        p.status.set_text(format!("{outcome} {note}").trim());
        self.enable_scan_buttons();
    }

    pub fn enable_scan_buttons(&self) {
        let p = &self.scan;
        let devices = p.results.selected_devices();
        p.actions[0].enable(!devices.is_empty());
        p.actions[1].enable(devices.iter().any(|(_, port)| port.is_some()));
        p.actions[2].enable(devices.len() == 1);
        p.actions[3].enable(p.finished.get().is_some());
    }

    /// After the history is erased. A scan that is running cannot be there, because then it is not.
    pub fn forget_result(&self) {
        let p = &self.scan;
        *p.live.borrow_mut() = Live::default();
        p.finished.set(None);
        p.warnings.set_text("");
        p.status.set_text("Ready");
        self.show_live();
        self.arrange();
    }

    fn show_live(&self) {
        let p = &self.scan;
        let (progress, rows, adapters) = {
            let live = p.live.borrow();
            (live.progress, live.rows(self.settings.borrow().only_open), live.adapters(&self.makers.borrow()))
        };
        let texts = [
            format!("{} of {} checked", progress.hosts_done, progress.hosts_total),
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
            self.history.scans.select_id(id);
            self.show_chosen_scans();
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
            device::host_rows(&mut rows, *ip, name, open, if report.is_some() { "none open" } else { "…" }, only_open);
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
