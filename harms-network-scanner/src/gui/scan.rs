use std::net::IpAddr;
use std::time::Duration;

use dioxus::prelude::*;
use harms_network_scanner_core::plan::{self, Plan};
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{Discovery, PortRun, Proto, ScanSettings, ScanStatus, Technique, report};

use super::device::Address;
use super::history::View;
use super::worker::Request;
use super::{App, Tab};

/// More rows than this make the window slow; the saved scan always has all of them.
const MOST_ROWS: usize = 300;

#[component]
pub fn Page() -> Element {
    let app: App = use_context();
    // The inputs start from a value and then belong to the person typing. Writing each keystroke
    // back would lose letters, so loading other settings makes a new form instead.
    let loaded = (app.loaded)();
    rsx! {
        div { class: "split",
            div { for number in [loaded] { Form { key: "{number}" } } }
            div { Results {} }
        }
    }
}

#[component]
fn Text(label: String, value: String, #[props(default)] hint: String, oninput: EventHandler<String>) -> Element {
    rsx! {
        label { class: "field",
            span { "{label}" }
            input { initial_value: "{value}", placeholder: "{hint}", spellcheck: "false", oninput: move |e| oninput.call(e.value()) }
        }
    }
}

/// Passes on only valid values, and says so while the text is not a number.
#[component]
fn Number(label: String, value: u64, oninput: EventHandler<u64>) -> Element {
    let mut wrong = use_signal(|| false);
    rsx! {
        label { class: "field",
            span { if wrong() { "{label}: enter a whole number" } else { "{label}" } }
            input {
                inputmode: "numeric",
                initial_value: "{value}",
                aria_invalid: "{wrong}",
                oninput: move |e| {
                    let number = e.value().trim().parse();
                    wrong.set(number.is_err());
                    if let Ok(number) = number {
                        oninput.call(number);
                    }
                },
            }
        }
    }
}

#[component]
fn Check(label: String, checked: bool, onchange: EventHandler<bool>) -> Element {
    rsx! {
        label { class: "check",
            input { r#type: "checkbox", checked, onchange: move |e| onchange.call(e.checked()) }
            "{label}"
        }
    }
}

/// Ready-made choices for the two port fields.
const PORT_LISTS: [(&str, &str, &str); 13] = [
    ("Common services", "common", "none"),
    ("Web servers (HTTP and HTTPS)", "web", "none"),
    ("Remote Desktop (RDP)", "3389", "none"),
    ("Remote access (SSH, Telnet, VNC, RDP)", "22,23,3389,5900-5903,5985,5986", "none"),
    ("DNS servers", "53", "53"),
    ("File sharing", "21,139,445,548,873,2049", "none"),
    ("Mail servers", "25,110,143,465,587,993,995", "none"),
    ("Databases", "1433,1521,3306,5432,5984,6379,9042,9200,27017", "none"),
    ("Printers", "515,631,9100", "none"),
    ("Cameras and recorders", "80,443,554,8000,8080,8554,37777", "none"),
    ("Well-known ports (1 to 1023)", "well-known", "none"),
    ("All 65,535 ports", "all", "none"),
    ("No ports, only find devices", "none", "none"),
];

/// What the profile panel needs to know before it saves.
#[derive(Clone, PartialEq)]
enum Asking {
    Nothing,
    Name,
    /// The targets differ from those in the current profile.
    Targets,
    /// Another profile already has this name.
    Replace(String),
}

#[component]
fn Profile(ready: bool) -> Element {
    let app: App = use_context();
    let form = app.form;
    let mut current = app.profile;
    let mut name = use_signal(String::new);
    let mut asking = use_signal(|| Asking::Nothing);
    let config = app.config.read();
    let saved = config.profiles.get(&current()).cloned();
    let names: Vec<String> = config.profiles.keys().cloned().collect();
    let changed = saved.as_ref().is_some_and(|saved| *saved != form());
    let store = move |to: String| {
        let to = to.trim().to_string();
        if app.update_config(|c| c.set_profile(&to, form())) {
            current.set(to);
            asking.set(Asking::Nothing);
        }
    };
    let save_new = move || {
        let wanted = name().trim().to_string();
        let mut store = store;
        if wanted.is_empty() {
        } else if wanted != current() && app.config.read().profiles.contains_key(&wanted) {
            asking.set(Asking::Replace(wanted));
        } else {
            store(wanted);
        }
    };
    let ask_name = move |_| {
        name.set(String::new());
        asking.set(Asking::Name);
    };
    let naming = asking() == Asking::Name || (saved.is_none() && !matches!(asking(), Asking::Replace(_)));
    rsx! {
        section { class: "panel",
            h2 { "Profile" }
            if !names.is_empty() {
                div { class: "row",
                    select {
                        aria_label: "Profile",
                        onchange: move |e| {
                            asking.set(Asking::Nothing);
                            let chosen = app.config.read().profiles.get(&e.value()).cloned();
                            match chosen {
                                Some(settings) => app.load(&e.value(), settings),
                                None => current.set(String::new()),
                            }
                        },
                        option { value: "", selected: saved.is_none(), "No profile" }
                        for profile in names {
                            option { key: "{profile}", value: "{profile}", selected: *current.read() == profile, "{profile}" }
                        }
                    }
                    if saved.is_some() {
                        button {
                            class: if changed { "primary" },
                            disabled: !changed || !ready,
                            onclick: {
                                let same = saved.as_ref().is_some_and(|s| s.targets.trim() == form.read().targets.trim());
                                let mut store = store;
                                move |_| if same { store(current()) } else { asking.set(Asking::Targets) }
                            },
                            "Save"
                        }
                        button { disabled: !ready, onclick: ask_name, "Save as…" }
                    }
                }
                if changed && asking() == Asking::Nothing {
                    p { class: "muted", "Changed since it was saved." }
                }
            }
            if asking() == Asking::Targets {
                div { class: "ask",
                    p { "The targets are different from those in \"{current}\". Make a new profile for them?" }
                    div { class: "row",
                        button { class: "primary", onclick: ask_name, "New profile" }
                        button { onclick: { let mut store = store; move |_| store(current()) }, "Change this one" }
                        button { onclick: move |_| asking.set(Asking::Nothing), "Cancel" }
                    }
                }
            } else if let Asking::Replace(other) = asking() {
                div { class: "ask",
                    p { "There is already a profile called \"{other}\". Replace it?" }
                    div { class: "row",
                        button { class: "danger", onclick: { let mut store = store; move |_| store(other.clone()) }, "Replace" }
                        button { onclick: move |_| asking.set(Asking::Nothing), "Cancel" }
                    }
                }
            } else if naming {
                div { class: "row spaced",
                    input {
                        aria_label: "Name for the new profile",
                        placeholder: "Name for a new profile",
                        initial_value: "{name.peek()}",
                        oninput: move |e| name.set(e.value()),
                        onkeydown: { let mut save_new = save_new; move |e| if e.key() == Key::Enter && ready { save_new() } },
                    }
                    button {
                        disabled: !ready || name.read().trim().is_empty(),
                        onclick: { let mut save_new = save_new; move |_| save_new() },
                        "Save"
                    }
                    if saved.is_some() {
                        button { onclick: move |_| asking.set(Asking::Nothing), "Cancel" }
                    }
                }
            }
        }
    }
}

#[component]
fn Targets() -> Element {
    let app: App = use_context();
    let mut form = app.form;
    let mut tab = app.tab;
    let mut help = use_signal(|| false);
    // The field belongs to the person typing, so emptying it means making a new one.
    let mut emptied = use_signal(|| 0u32);
    let value = form.peek().targets.clone();
    let empty = form.read().targets.is_empty();
    rsx! {
        div { class: "head",
            label { r#for: "targets", "Targets" }
            button {
                class: "round",
                aria_label: "How to type targets",
                aria_expanded: "{help}",
                title: "192.168.1.0/24 is a whole network, 192.168.1.10-20 a part of it. Click for more.",
                onclick: move |_| help.toggle(),
                "?"
            }
            button {
                class: "small push",
                disabled: empty,
                onclick: move |_| {
                    form.write().targets.clear();
                    emptied += 1;
                },
                "Clear"
            }
        }
        if help() {
            div { class: "help",
                p { "One per line, or with commas between:" }
                p { code { "192.168.1.0/24" } "a whole network, 256 addresses" }
                p { code { "192.168.1.*" } "the same" }
                p { code { "192.168.1.10-20" } "a part of it, from .10 to .20" }
                p { code { "192.168.1.10" } "one device" }
                p { code { "printer.local" } "one device by name" }
                p { "The number after the slash is the size of the network. Most home and office networks use /24. The Adapters page can fill in your own network." }
                button { class: "small", onclick: move |_| tab.set(Tab::Guide), "Open the guide" }
            }
        }
        div { class: "field",
            for number in [emptied()] {
                textarea {
                    key: "{number}",
                    id: "targets",
                    initial_value: "{value}",
                    placeholder: "Type a network or an address",
                    spellcheck: "false",
                    oninput: move |e| form.write().targets = e.value(),
                }
            }
        }
    }
}

#[component]
fn PortFields() -> Element {
    let app: App = use_context();
    let mut form = app.form;
    let mut filled = use_signal(|| 0u32);
    let (tcp, udp) = {
        let s = form.read();
        (s.tcp.trim().to_string(), s.udp.trim().to_string())
    };
    let listed = PORT_LISTS.iter().position(|l| l.1 == tcp && (l.2 == udp || (l.2 == "none" && udp.is_empty())));
    rsx! {
        label { class: "field",
            span { "Ports to look for" }
            select {
                onchange: move |e| {
                    if let Some(list) = e.value().parse().ok().and_then(|i: usize| PORT_LISTS.get(i)) {
                        form.with_mut(|f| (f.tcp, f.udp) = (list.1.into(), list.2.into()));
                        filled += 1;
                    }
                },
                option { value: "", selected: listed.is_none(), disabled: listed.is_some(), "Typed below" }
                for (index, list) in PORT_LISTS.iter().enumerate() {
                    option { value: "{index}", selected: listed == Some(index), "{list.0}" }
                }
            }
        }
        for number in [filled()] {
            div { key: "{number}", class: "pair",
                Text { label: "TCP ports", value: form.peek().tcp.clone(), hint: "common", oninput: move |v| form.write().tcp = v }
                Text { label: "UDP ports", value: form.peek().udp.clone(), hint: "none", oninput: move |v| form.write().udp = v }
            }
        }
    }
}

#[component]
fn SendFrom() -> Element {
    let app: App = use_context();
    let mut form = app.form;
    let chosen = form.read().interface.clone();
    let list: Vec<(String, String)> = app
        .adapters
        .read()
        .iter()
        .filter(|i| i.up && !i.networks.is_empty())
        .map(|i| (i.name.clone(), i.with_range()))
        .collect();
    let default = app.adapters.read().iter().find(|i| i.default).map(|i| i.with_range());
    let automatic = default.map_or("Automatic".into(), |adapter| format!("Automatic: {adapter}"));
    // It may be typed by hand on the command line, or belong to a dock that is not connected.
    let missing = !chosen.is_empty() && !list.iter().any(|(name, _)| *name == chosen);
    rsx! {
        div { class: "head",
            label { r#for: "send-from", "Send from adapter" }
            button { class: "small push", title: "Look for adapters again, for example after connecting a VPN", onclick: move |_| app.find_adapters(), "Refresh" }
        }
        div { class: "field",
            select {
                id: "send-from",
                onchange: move |e| form.write().interface = e.value(),
                option { value: "", selected: chosen.is_empty(), "{automatic}" }
                if missing { option { value: "{chosen}", selected: true, "{chosen}" } }
                for (name, label) in list {
                    option { key: "{name}", value: "{name}", selected: name == chosen, "{label}" }
                }
            }
        }
    }
}

/// A choice that is remembered, shared by the live results and the saved scans.
#[component]
pub fn OnlyOpen(hidden: usize) -> Element {
    let app: App = use_context();
    let label = match hidden {
        0 => "Only show devices with open ports".to_string(),
        n => format!("Only show devices with open ports ({n} hidden)"),
    };
    rsx! {
        Check {
            label,
            checked: app.config.read().only_open,
            onchange: move |on| {
                app.update_config(|c| {
                    c.only_open = on;
                    Ok(())
                });
            },
        }
    }
}

#[component]
fn Form() -> Element {
    let app: App = use_context();
    let worker = use_coroutine_handle::<Request>();
    let mut form = app.form;
    // Describing reads the adapters, so wait for a pause in the typing.
    let described = use_resource(move || {
        let settings = form();
        async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let checked = settings.clone();
            (settings, blocking(move || plan::describe(&checked)).await.map_err(|e| e.to_string()))
        }
    });
    let s = form.read().clone();
    let empty = s.targets.trim().is_empty();
    // Only a known mistake stops the button. While the check is busy, the scan itself would tell.
    let wrong = matches!(&*described.read(), Some((settings, Err(_))) if *settings == s);
    let ready = !empty && !wrong;
    let running = app.running.read().clone();
    rsx! {
        Profile { ready }
        section { class: "panel",
            Targets {}
            PortFields {}
            Text { label: "Site (optional)", value: s.site.clone(), hint: "Where this network is", oninput: move |v| form.write().site = v }
            Options {}
            if empty {
                p { class: "muted", "Type a target to start a scan." }
            } else {
                match &*described.read() {
                    Some((_, Ok(plan))) => rsx! { PlanSummary { text: summary(plan), warnings: plan.warnings.clone() } },
                    Some((settings, Err(error))) if *settings == s => rsx! { p { class: "note error", "{error}" } },
                    _ => rsx! { p { class: "muted", "Checking…" } },
                }
            }
            div { class: "row",
                if let Some(token) = running {
                    button { class: "danger", disabled: token.is_cancelled(), onclick: move |_| token.cancel(), "Stop" }
                    span { class: "muted",
                        if token.is_cancelled() { "Stopping…" } else { "Stop this scan to start another one." }
                    }
                } else {
                    button {
                        class: "primary",
                        disabled: !ready,
                        onclick: move |_| {
                            let settings = form();
                            let current = (app.profile)();
                            // A changed profile is not that profile any more, so its scans get no name.
                            let same = app.config.read().profiles.get(&current).is_some_and(|p| *p == settings);
                            worker.send(Request { settings, name: same.then_some(current) });
                        },
                        "Start scan"
                    }
                }
            }
        }
    }
}

#[component]
fn Options() -> Element {
    let app: App = use_context();
    let mut form = app.form;
    let s: ScanSettings = form();
    rsx! {
        details {
            summary { "More options" }
            Text { label: "Leave out", value: s.exclude.clone(), hint: "192.168.1.1", oninput: move |v| form.write().exclude = v }
            SendFrom {}
            div { class: "pair",
                label { class: "field",
                    span { title: "Automatically: ARP on your own network, ping and a few ports. ARP also finds devices whose firewall hides everything, but only on your own network. See the Guide.", "Find hosts (?)" }
                    select {
                        onchange: move |e| if let Ok(v) = e.value().parse() { form.write().discovery = v },
                        for (value, label) in [(Discovery::Auto, "Automatically"), (Discovery::Arp, "ARP only"), (Discovery::Tcp, "TCP only"), (Discovery::Off, "Skip, scan all")] {
                            option { value: "{value}", selected: s.discovery == value, "{label}" }
                        }
                    }
                }
                label { class: "field",
                    span { "TCP method" }
                    select {
                        onchange: move |e| if let Ok(v) = e.value().parse() { form.write().technique = v },
                        for (value, label) in [(Technique::Connect, "Connect"), (Technique::Syn, "SYN (elevated)")] {
                            option { value: "{value}", selected: s.technique == value, "{label}" }
                        }
                    }
                }
                Number { label: "Timeout (ms)", value: s.timeout_ms, oninput: move |v| form.write().timeout_ms = v }
                Number { label: "Retries", value: s.retries as u64, oninput: move |v: u64| form.write().retries = v.min(u32::MAX as u64) as u32 }
                Number { label: "Probes at once", value: s.concurrency as u64, oninput: move |v| form.write().concurrency = v as usize }
                Number { label: "Probes per second (0: any)", value: s.rate as u64, oninput: move |v: u64| form.write().rate = v.min(u32::MAX as u64) as u32 }
            }
            Check { label: "Read greetings from open ports", checked: s.banners, onchange: move |v| form.write().banners = v }
            Check { label: "Look up host names", checked: s.resolve_names, onchange: move |v| form.write().resolve_names = v }
            Check { label: "Port-scan silent addresses too", checked: s.scan_unknown, onchange: move |v| form.write().scan_unknown = v }
        }
    }
}

fn summary(plan: &Plan) -> String {
    let widened: Vec<String> = plan
        .items
        .iter()
        .filter(|i| i.addresses.is_some_and(|n| n > 1))
        .map(|i| {
            format!("{} covers {} to {}.", i.input, i.first.expect("has addresses"), i.last.expect("has addresses"))
        })
        .take(4)
        .collect();
    let names =
        if plan.hostnames.is_empty() { String::new() } else { format!(" and {} by name", plan.hostnames.len()) };
    format!(
        "{} {}{names}, {} ports each, at most {} probes. Worst case about {}.{}",
        widened.join(" "),
        if plan.targets == 1 { "1 address".to_string() } else { format!("{} addresses", plan.targets) },
        plan.ports_per_host,
        plan.probes,
        report::duration(plan.worst_case_seconds),
        plan.interface.as_ref().map(|i| format!(" Leaves through {i}.")).unwrap_or_default()
    )
}

#[component]
fn PlanSummary(text: String, warnings: Vec<String>) -> Element {
    rsx! {
        p { class: "muted wrap", "{text}" }
        for warning in warnings {
            p { class: "note", "{warning}" }
        }
    }
}

#[component]
pub fn Ports(ip: IpAddr, open: Vec<PortRun>) -> Element {
    rsx! {
        for port in open {
            div { key: "{port.label()}", class: "port mono",
                span { class: "open",
                    if port.proto == Proto::Tcp {
                        Address { ip, port: port.start, proto: port.proto }
                    } else {
                        "{port.label()}"
                    }
                }
                span { {port.service.clone().unwrap_or_default()} }
                span { class: "muted wrap", {port.banner.clone().unwrap_or_default()} }
            }
        }
    }
}

#[component]
fn Results() -> Element {
    let app: App = use_context();
    let live = app.live.read();
    if !live.started {
        return rsx! {
            section { class: "panel",
                h2 { "Results" }
                p { class: "muted", "Choose what to scan, then press Start scan. Every scan is saved in History." }
            }
        };
    }
    let p = live.progress;
    let title = match live.finished {
        Some((_, ScanStatus::Complete)) => "Scan complete",
        Some(_) => "Scan stopped, results kept",
        None if app.running.read().is_some() => "Scanning",
        None => "Scan did not finish",
    };
    let only_open = app.config.read().only_open;
    let shown: Vec<_> = live.hosts.iter().filter(|(_, host)| !only_open || !host.open.is_empty()).collect();
    let hidden = shown.len().saturating_sub(MOST_ROWS);
    let mut viewing = app.viewing;
    let mut tab = app.tab;
    rsx! {
        section { class: "panel",
            div { class: "row",
                h2 { "{title}" }
                if let Some((id, _)) = live.finished {
                    button {
                        class: "push",
                        onclick: move |_| {
                            viewing.set(Some(View::Scan(id)));
                            tab.set(Tab::History);
                        },
                        "Open in History"
                    }
                }
            }
            div {
                class: "bar",
                role: "progressbar",
                aria_valuenow: "{p.fraction() * 100.0:.0}",
                div { style: "width: {p.fraction() * 100.0:.1}%" }
            }
            div { class: "counts",
                span { b { "{p.hosts_done}" } " of {p.hosts_total} addresses" }
                span { b { "{p.alive}" } " alive" }
                span { b { "{p.unknown}" } " silent" }
                span { b { "{p.open}" } " open ports" }
                span { b { "{p.probes_done}" } " of {p.probes_total} probes" }
            }
        }
        for warning in live.warnings.iter() {
            p { class: "note", "{warning}" }
        }
        if !live.hosts.is_empty() {
            section { class: "panel table",
                OnlyOpen { hidden: live.hosts.len() - shown.len() }
                table {
                    thead { tr { th { "Address" } th { "Name" } th { "Open ports" } } }
                    tbody {
                        for (ip, host) in shown.iter().take(MOST_ROWS) {
                            tr { key: "{ip}",
                                td { class: "mono", Address { ip: **ip } }
                                td { class: "wrap", {host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default()} }
                                td {
                                    if host.open.is_empty() {
                                        span { class: "muted", if host.report.is_some() { "none found" } else { "…" } }
                                    }
                                    Ports { ip: **ip, open: host.open.clone() }
                                }
                            }
                        }
                    }
                }
                if hidden > 0 {
                    p { class: "muted", "{hidden} more hosts are not shown here. Export the scan from History to see all." }
                }
            }
        }
    }
}
