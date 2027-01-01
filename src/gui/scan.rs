use std::net::IpAddr;
use std::time::Duration;

use dioxus::prelude::*;
use harms_network_scanner_core::config::Config;
use harms_network_scanner_core::ipv6;
use harms_network_scanner_core::kind::kind_of;
use harms_network_scanner_core::makers::Makers;
use harms_network_scanner_core::plan::{self, Plan};
use harms_network_scanner_core::ports::{self, LISTS};
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{
    Discovery, HostReport, PortRun, Proto, ScanSettings, ScanStatus, Technique, net, report,
};

use super::device::{Address, List};
use super::history::View;
use super::language::t;
use super::table::{Heads, Search, use_sorting};
use super::worker::Request;
use super::{App, Before, Tab};
use crate::cli::{PORT_PAGE, SYN_PAGE};

/// Above the lists of devices, because nothing else shows what a click can do.
pub const CLICK_HINT: &str =
    "Click an address, also with the right mouse button, to open it, ping it, trace the route to it and more.";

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
pub fn Text(label: String, value: String, #[props(default)] hint: String, oninput: EventHandler<String>) -> Element {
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
    // What is not a number goes away with the cursor, so the field never shows another value than is used.
    let mut renewed = use_signal(|| 0u32);
    rsx! {
        label { class: "field",
            span { if wrong() { "{label}: " {t("enter a whole number")} } else { "{label}" } }
            for time in [renewed()] {
                input {
                    key: "{time}",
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
                    onblur: move |_| {
                        if wrong() {
                            wrong.set(false);
                            renewed += 1;
                        }
                    },
                }
            }
        }
    }
}

#[component]
pub fn Check(label: String, checked: bool, onchange: EventHandler<bool>) -> Element {
    rsx! {
        label { class: "check",
            input { r#type: "checkbox", checked, onchange: move |e| onchange.call(e.checked()) }
            "{label}"
        }
    }
}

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
            h2 { {t("Profile")} }
            if !names.is_empty() {
                div { class: "row",
                    select {
                        aria_label: t("Profile"),
                        onchange: move |e| {
                            asking.set(Asking::Nothing);
                            let chosen = app.config.read().profiles.get(&e.value()).cloned();
                            match chosen {
                                Some(settings) => app.load(&e.value(), settings),
                                None => current.set(String::new()),
                            }
                        },
                        option { value: "", selected: saved.is_none(), {t("No profile")} }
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
                            {t("Save")}
                        }
                        button { disabled: !ready, onclick: ask_name, {t("Save as…")} }
                    }
                }
                if changed && asking() == Asking::Nothing {
                    p { class: "muted", {t("Changed since it was saved.")} }
                }
            }
            if asking() == Asking::Targets {
                div { class: "ask",
                    p { {t(format!("The targets are different from those in \"{current}\". Make a new profile for them?"))} }
                    div { class: "row",
                        button { class: "primary", onclick: ask_name, {t("New profile")} }
                        button { onclick: { let mut store = store; move |_| store(current()) }, {t("Change this one")} }
                        button { onclick: move |_| asking.set(Asking::Nothing), {t("Cancel")} }
                    }
                }
            } else if let Asking::Replace(other) = asking() {
                div { class: "ask",
                    p { {t(format!("There is already a profile called \"{other}\". Replace it?"))} }
                    div { class: "row",
                        button { class: "danger", onclick: { let mut store = store; move |_| store(other.clone()) }, {t("Replace")} }
                        button { onclick: move |_| asking.set(Asking::Nothing), {t("Cancel")} }
                    }
                }
            } else if naming {
                div { class: "row spaced",
                    input {
                        aria_label: t("Name for the new profile"),
                        placeholder: t("Name for a new profile"),
                        initial_value: "{name.peek()}",
                        oninput: move |e| name.set(e.value()),
                        onkeydown: { let mut save_new = save_new; move |e| if e.key() == Key::Enter && ready { save_new() } },
                    }
                    button {
                        disabled: !ready || name.read().trim().is_empty(),
                        onclick: { let mut save_new = save_new; move |_| save_new() },
                        {t("Save")}
                    }
                    if saved.is_some() {
                        button { onclick: move |_| asking.set(Asking::Nothing), {t("Cancel")} }
                    }
                }
            }
        }
    }
}

#[component]
fn Targets() -> Element {
    let app: App = use_context();
    let (mut form, mut refilled) = (app.form, app.refilled);
    let mut help = use_signal(|| false);
    // The field belongs to the person typing, so emptying it means making a new one.
    let mut emptied = app.retargeted;
    let value = form.peek().targets.clone();
    let empty = form.read().targets.is_empty();
    let own = app.own_target();
    let mut looking = use_signal(|| false);
    let (mut outcome, mut before, mut filled_in) = (app.outcome, app.before, app.filled_in);
    let find_ipv6 = move |_| async move {
        looking.set(true);
        outcome.set(None);
        let wanted = form.peek().interface.clone();
        let found = blocking(move || {
            let list = net::interfaces();
            let adapter = ipv6::adapter(&wanted, &list)?;
            Ok((adapter.name.clone(), ipv6::one_each(&ipv6::find(adapter)?)))
        });
        match found.await {
            Ok((adapter, devices)) if devices.is_empty() => {
                outcome.set(Some(format!("No IPv6 device answered on \"{adapter}\".")));
            }
            Ok((adapter, devices)) => {
                let list: Vec<String> = devices.iter().map(ToString::to_string).collect();
                let old = std::mem::replace(&mut form.write().targets, list.join("\n"));
                // Asked twice in a row, the ones to put back are still those from before.
                if !old.trim().is_empty() && old != *filled_in.peek() {
                    let now = form.peek();
                    let adapter = Some((now.interface.clone(), now.exclude.clone()));
                    let gateway = app.gateway.peek().clone();
                    before.set(Some(Before { targets: old, adapter, gateway }));
                }
                filled_in.set(form.peek().targets.clone());
                emptied += 1;
                // Addresses of the local network only mean something together with their adapter.
                app.choose_adapter(&adapter);
                let devices = report::count(devices.len(), "IPv6 device", "IPv6 devices");
                outcome.set(Some(format!("Found {devices} on \"{adapter}\". Only these will be scanned.")));
            }
            Err(error) => app.report(error),
        }
        looking.set(false);
    };
    rsx! {
        div { class: "head",
            label { r#for: "targets", {t("Targets")} }
            button {
                class: "round",
                aria_label: t("How to type targets"),
                aria_expanded: "{help}",
                title: t("192.168.1.0/24 is a whole network, 192.168.1.10-20 a part of it. Click for more."),
                onclick: move |_| help.toggle(),
                "?"
            }
            button {
                class: "small push",
                disabled: empty,
                onclick: move |_| {
                    form.write().targets.clear();
                    emptied += 1;
                    before.set(None);
                    outcome.set(None);
                },
                {t("Clear")}
            }
        }
        if help() {
            div { class: "help",
                p { {t("One per line, or with commas between:")} }
                p { code { "192.168.1.0/24" } {t("a whole network, 256 addresses")} }
                p { code { "192.168.1.*" } {t("the same")} }
                p { code { "192.168.1.10-20" } {t("a part of it, from .10 to .20")} }
                p { code { "192.168.1.10" } {t("one device")} }
                p { code { "printer.local" } {t("one device by name")} }
                p { {t("The number after the slash is the size of the network. Most home and office networks use /24. The Adapters page can fill in your own network. \"Find IPv6 devices\" fills in the devices nearby that have an IPv6 address, in place of what is there.")} }
                button { class: "small", onclick: move |_| app.open_guide("TARGETS"), {t("Open the guide")} }
            }
        }
        div { class: "field",
            for number in [emptied()] {
                textarea {
                    key: "{number}",
                    id: "targets",
                    initial_value: "{value}",
                    placeholder: t("Type a network or an address"),
                    spellcheck: "false",
                    oninput: move |e| form.write().targets = e.value(),
                }
            }
            if let Some(Before { targets, adapter, gateway }) = before() {
                button {
                    class: "small back",
                    title: "{targets}",
                    onclick: move |_| {
                        form.with_mut(|form| {
                            form.targets.clone_from(&targets);
                            if let Some((interface, exclude)) = &adapter {
                                form.interface.clone_from(interface);
                                form.exclude.clone_from(exclude);
                            }
                        });
                        if adapter.is_some() {
                            app.gateway.clone().set(gateway.clone());
                        }
                        emptied += 1;
                        refilled += 1;
                        before.set(None);
                        outcome.set(None);
                    },
                    "↩ " {t("Put the earlier targets back")}
                }
            }
            div { class: "row spaced",
                button {
                    class: "small",
                    disabled: looking(),
                    title: t("Asks the devices on your own network to show themselves over IPv6 and fills them in here instead of what is there"),
                    onclick: find_ipv6,
                    if looking() { {t("Looking…")} } else { {t("Find IPv6 devices")} }
                }
                button {
                    class: "small",
                    disabled: own.is_none() || own.as_ref().is_some_and(|own| *own == form.read().targets.trim()),
                    title: t("Fills in the network of the adapter under \"Send from adapter\""),
                    onclick: move |_| {
                        // A name of its own, because the form changes while it is used.
                        let name = form.peek().interface.clone();
                        app.choose_network(&name);
                    },
                    {t("My network")}
                }
                if let Some(text) = outcome() {
                    span { class: "muted", role: "status", {t(text)} }
                }
            }
        }
    }
}

#[component]
fn LeaveOut() -> Element {
    let app: App = use_context();
    let (mut form, mut refilled) = (app.form, app.refilled);
    // Emptying it is a choice, so Tab does not fill it in again.
    let mut emptied = use_signal(|| false);
    let gateway = net::gateway_to_leave_out(&app.adapters.read(), &form.read().interface);
    let now = form.read().exclude.trim().to_string();
    // There can be several, with commas between.
    let useless = plan::contains(&form.read().targets, &gateway) == Some(false);
    let listed =
        useless || gateway.split(", ").all(|one| one.is_empty() || now.split([',', ' ']).any(|word| word == one));
    // Where the gateway is filled in by itself, an empty field is meant to be empty.
    let offered = !gateway.is_empty() && !useless && app.config.read().include_gateway && !emptied();
    let hint = if offered { t(format!("{gateway} (press Tab)")) } else { t("nothing") };
    let fill = use_callback(move |()| {
        let gateway = net::gateway_to_leave_out(&app.adapters.peek(), &form.peek().interface);
        form.with_mut(|f| {
            let more = f.exclude.trim();
            f.exclude = if more.is_empty() { gateway } else { format!("{gateway}, {more}") };
        });
        emptied.set(false);
        refilled += 1;
    });
    rsx! {
        div { class: "head",
            label {
                r#for: "leave-out",
                title: t("Addresses that must not be scanned. Some firewalls block a computer that scans them, so your gateway starts here. Empty the field to scan it too."),
                {t("Leave out")}
            }
            if !listed {
                button { class: "small push", title: t(format!("Leave out {gateway}, your router or firewall")), onclick: move |_| fill(()), {t("Add gateway")} }
            }
        }
        div { class: "field",
            for number in [refilled()] {
                input {
                    key: "{number}",
                    id: "leave-out",
                    initial_value: "{form.peek().exclude}",
                    placeholder: "{hint}",
                    spellcheck: "false",
                    oninput: move |e| {
                        emptied.set(e.value().trim().is_empty());
                        app.taken_out.clone().set(Some(false));
                        form.write().exclude = e.value();
                    },
                    onkeydown: move |e| {
                        if e.key() == Key::Tab && !e.modifiers().shift() && offered && form.peek().exclude.trim().is_empty() {
                            fill(());
                        }
                    },
                }
            }
        }
    }
}

/// The lists for one kind of ports, as name to pick them by, title and ports. The person's own come first.
fn port_lists(config: &Config, proto: Proto) -> [Vec<(String, String, String)>; 2] {
    let udp = proto == Proto::Udp;
    let own = config.port_lists.iter().map(|(name, ports)| (name.clone(), name.clone(), ports.of(proto).to_string()));
    let title = |list: &ports::PortList| if udp && list.word == "none" { "No UDP ports" } else { list.title };
    let mut ready_made: Vec<_> =
        LISTS.iter().map(|l| (l.word.to_string(), t(title(l)), l.ports(proto).to_string())).collect();
    if udp {
        // UDP starts at none.
        ready_made.rotate_right(1);
    }
    [own.collect(), ready_made]
}

/// The name of the list that holds these ports.
fn listed(lists: &[Vec<(String, String, String)>; 2], ports: &str) -> Option<String> {
    let ports = if ports.trim().is_empty() { "none" } else { ports.trim() };
    lists.iter().flatten().find(|list| list.2 == ports).map(|list| list.0.clone())
}

#[component]
fn PortChoice(proto: Proto, picked: EventHandler<String>) -> Element {
    let app: App = use_context();
    let udp = proto == Proto::Udp;
    let lists = port_lists(&app.config.read(), proto);
    let form = app.form.read();
    let found = listed(&lists, if udp { &form.udp } else { &form.tcp });
    rsx! {
        label { class: "field",
            span { if udp { {t("UDP list")} } else { {t("TCP list")} } }
            select {
                onchange: move |e| {
                    let lists = port_lists(&app.config.peek(), proto);
                    let chosen = lists.into_iter().flatten().find(|list| list.0 == e.value());
                    if let Some((.., ports)) = chosen {
                        picked.call(ports);
                    }
                },
                option { value: "", selected: found.is_none(), disabled: found.is_some(), {t("Typed below")} }
                for (label, list) in ["My lists", "Ready-made"].into_iter().zip(lists) {
                    if !list.is_empty() {
                        optgroup { key: "{label}", label: t(label),
                            for (name, title, _) in list {
                                option { key: "{name}", value: "{name}", selected: found.as_ref() == Some(&name), "{title}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn PortFields() -> Element {
    let app: App = use_context();
    let (mut form, mut tab) = (app.form, app.tab);
    let mut filled = use_signal(|| 0u32);
    let mut name = use_signal(|| None::<String>);
    let all_listed = {
        let (config, form) = (app.config.read(), form.read());
        listed(&port_lists(&config, Proto::Tcp), &form.tcp).is_some()
            && listed(&port_lists(&config, Proto::Udp), &form.udp).is_some()
    };
    let save = move || {
        let wanted = name().unwrap_or_default().trim().to_string();
        let ports = form();
        if !wanted.is_empty() && app.update_config(|c| c.set_port_list(&wanted, &ports.tcp, &ports.udp)) {
            name.set(None);
        }
    };
    rsx! {
        div { class: "head",
            span { {t("Ports to look for")} }
            button {
                class: "round",
                aria_label: t("What ports are for"),
                title: t("A port is a numbered door of a device: 443 is for web pages, 3389 for Remote Desktop. Most services use TCP. A few use UDP, such as DNS and VPNs; it is slow to scan, so it starts at none. Click to see what each port is for."),
                onclick: move |_| app.open_guide(PORT_PAGE),
                "?"
            }
            button { class: "small push", title: t("Make, change and share your own port lists"), onclick: move |_| {
                tab.set(Tab::Settings);
                // The page has to be there before it can move to the lists.
                document::eval("setTimeout(() => document.getElementById('port-lists')?.scrollIntoView(), 100)");
            }, {t("My lists…")} }
        }
        div { class: "pair",
            PortChoice { proto: Proto::Tcp, picked: move |ports| {
                form.write().tcp = ports;
                name.set(None);
                filled += 1;
            } }
            PortChoice { proto: Proto::Udp, picked: move |ports| {
                form.write().udp = ports;
                name.set(None);
                filled += 1;
            } }
        }
        for number in [filled()] {
            div { key: "{number}", class: "pair",
                Text { label: t("TCP ports"), value: form.peek().tcp.clone(), hint: t("none"), oninput: move |v| form.write().tcp = v }
                Text { label: t("UDP ports"), value: form.peek().udp.clone(), hint: t("none"), oninput: move |v| form.write().udp = v }
            }
        }
        if name.read().is_some() {
            div { class: "row field",
                input {
                    aria_label: t("Name for the new port list"),
                    placeholder: t("Name for this list"),
                    initial_value: "",
                    oninput: move |e| name.set(Some(e.value())),
                    onkeydown: { let mut save = save; move |e| if e.key() == Key::Enter { save() } },
                }
                button { class: "primary", onclick: { let mut save = save; move |_| save() }, {t("Save")} }
                button { onclick: move |_| name.set(None), {t("Cancel")} }
            }
        } else if !all_listed {
            button { class: "small field", onclick: move |_| name.set(Some(String::new())), {t("Save these ports as a list…")} }
        }
    }
}

fn with_range(adapter: &net::Interface) -> String {
    t(adapter.with_range())
}

#[component]
fn SendFrom() -> Element {
    let app: App = use_context();
    let form = app.form;
    let chosen = form.read().interface.clone();
    let list: Vec<(String, String)> = app
        .adapters
        .read()
        .iter()
        .filter(|i| i.up && !i.networks.is_empty())
        .map(|i| (i.name.clone(), with_range(i)))
        .collect();
    let default = app.adapters.read().iter().find(|i| i.default).map(with_range);
    let automatic = default.map_or(t("Automatic"), |adapter| format!("{}: {adapter}", t("Automatic")));
    // It may be typed by hand on the command line, or belong to a dock that is not connected.
    let missing = !chosen.is_empty() && !list.iter().any(|(name, _)| *name == chosen);
    rsx! {
        div { class: "head",
            label { r#for: "send-from", {t("Send from adapter")} }
            button { class: "small push", title: t("Look for adapters again, for example after connecting a VPN"), onclick: move |_| app.find_adapters(), {t("Refresh")} }
        }
        div { class: "field",
            select {
                id: "send-from",
                onmousedown: move |_| app.fill_empty_targets(),
                onchange: move |e| app.choose_network(&e.value()),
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
        0 => t("Only show devices with open ports"),
        n => t(format!("Only show devices with open ports ({n} hidden)")),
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
    // Wait for a pause in the typing.
    let mut described = use_resource(move || {
        let settings = form();
        let adapters = (app.adapters)();
        async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let checked = settings.clone();
            let plan = blocking(move || plan::describe_on(&checked, &adapters)).await;
            (settings, plan.map_err(|e| e.to_string()))
        }
    });
    let s = form.read().clone();
    let empty = s.targets.trim().is_empty();
    // Only a known mistake stops the button. While the check is busy, the scan itself would tell.
    let wrong = matches!(&*described.read(), Some((settings, Err(_))) if *settings == s);
    let ready = !empty && !wrong;
    let running = app.running.read().clone();
    let mut resetting = use_signal(|| false);
    let mut npcap = use_signal(|| false);
    rsx! {
        Profile { ready }
        section { class: "panel",
            Targets {}
            LeaveOut {}
            PortFields {}
            Text { label: t("Site (optional)"), value: s.site.clone(), hint: t("Where this network is"), oninput: move |v| form.write().site = v }
            Options { npcap }
            if empty {
                p { class: "muted", {t("Type a target to start a scan.")} }
            } else {
                // What was said about earlier settings must not stay beside new ones.
                match &*described.read() {
                    Some((settings, Ok(plan))) if *settings == s => rsx! { PlanSummary { text: summary(plan), warnings: plan.warnings.clone() } },
                    Some((settings, Err(error))) if *settings == s => rsx! {
                        // The first line says it. For a SYN scan a dialog has the rest.
                        p { class: "note error", {t(error.lines().next().unwrap_or_default())} }
                        if error == net::NPCAP_MISSING {
                            div { class: "row",
                                button { onclick: move |_| npcap.set(true), {t("What to do…")} }
                                button { onclick: move |_| described.restart(), {t("Check again")} }
                            }
                        }
                    },
                    _ => rsx! { p { class: "muted", {t("Checking…")} } },
                }
            }
            div { class: "row",
                if let Some(token) = running {
                    button { class: "danger", disabled: token.is_cancelled(), onclick: move |_| token.cancel(), {t("Stop")} }
                    span { class: "muted",
                        if token.is_cancelled() { {t("Stopping…")} } else { {t("Stop this scan to start another one.")} }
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
                        {t("Start scan")}
                    }
                }
                button { class: "push", title: t("Back to the defaults"), onclick: move |_| resetting.toggle(), {t("Reset")} }
            }
            if npcap() {
                NpcapMissing { open: npcap }
            }
            if resetting() {
                div { class: "ask spaced",
                    p { {t("Set this page back to the defaults? Profiles, port lists and saved scans stay.")} }
                    div { class: "row",
                        button { class: "primary", onclick: move |_| app.load("", app.defaults()), {t("Reset")} }
                        button { onclick: move |_| resetting.set(false), {t("Cancel")} }
                    }
                }
            }
        }
    }
}

/// What to do when somebody wants a SYN scan and Npcap is not installed.
#[component]
fn NpcapMissing(open: Signal<bool>) -> Element {
    let app: App = use_context();
    let mut form = app.form;
    let mut open = open;
    rsx! {
        div { class: "veil",
            div { class: "dialog wide", role: "dialog", aria_modal: "true", aria_labelledby: "npcap-title",
                h2 { id: "npcap-title", {t("SYN scan requires Npcap")} }
                p { class: "lines", {net::NPCAP_MISSING.split("\n\n").map(t).collect::<Vec<_>>().join("\n\n")} }
                div { class: "row",
                    a { class: "button primary", href: net::NPCAP_SITE, {t("Get Npcap")} }
                    a { class: "button", href: net::NPCAP_LICENSE, {t("Read its license")} }
                    button { onclick: move |_| app.open_guide(SYN_PAGE), {t("Open the guide")} }
                    button {
                        class: "push",
                        onclick: move |_| {
                            form.write().technique = Technique::Connect;
                            open.set(false);
                        },
                        {t("Use Connect")}
                    }
                    button { onclick: move |_| open.set(false), {t("Close")} }
                }
            }
        }
    }
}

#[component]
fn Options(npcap: Signal<bool>) -> Element {
    let app: App = use_context();
    let mut npcap = npcap;
    let mut form = app.form;
    let s: ScanSettings = form();
    rsx! {
        details {
            summary { {t("More options")} }
            SendFrom {}
            div { class: "pair",
                label { class: "field full",
                    span { title: t("Automatically: ARP on your own network (Neighbor Discovery for IPv6), ping and a few ports. ARP also finds devices whose firewall hides everything, but only on your own network. See the Guide."), {t("Find hosts")} " (?)" }
                    select {
                        onchange: move |e| if let Ok(v) = e.value().parse() { form.write().discovery = v },
                        for (value, label) in [(Discovery::Auto, "Automatically"), (Discovery::Arp, "ARP only"), (Discovery::Tcp, "TCP only"), (Discovery::Off, "Skip, scan all")] {
                            option { value: "{value}", selected: s.discovery == value, {t(label)} }
                        }
                    }
                }
                label { class: "field full",
                    span { {t("TCP method")} }
                    select {
                        onchange: move |e| if let Ok(v) = e.value().parse() {
                            form.write().technique = v;
                            npcap.set(v == Technique::Syn && net::syn_problem() == Some(net::NPCAP_MISSING));
                        },
                        for (value, label) in [(Technique::Connect, "Connect"), (Technique::Syn, net::SYN_LABEL)] {
                            option { value: "{value}", selected: s.technique == value, {t(label)} }
                        }
                    }
                }
                Number { label: t("Timeout (ms)"), value: s.timeout_ms, oninput: move |v| form.write().timeout_ms = v }
                Number { label: t("Retries"), value: s.retries as u64, oninput: move |v: u64| form.write().retries = v.min(u32::MAX as u64) as u32 }
                Number { label: t("Probes at once"), value: s.concurrency as u64, oninput: move |v| form.write().concurrency = v as usize }
                Number { label: t("Probes per second (0: any)"), value: s.rate as u64, oninput: move |v: u64| form.write().rate = v.min(u32::MAX as u64) as u32 }
            }
            Check { label: t("Read greetings from open ports"), checked: s.banners, onchange: move |v| form.write().banners = v }
            Check { label: t("Look up host names"), checked: s.resolve_names, onchange: move |v| form.write().resolve_names = v }
            Check { label: t("Port-scan silent addresses too"), checked: s.scan_unknown, onchange: move |v| form.write().scan_unknown = v }
        }
    }
}

fn summary(plan: &Plan) -> String {
    let widened = plan.items.iter().filter(|i| i.addresses.is_some_and(|n| n > 1)).filter_map(|i| {
        let (first, last) = (i.first?, i.last?);
        Some(format!("{} covers {first} to {last}.", i.input))
    });
    let mut sentences: Vec<String> = widened.take(4).collect();
    let addresses = report::count(plan.targets as usize, "address", "addresses");
    let named = plan.hostnames.len();
    let addresses = if named == 0 { addresses } else { format!("{addresses} and {named} by name") };
    let (each, probes) = (plan.ports_per_host, plan.probes);
    sentences.push(format!("{addresses}, {each} ports each, at most {probes} probes."));
    sentences.push(format!("Worst case about {}.", report::duration(plan.worst_case_seconds)));
    sentences.extend(plan.interface.as_ref().map(|adapter| format!("Leaves through {adapter}.")));
    sentences.iter().map(t).collect::<Vec<_>>().join(" ")
}

#[component]
fn PlanSummary(text: String, warnings: Vec<String>) -> Element {
    rsx! {
        p { class: "muted wrap", "{text}" }
        for warning in warnings {
            p { class: "note", {t(warning)} }
        }
    }
}

#[component]
pub fn Ports(ip: IpAddr, open: Vec<PortRun>, #[props(default)] name: String, #[props(default)] list: List) -> Element {
    rsx! {
        for port in open {
            div { key: "{port.label()}", class: "port mono",
                span { class: "open",
                    if port.proto == Proto::Tcp {
                        Address { ip, port: port.start, proto: port.proto, banner: port.banner.clone().unwrap_or_default(), name: name.clone(), list: list.clone() }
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

/// A choice that is remembered, for the same lists.
#[component]
pub fn ShowMacs() -> Element {
    let app: App = use_context();
    rsx! {
        Check {
            label: t("Show MAC addresses"),
            checked: !app.config.read().hide_makers,
            onchange: move |on: bool| {
                app.update_config(|c| {
                    c.hide_makers = !on;
                    Ok(())
                });
            },
        }
    }
}

/// The address and the maker, for sorting and searching.
pub fn mac_text(mac: Option<&str>, makers: &Makers) -> String {
    mac.map(|mac| format!("{mac} {}", t(makers.of(mac)))).unwrap_or_default()
}

/// What kind of device it probably is, for the cell, sorting and searching.
pub fn kind_text(host: Option<&HostReport>, makers: &Makers) -> String {
    host.and_then(|host| kind_of(host, makers))
        .map(|kind| format!("{} {}", t(kind.what), t(kind.why)))
        .unwrap_or_default()
}

/// The guess, with what it is based on in small letters.
#[component]
pub fn DeviceKind(host: Option<HostReport>) -> Element {
    let app: App = use_context();
    let kind = host.and_then(|host| kind_of(&host, &app.makers.read()));
    rsx! {
        td { class: "maker",
            if let Some(kind) = kind {
                {t(kind.what)}
                if !kind.why.is_empty() {
                    div { class: "muted small-text", {t(format!("probably, {}", kind.why))} }
                }
            }
        }
    }
}

/// The cell with the MAC address and who made the adapter, or why it is not known.
#[component]
pub fn Mac(mac: Option<String>, reason: String) -> Element {
    let app: App = use_context();
    rsx! {
        td { class: "maker",
            if let Some(mac) = mac {
                span { class: "mono", "{mac}" }
                div { class: "muted small-text", {t(app.makers.read().of(&mac))} }
            } else {
                span { class: "muted small-text", {t(report::no_mac(&reason))} }
            }
        }
    }
}

/// Stands under the second and further addresses of a device.
#[component]
pub fn SameDevice(first: IpAddr, ip: IpAddr) -> Element {
    rsx! {
        if first != ip {
            div { class: "muted small-text", {t(format!("same device as {first}"))} }
        }
    }
}

#[component]
fn Results() -> Element {
    let app: App = use_context();
    let sorting = use_sorting();
    let live = app.live.read();
    if !live.started {
        return rsx! {
            section { class: "panel",
                h2 { {t("Results")} }
                p { class: "muted", {t("Choose what to scan, then press Start scan. Every scan is saved in History.")} }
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
    let hide = app.config.read().hide_makers;
    let shown: Vec<_> = live.hosts.iter().filter(|(_, host)| !only_open || !host.open.is_empty()).collect();
    let not_shown = live.hosts.len() - shown.len();
    let macs = live.hosts.iter().filter_map(|(ip, host)| Some((*ip, host.report.as_ref()?.mac.clone()?))).collect();
    let same = report::same_device(&macs);
    let mut shown = shown;
    shown.sort_by_key(|(ip, _)| report::device_key(**ip, &same));
    let shown = sorting.apply(shown, |(ip, host)| {
        let name = host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default();
        let open: Vec<_> = host
            .open
            .iter()
            .map(|p| {
                format!("{} {} {}", p.label(), p.service.as_deref().unwrap_or(""), p.banner.as_deref().unwrap_or(""))
            })
            .collect();
        let mut cells = vec![ip.to_string(), name, kind_text(host.report.as_ref(), &app.makers.read())];
        if !hide {
            cells.push(mac_text(host.report.as_ref().and_then(|r| r.mac.as_deref()), &app.makers.read()));
        }
        cells.push(open.join(" "));
        cells
    });
    let hidden = shown.len().saturating_sub(MOST_ROWS);
    let (mut viewing, mut of_clients) = (app.viewing, app.of_clients);
    let mut tab = app.tab;
    rsx! {
        section { class: "panel",
            div { class: "row",
                h2 { {t(title)} }
                if let Some((id, _)) = live.finished {
                    button {
                        class: "push",
                        onclick: move |_| {
                            viewing.set(Some(View::Scan(id)));
                            of_clients.set(false);
                            tab.set(Tab::History);
                        },
                        {t("Open in History")}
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
                span { b { "{p.hosts_done}" } " " {t(format!("of {} addresses", p.hosts_total))} }
                span { b { "{p.alive}" } " " {t("alive")} }
                span { b { "{p.unknown}" } " " {t("silent")} }
                span { b { "{p.open}" } " " {t("open ports")} }
                span { b { "{p.probes_done}" } " " {t(format!("of {} probes", p.probes_total))} }
            }
        }
        for warning in live.warnings.iter() {
            p { class: "note", {t(warning)} }
        }
        if !live.hosts.is_empty() {
            section { class: "panel table",
                div { class: "row",
                    OnlyOpen { hidden: not_shown }
                    ShowMacs {}
                    Search { sorting, hint: t("Search these devices") }
                }
                p { class: "muted", {t(CLICK_HINT)} }
                table {
                    Heads { sorting, names: if hide { &["Address", "Name", "Kind of device", "Open ports"] } else { &["Address", "Name", "Kind of device", "MAC address", "Open ports"] } }
                    tbody {
                        for (ip, host) in shown.iter().take(MOST_ROWS) {
                            tr { key: "{ip}",
                                td { class: "mono", Address { ip: **ip, name: host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default(), mac: host.report.as_ref().and_then(|r| r.mac.clone()).unwrap_or_default() } SameDevice { first: report::device_key(**ip, &same).0, ip: **ip } }
                                td { class: "wrap", {host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default()} }
                                DeviceKind { host: host.report.clone() }
                                if !hide {
                                    Mac {
                                        mac: host.report.as_ref().and_then(|r| r.mac.clone()),
                                        reason: host.report.as_ref().map(|r| r.reason.clone()).unwrap_or_default(),
                                    }
                                }
                                td {
                                    if host.open.is_empty() {
                                        span { class: "muted", if host.report.is_some() { {t("none found")} } else { "…" } }
                                    }
                                    Ports { ip: **ip, open: host.open.clone() , name: host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default() }
                                }
                            }
                        }
                    }
                }
                if hidden > 0 {
                    p { class: "muted", {t(format!("{hidden} more hosts are not shown here. Export the scan from History to see all."))} }
                }
            }
        }
    }
}
