use std::time::Duration;

use dioxus::prelude::*;
use harms_network_scanner_core::plan::{self, Plan};
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{Discovery, PortRun, ScanSettings, ScanStatus, Technique, report};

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

#[component]
fn Form() -> Element {
    let app: App = use_context();
    let worker = use_coroutine_handle::<Request>();
    let mut form = app.form;
    let mut name = use_signal(String::new);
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
    let ready = matches!(&*described.read(), Some((settings, Ok(_))) if *settings == s);
    let running = app.running.read().clone();
    let profiles: Vec<String> = app.config.read().profiles.keys().cloned().collect();
    let save = move |_| {
        app.update_config(|c| c.set_profile(&name(), form()));
    };
    rsx! {
        section { class: "panel",
            if !profiles.is_empty() {
                label { class: "field",
                    span { "Load a profile" }
                    select {
                        value: "",
                        onchange: move |e| {
                            if let Some(settings) = app.config.read().profiles.get(&e.value()) {
                                app.load(settings.clone());
                            }
                        },
                        option { value: "", "Choose…" }
                        for profile in profiles {
                            option { key: "{profile}", value: "{profile}", "{profile}" }
                        }
                    }
                }
            }
            label { class: "field",
                span { "Targets" }
                textarea {
                    initial_value: "{s.targets}",
                    placeholder: "192.168.1.0/24\n192.168.1.10-20\nprinter.local",
                    spellcheck: "false",
                    oninput: move |e| form.write().targets = e.value(),
                }
            }
            div { class: "pair",
                Text { label: "TCP ports", value: s.tcp.clone(), hint: "common", oninput: move |v| form.write().tcp = v }
                Text { label: "UDP ports", value: s.udp.clone(), hint: "none", oninput: move |v| form.write().udp = v }
            }
            Text { label: "Site (optional)", value: s.site.clone(), hint: "Keeps equal ranges apart", oninput: move |v| form.write().site = v }
            Options {}
            match &*described.read() {
                Some((_, Ok(plan))) => rsx! { PlanSummary { text: summary(plan), warnings: plan.warnings.clone() } },
                Some((_, Err(error))) if !s.targets.trim().is_empty() => rsx! { p { class: "note error", "{error}" } },
                _ => rsx! {},
            }
            div { class: "row",
                if let Some(token) = running {
                    button { class: "danger", disabled: token.is_cancelled(), onclick: move |_| token.cancel(), "Stop" }
                } else {
                    button {
                        class: "primary",
                        disabled: !ready,
                        onclick: move |_| {
                            let settings = form();
                            let name = app.config.read().profiles.iter().find(|(_, p)| **p == settings).map(|(n, _)| n.clone());
                            worker.send(Request { settings, name });
                        },
                        "Start scan"
                    }
                }
            }
        }
        section { class: "panel",
            h2 { "Save as a profile" }
            div { class: "row",
                input {
                    aria_label: "Profile name",
                    placeholder: "Office LAN",
                    oninput: move |e| name.set(e.value()),
                }
                button { disabled: !ready || name.read().trim().is_empty(), onclick: save, "Save" }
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
            Text { label: "Send from adapter", value: s.interface.clone(), hint: "Automatic", oninput: move |v| form.write().interface = v }
            div { class: "pair",
                label { class: "field",
                    span { "Find hosts" }
                    select {
                        onchange: move |e| if let Ok(v) = e.value().parse() { form.write().discovery = v },
                        for (value, label) in [(Discovery::Auto, "Automatically"), (Discovery::Tcp, "TCP only"), (Discovery::Off, "Skip, scan all")] {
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
pub fn Ports(open: Vec<PortRun>) -> Element {
    rsx! {
        for port in open {
            div { key: "{port.label()}", class: "port mono",
                span { class: "open", "{port.label()}" }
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
    let hidden = live.hosts.len().saturating_sub(MOST_ROWS);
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
                table {
                    thead { tr { th { "Address" } th { "Name" } th { "Open ports" } } }
                    tbody {
                        for (ip, host) in live.hosts.iter().take(MOST_ROWS) {
                            tr { key: "{ip}",
                                td { class: "mono", "{ip}" }
                                td { class: "wrap", {host.report.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_default()} }
                                td {
                                    if host.open.is_empty() {
                                        span { class: "muted", if host.report.is_some() { "none found" } else { "…" } }
                                    }
                                    Ports { open: host.open.clone() }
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
