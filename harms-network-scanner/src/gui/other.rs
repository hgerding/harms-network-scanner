use dioxus::prelude::*;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{net, report};

use super::history::local;
use super::{App, Services, Tab};

#[component]
pub fn Profiles() -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let schedules = use_resource(move || {
        (app.revision)();
        let store = store.clone();
        async move { blocking(move || store.schedules()).await.map_err(|e| e.to_string()) }
    });
    let mut tab = app.tab;
    let mut chosen = use_signal(String::new);
    let mut every = use_signal(|| "24".to_string());
    let profiles = app.config.read().profiles.clone();
    let change = {
        let store = services.store.clone();
        move |action: fn(
            &harms_network_scanner_core::store::Store,
            i64,
        ) -> harms_network_scanner_core::Result<()>,
              id: i64| {
            match action(&store, id) {
                Ok(()) => app.changed(),
                Err(error) => app.report(error),
            }
        }
    };
    let add = {
        let store = services.store.clone();
        move |_| {
            let minutes = every.read().trim().parse::<f64>().ok().map(|h| (h * 60.0).round());
            match minutes.filter(|m| (1.0..=525_600.0).contains(m)) {
                Some(minutes) => match store.add_schedule(&chosen.read(), minutes as u32) {
                    Ok(_) => app.changed(),
                    Err(error) => app.report(error),
                },
                None => app.report("Enter the hours between scans as a number, such as 24 or 0.5."),
            }
        }
    };
    if profiles.is_empty() {
        return rsx! {
            section { class: "panel",
                h2 { "Profiles" }
                p { class: "muted", "Set up a scan on the Scan tab and save it as a profile. You can then load it by name or repeat it on a schedule." }
            }
        };
    }
    rsx! {
        section { class: "panel table",
            h2 { "Profiles" }
            table {
                thead { tr { th { "Name" } th { "Site" } th { "Targets" } th { "TCP" } th { "UDP" } th { "" } } }
                tbody {
                    for (name, settings) in profiles.clone() {
                        tr { key: "{name}",
                            td { "{name}" }
                            td { "{settings.site}" }
                            td { class: "mono wrap", "{settings.targets}" }
                            td { class: "mono wrap", "{settings.tcp}" }
                            td { class: "mono wrap", "{settings.udp}" }
                            td {
                                div { class: "row",
                                    button {
                                        onclick: { let load_name = name.clone(); move |_| {
                                            app.load(&load_name, settings.clone());
                                            tab.set(Tab::Scan);
                                        } },
                                        "Load"
                                    }
                                    button {
                                        class: "danger",
                                        onclick: move |_| { app.update_config(|c| c.remove_profile(&name)); },
                                        "Remove"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        section { class: "panel table",
            h2 { "Schedules" }
            p { class: "muted", "Schedules run while this window is open, or while \"schedule run\" runs in a terminal." }
            match &*schedules.read() {
                Some(Ok(list)) if !list.is_empty() => rsx! {
                    table {
                        thead { tr { th { "Profile" } th { "Every" } th { "Next" } th { "Last result" } th { "" } } }
                        tbody {
                            for s in list.clone() {
                                tr { key: "{s.id}",
                                    td { "{s.profile}" }
                                    td { {report::duration(s.every_minutes as f64 * 60.0)} }
                                    td { if s.enabled { {local(s.next_due_at)} } else { "paused" } }
                                    td { class: "wrap",
                                        if let Some(error) = &s.last_error {
                                            span { class: "failed", "{error}" }
                                        } else if let Some(id) = s.last_scan_id {
                                            "scan {id}"
                                        }
                                    }
                                    td {
                                        div { class: "row",
                                            button {
                                                onclick: { let change = change.clone(); move |_| {
                                                    if s.enabled {
                                                        change(|store, id| store.enable_schedule(id, false), s.id)
                                                    } else {
                                                        change(|store, id| store.enable_schedule(id, true), s.id)
                                                    }
                                                } },
                                                if s.enabled { "Pause" } else { "Resume" }
                                            }
                                            button {
                                                class: "danger",
                                                onclick: { let change = change.clone(); move |_| change(|store, id| store.remove_schedule(id), s.id) },
                                                "Remove"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                Some(Err(error)) => rsx! { p { class: "note error", "{error}" } },
                _ => rsx! {},
            }
            div { class: "row",
                select {
                    aria_label: "Profile to repeat",
                    onchange: move |e| chosen.set(e.value()),
                    option { value: "", selected: chosen.read().is_empty(), "Choose a profile…" }
                    for name in profiles.keys() {
                        option { key: "{name}", value: "{name}", selected: *chosen.read() == *name, "{name}" }
                    }
                }
                "every"
                input { aria_label: "Hours between scans", initial_value: "24", oninput: move |e| every.set(e.value()) }
                "hours"
                button { disabled: chosen.read().is_empty(), onclick: add, "Add schedule" }
            }
        }
    }
}

#[component]
pub fn Adapters() -> Element {
    let app: App = use_context();
    let (mut form, mut tab) = (app.form, app.tab);
    let mut found = use_resource(|| async {
        let list = blocking(|| Ok(net::interfaces())).await.map_err(|e| e.to_string())?;
        Ok::<_, String>((list, net::capabilities().await))
    });
    rsx! {
        section { class: "panel table",
            div { class: "row",
                h2 { "Network adapters" }
                button { class: "push", onclick: move |_| found.restart(), "Refresh" }
            }
            match &*found.read() {
                None => rsx! { p { class: "muted", "Looking…" } },
                Some(Err(error)) => rsx! { p { class: "note error", "{error}" } },
                Some(Ok((list, can))) => rsx! {
                    table {
                        thead { tr { th { "Adapter" } th { "State" } th { "Addresses" } th { "Gateway" } th { "Notes" } th { "" } } }
                        tbody {
                            for i in list.clone() {
                                tr { key: "{i.index}",
                                    td { class: "wrap",
                                        "{i.name}"
                                        if i.label != i.name { div { class: "muted", "{i.label}" } }
                                    }
                                    td { "{i.state}" }
                                    td { class: "mono", for n in i.networks.iter() { div { "{n.address}/{n.prefix}" } } }
                                    td { class: "mono", for g in i.gateways.iter() { div { "{g}" } } }
                                    td {
                                        if i.default { div { "default route" } }
                                        for note in i.notes.iter() { div { "{note}" } }
                                    }
                                    td {
                                        if let Some(target) = i.suggested_target() {
                                            button {
                                                onclick: move |_| {
                                                    form.with_mut(|f| {
                                                        f.targets = target.clone();
                                                        f.interface = i.name.clone();
                                                    });
                                                    tab.set(Tab::Scan);
                                                },
                                                "Scan this network"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for note in can.notes.iter() {
                        p { class: "muted", "Note: {note}." }
                    }
                },
            }
        }
    }
}

#[component]
pub fn Guide() -> Element {
    rsx! { section { class: "panel", pre { "{crate::cli::GUIDE}" } } }
}
