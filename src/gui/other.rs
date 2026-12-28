use dioxus::prelude::*;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{COMPANY_SITE, DISPLAY_NAME, VERSION, net, report};

use super::history::local;
use super::table::{Heads, Search, use_sorting};
use super::{App, Services, Tab};
use crate::cli::{ABOUT_PAGE, PORT_PAGE, PORT_REGISTRY, SYN_PAGE};

/// Names the profiles and port lists with a mistake in the settings file.
#[component]
fn NotUsed() -> Element {
    let app: App = use_context();
    rsx! {
        for aside in app.config.read().aside.iter() {
            p { class: "note",
                "The {aside.title()} \"{aside.name}\" is not used until it is corrected in the settings file: {aside.reason}. You can also save it again under the same name."
            }
        }
    }
}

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
    let (by_profile, by_schedule) = (use_sorting(), use_sorting());
    let change = {
        let store = services.store.clone();
        move |action: fn(&harms_network_scanner_core::store::Store, i64) -> harms_network_scanner_core::Result<()>,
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
    // A schedule outlives its profile, and then it has to be possible to remove it.
    let scheduled = matches!(&*schedules.read(), Some(Ok(list)) if !list.is_empty());
    // The profile may have been removed since it was picked.
    let picked = profiles.contains_key(&*chosen.read());
    rsx! {
        NotUsed {}
        if profiles.is_empty() {
            section { class: "panel",
                h2 { "Profiles" }
                p { class: "muted", "Set up a scan on the Scan tab and save it as a profile. You can then load it by name or repeat it on a schedule." }
            }
        } else {
            section { class: "panel table",
                div { class: "row",
                    h2 { "Profiles" }
                    Search { sorting: by_profile, hint: "Search the profiles" }
                }
                table {
                    Heads { sorting: by_profile, names: &["Name", "Site", "Targets", "TCP", "UDP", ""] }
                    tbody {
                        for (name, settings) in by_profile.apply(profiles.clone().into_iter().collect(), |(name, s)| {
                            vec![name.clone(), s.site.clone(), s.targets.clone(), s.tcp.clone(), s.udp.clone()]
                        }) {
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
        }
        if scheduled || !profiles.is_empty() {
            section { class: "panel table",
                div { class: "row",
                    h2 { "Schedules" }
                    Search { sorting: by_schedule, hint: "Search the schedules" }
                }
                p { class: "muted", "Schedules run while this window is open, or while \"schedule run\" runs in a terminal." }
                match &*schedules.read() {
                    Some(Ok(list)) if !list.is_empty() => rsx! {
                        table {
                            Heads { sorting: by_schedule, names: &["Profile", "Every", "Next", "Last result", ""] }
                            tbody {
                                for s in by_schedule.apply(list.clone(), |s| {
                                    let next = if s.enabled { local(s.next_due_at) } else { "paused".into() };
                                    let last = s.last_error.clone().or_else(|| s.last_scan_id.map(|id| format!("scan {id}")));
                                    vec![s.profile.clone(), s.every_minutes.to_string(), next, last.unwrap_or_default()]
                                }) {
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
                        option { value: "", selected: !picked, "Choose a profile…" }
                        for name in profiles.keys() {
                            option { key: "{name}", value: "{name}", selected: *chosen.read() == *name, "{name}" }
                        }
                    }
                    "every"
                    input { aria_label: "Hours between scans", initial_value: "24", oninput: move |e| every.set(e.value()) }
                    "hours"
                    button { disabled: !picked, onclick: add, "Add schedule" }
                }
            }
        }
    }
}

#[component]
pub fn Adapters() -> Element {
    let app: App = use_context();
    let (mut adapters, mut tab) = (app.adapters, app.tab);
    let sorting = use_sorting();
    let mut found = use_resource(|| async {
        let list = blocking(|| Ok(net::interfaces())).await.map_err(|e| e.to_string())?;
        Ok::<_, String>((list, net::capabilities().await))
    });
    rsx! {
           section { class: "panel table",
               div { class: "row",
                   h2 { "Network adapters" }
                   Search { sorting, hint: "Search the adapters" }
                   button { class: "push", onclick: move |_| found.restart(), "Refresh" }
               }
               match &*found.read() {
                   None => rsx! { p { class: "muted", "Looking…" } },
                   Some(Err(error)) => rsx! { p { class: "note error", "{error}" } },
                   Some(Ok((list, can))) => rsx! {
                       table {
                           Heads { sorting, names: &["Adapter", "State", "Addresses", "Gateway", "Notes", ""] }
                           tbody {
                               for i in sorting.apply(list.clone(), |i| {
                                   let addresses: Vec<_> = i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect();
                                   let gateways: Vec<_> = i.gateways.iter().map(ToString::to_string).collect();
                                   let notes = format!("{} {}", if i.default { "default route" } else { "" }, i.notes.join(" "));
                                   vec![i.name.clone(), i.state.clone(), addresses.join(" "), gateways.join(" "), notes, i.label.clone()]
                               }) {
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
                                           if i.own_network().is_some() {
                                               button {
                                                   onclick: move |_| {
                                                       // This list may be newer than the one on the Scan page.
                                                       if let Some(Ok((list, _))) = &*found.peek() {
    adapters.set(list.clone());
    }
                                                       app.choose_network(&i.name);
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
    let mut chosen = use_context::<App>().topic;
    let topics = use_hook(crate::cli::topics);
    let Some((title, text)) = topics.get(chosen()) else { return rsx! {} };
    rsx! {
        div { class: "split guide",
            section { class: "panel topics",
                for (index, topic) in topics.iter().enumerate() {
                    button {
                        class: if chosen() == index { "current" },
                        onclick: move |_| chosen.set(index),
                        {in_sentence(topic.0)}
                    }
                }
            }
            section { class: "panel",
                div { class: "row",
                    h2 { {in_sentence(title)} }
                    if *title == PORT_PAGE {
                        a { class: "button primary push", href: PORT_REGISTRY, "Open the official list" }
                    }
                    if *title == ABOUT_PAGE {
                        a { class: "button primary push", href: COMPANY_SITE, "www.hstone.com" }
                    }
                    if *title == SYN_PAGE {
                        a { class: "button primary push", href: net::NPCAP_SITE, "Get Npcap" }
                    }
                }
                if *title == ABOUT_PAGE {
                    p { "{DISPLAY_NAME} {VERSION}" }
                }
                pre { {text.trim_matches('\n')} }
            }
        }
    }
}

/// The guide has its titles in capitals, which are tiring to read in a list.
fn in_sentence(title: &str) -> String {
    let lower = title.to_lowercase();
    let mut text: String = lower.chars().take(1).flat_map(char::to_uppercase).chain(lower.chars().skip(1)).collect();
    for word in ["ARP", "SYN"] {
        text = text.replace(&word.to_lowercase(), word);
    }
    text.replace("Arp", "ARP").replace("Syn", "SYN").replace("Ipv6", "IPv6").replace("Mac ", "MAC ")
}
