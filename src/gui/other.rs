use dioxus::prelude::*;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{COMPANY_SITE, DISPLAY_NAME, VERSION, net, report};

use super::history::local;
use super::language::{FEEDBACK, LANGUAGE_PAGE, WORDS, t};
use super::table::{Heads, Search, use_sorting};
use super::{App, Services, Tab, device, own_folder};
use crate::cli::{ABOUT_PAGE, PORT_PAGE, PORT_REGISTRY, SYN_PAGE};
use crate::outside;

/// Names the profiles and port lists with a mistake in the settings file.
#[component]
fn NotUsed() -> Element {
    let app: App = use_context();
    rsx! {
        for aside in app.config.read().aside.iter() {
            p { class: "note",
                {t(format!("The {} \"{}\" is not used until it is corrected in the settings file: {}. You can also save it again under the same name.", aside.title(), aside.name, aside.reason))}
            }
        }
    }
}

/// A command line to copy, or why there is none.
#[component]
fn Line(title: String, line: Result<String, &'static str>) -> Element {
    let mut copied = use_signal(|| None::<bool>);
    rsx! {
        h3 { {t(title)} }
        match line {
            Ok(line) => rsx! {
                pre { class: "command", "{line}" }
                div { class: "row spaced",
                    button {
                        onclick: move |_| {
                            let line = line.clone();
                            async move { copied.set(Some(device::copy(line).await)) }
                        },
                        {t("Copy")}
                    }
                    if let Some(done) = copied() {
                        span { role: "status", if done { {t("Copied.")} } else { {t("Copying did not work here.")} } }
                    }
                }
            },
            Err(why) => rsx! { p { class: "note", {t(why)} } },
        }
    }
}

/// The command lines for a profile, or for a schedule with its minutes.
#[component]
fn CommandLines(profile: String, every: Option<u32>, onclose: EventHandler) -> Element {
    let app: App = use_context();
    let paths = use_context::<Services>().paths;
    let config = app.config.read();
    let folder = own_folder(&paths);
    let program = std::env::current_exe().unwrap_or_else(|_| harms_network_scanner_core::APP_NAME.into());
    let there =
        config.profiles.get(&profile).and_then(|settings| outside::elsewhere(&config, settings, every.is_some()));
    let full = config.profiles.get(&profile).filter(|_| every.is_none()).map(|settings| {
        outside::full_command(&program, folder.as_deref(), &config, settings).ok_or(outside::NAME_MISREAD)
    });
    let there = there.ok_or(outside::NAME_MISREAD);
    let here = match every {
        None => outside::scan_command(&program, folder.as_deref(), &profile).ok_or(outside::NAME_MISREAD),
        Some(minutes) => outside::repeat_command(&program, folder.as_deref(), &profile, minutes),
    };
    let there = match every {
        None => there,
        Some(minutes) => there.and_then(|line| outside::cron(&line, minutes)),
    };
    let title = match every {
        None => "The same with the profile, which follows what you change in it later",
        Some(_) if cfg!(windows) => "On this computer: paste this in PowerShell, and Windows Task Scheduler repeats it",
        Some(_) => "On this computer: a line for cron",
    };
    let other = match every {
        None => "On another computer with Linux, BSD or macOS",
        Some(_) => "On another computer with Linux, BSD or macOS: a line for cron",
    };
    rsx! {
        div {
            class: "veil",
            onclick: move |_| onclose.call(()),
            onkeydown: move |e| if e.key() == Key::Escape { onclose.call(()) },
            div {
                class: "dialog wide", role: "dialog", aria_modal: "true", aria_labelledby: "command-title",
                onclick: move |e| e.stop_propagation(),
                h2 { id: "command-title", {t(format!("Command line for \"{profile}\""))} }
                p { class: "muted",
                    if every.is_some() {
                        {t("This also repeats the scan while this window is closed. Pause the schedule here, or it runs twice.")}
                    } else {
                        {t("The result shows in the terminal and in the History. Under Schedules, \"Command line\" shows how to repeat it without this window.")}
                    }
                }
                if let Some(full) = full {
                    Line {
                        title: if cfg!(windows) { "In PowerShell, with every setting written out" } else { "In a terminal, with every setting written out" },
                        line: full,
                    }
                }
                Line { title, line: here }
                Line { title: other, line: there }
                p { class: "muted", {t("The other computer needs the program in /usr/bin or /usr/local/bin. It does not need the profile, because everything is written out.")} }
                div { class: "row",
                    button {
                        class: "push primary",
                        // Without focus the box still works with the mouse.
                        onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                        onclick: move |_| onclose.call(()),
                        {t("Close")}
                    }
                }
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
    let mut commands = use_signal(|| None::<(String, Option<u32>)>);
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
        if let Some((profile, every)) = commands() {
            CommandLines { profile, every, onclose: move |()| commands.set(None) }
        }
        if profiles.is_empty() {
            section { class: "panel",
                h2 { {t("Profiles")} }
                p { class: "muted", {t("Set up a scan on the Scan tab and save it as a profile. You can then load it by name or repeat it on a schedule.")} }
            }
        } else {
            section { class: "panel table",
                div { class: "row",
                    h2 { {t("Profiles")} }
                    Search { sorting: by_profile, hint: t("Search the profiles") }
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
                                            {t("Load")}
                                        }
                                        button {
                                            onclick: { let name = name.clone(); move |_| commands.set(Some((name.clone(), None))) },
                                            {t("Command line")}
                                        }
                                        button {
                                            class: "danger",
                                            onclick: move |_| { app.update_config(|c| c.remove_profile(&name)); },
                                            {t("Remove")}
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
                    h2 { {t("Schedules")} }
                    Search { sorting: by_schedule, hint: t("Search the schedules") }
                }
                p { class: "muted", {t("Schedules run while this window is open, or while \"schedule run\" runs in a terminal.")} }
                match &*schedules.read() {
                    Some(Ok(list)) if !list.is_empty() => rsx! {
                        table {
                            Heads { sorting: by_schedule, names: &["Profile", "Every", "Next", "Last result", ""] }
                            tbody {
                                for s in by_schedule.apply(list.clone(), |s| {
                                    let next = if s.enabled { local(s.next_due_at) } else { t("paused") };
                                    let last = s.last_error.as_ref().map(t).or_else(|| s.last_scan_id.map(|id| t(format!("scan {id}"))));
                                    vec![s.profile.clone(), s.every_minutes.to_string(), next, last.unwrap_or_default()]
                                }) {
                                    tr { key: "{s.id}",
                                        td { "{s.profile}" }
                                        td { {t(report::duration(s.every_minutes as f64 * 60.0))} }
                                        td { if s.enabled { {local(s.next_due_at)} } else { {t("paused")} } }
                                        td { class: "wrap",
                                            if let Some(error) = &s.last_error {
                                                span { class: "failed", {t(error)} }
                                            } else if let Some(id) = s.last_scan_id {
                                                {t(format!("scan {id}"))}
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
                                                    if s.enabled { {t("Pause")} } else { {t("Resume")} }
                                                }
                                                // The profile may be gone.
                                                if profiles.contains_key(&s.profile) {
                                                    button {
                                                        onclick: { let name = s.profile.clone(); move |_| commands.set(Some((name.clone(), Some(s.every_minutes)))) },
                                                        {t("Command line")}
                                                    }
                                                }
                                                button {
                                                    class: "danger",
                                                    onclick: { let change = change.clone(); move |_| change(|store, id| store.remove_schedule(id), s.id) },
                                                    {t("Remove")}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    Some(Err(error)) => rsx! { p { class: "note error", {t(error)} } },
                    _ => rsx! {},
                }
                div { class: "row",
                    select {
                        aria_label: t("Profile to repeat"),
                        onchange: move |e| chosen.set(e.value()),
                        option { value: "", selected: !picked, {t("Choose a profile…")} }
                        for name in profiles.keys() {
                            option { key: "{name}", value: "{name}", selected: *chosen.read() == *name, "{name}" }
                        }
                    }
                    {t("every")}
                    input { aria_label: t("Hours between scans"), initial_value: "24", oninput: move |e| every.set(e.value()) }
                    {t("hours")}
                    button { disabled: !picked, onclick: add, {t("Add schedule")} }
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
                h2 { {t("Network adapters")} }
                Search { sorting, hint: t("Search the adapters") }
                button { class: "push", onclick: move |_| found.restart(), {t("Refresh")} }
            }
            match &*found.read() {
                None => rsx! { p { class: "muted", {t("Looking…")} } },
                Some(Err(error)) => rsx! { p { class: "note error", {t(error)} } },
                Some(Ok((list, can))) => rsx! {
                    table {
                        Heads { sorting, names: &["Adapter", "State", "Addresses", "Gateway", "Notes", ""] }
                        tbody {
                            for i in sorting.apply(list.clone(), |i| {
                                let addresses: Vec<_> = i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect();
                                let gateways: Vec<_> = i.gateways.iter().map(ToString::to_string).collect();
                                let notes = format!("{} {}", if i.default { t("default route") } else { String::new() }, i.notes.iter().map(t).collect::<Vec<_>>().join(" "));
                                vec![i.name.clone(), t(&i.state), addresses.join(" "), gateways.join(" "), notes, i.label.clone()]
                            }) {
                                tr { key: "{i.index}",
                                    td { class: "wrap",
                                        "{i.name}"
                                        if i.label != i.name { div { class: "muted", "{i.label}" } }
                                    }
                                    td { {t(&i.state)} }
                                    td { class: "mono", for n in i.networks.iter() { div { "{n.address}/{n.prefix}" } } }
                                    td { class: "mono", for g in i.gateways.iter() { div { "{g}" } } }
                                    td {
                                        if i.default { div { {t("default route")} } }
                                        for note in i.notes.iter() { div { {t(note)} } }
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
                                                {t("Scan this network")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for note in can.notes.iter() {
                        p { class: "muted", {t(format!("Note: {note}."))} }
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
    let words = WORDS.read();
    // The names of the topics stay the English ones inside the program, because the links use them.
    let shown = |title: &str| words.topic(title).map_or_else(|| in_sentence(title), |topic| topic.0.clone());
    let translated = words.topic(title).map(|topic| words.with_ports(&topic.1, text));
    let missing = translated.is_none() && !words.is_english();
    rsx! {
        div { class: "split guide",
            section { class: "panel topics",
                for (index, topic) in topics.iter().enumerate() {
                    button {
                        class: if chosen() == index { "current" },
                        onclick: move |_| chosen.set(index),
                        {shown(topic.0)}
                    }
                }
            }
            section { class: "panel",
                div { class: "row",
                    h2 { {shown(title)} }
                    if *title == PORT_PAGE {
                        a { class: "button primary push", href: PORT_REGISTRY, {t("Open the official list")} }
                    }
                    if *title == ABOUT_PAGE {
                        a { class: "button primary push", href: COMPANY_SITE, "www.hstone.com" }
                    }
                    if *title == SYN_PAGE {
                        a { class: "button primary push", href: net::NPCAP_SITE, {t("Get Npcap")} }
                    }
                    if *title == LANGUAGE_PAGE {
                        a { class: "button primary push", href: FEEDBACK, {t("Suggest better words")} }
                    }
                }
                if *title == ABOUT_PAGE {
                    p { "{DISPLAY_NAME} {VERSION}" }
                }
                if missing {
                    p { class: "muted", {t("This page is not translated yet, so here it is in English.")} }
                }
                pre { {translated.unwrap_or_else(|| text.clone()).trim_matches('\n').to_string()} }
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
    text.replace("Arp", "ARP")
        .replace("Syn", "SYN")
        .replace("Ipv6", "IPv6")
        .replace("Ai ", "AI ")
        .replace("Mac addresses", "MAC addresses")
        .replace("mac or apple", "Mac or Apple")
}
