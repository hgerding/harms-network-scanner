//! Preferences, and the port lists the person makes.

use dioxus::prelude::*;
use harms_network_scanner_core::backups::{self, Backup, Kind};
use harms_network_scanner_core::config::Config;
use harms_network_scanner_core::makers::{Makers, SOURCES, addresses};
use harms_network_scanner_core::ports::{LISTS, PortSet};
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{DISPLAY_NAME, DONATE, Error, Proto, TERMS, report, services};

use super::history::downloads;
use super::scan::{Check, Text};
use super::table::{Heads, use_sorting};
use super::{App, Services};
use crate::cli::{USE_PAGE, purpose};

#[component]
pub fn Page() -> Element {
    let app: App = use_context();
    let paths = use_context::<Services>().paths;
    let config = app.config.read();
    rsx! {
        section { class: "panel",
            h2 { "When the program opens" }
            Check {
                label: "Start with the defaults, not with the last setup",
                checked: config.start_fresh,
                onchange: move |on| {
                    app.update_config(|c| {
                        c.start_fresh = on;
                        Ok(())
                    });
                },
            }
            Check {
                label: "Show the box \"Before you scan\"",
                checked: !config.notice_dismissed,
                onchange: move |on: bool| {
                    app.update_config(|c| {
                        c.notice_dismissed = !on;
                        Ok(())
                    });
                },
            }
            p { class: "muted", "Without the first check mark, the Scan page opens the way you left it. Reset on the Scan page goes back to the defaults once." }
        }
        section { class: "panel",
            h2 { "Your router or firewall" }
            Check {
                label: "Leave out the gateway in new scans",
                checked: !config.include_gateway,
                onchange: move |on: bool| {
                    if app.update_config(|c| {
                        c.include_gateway = !on;
                        Ok(())
                    }) {
                        app.gateway_setting_changed();
                    }
                },
            }
            p { class: "muted", "Some firewalls block a computer that scans them, and then it loses the internet or the whole network. The gateway is filled in under \"Leave out\" on the Scan page, where you can empty the field to scan it once. Profiles keep what they were saved with." }
        }
        Adapters {}
        StartOver {}
        section { class: "panel",
            h2 { "Files" }
            p { "Settings, profiles and port lists: " span { class: "mono wrap", "{paths.config.display()}" } }
            p { "Saved scans: " span { class: "mono wrap", "{paths.database.display()}" } }
        }
        section { class: "panel",
            h2 { "About" }
            p { "{DISPLAY_NAME} " {env!("CARGO_PKG_VERSION")} }
            p { "Every feature is included for everyone. Nothing is locked behind a payment, and nothing ever will be. If the program saves you time and you would like to say thanks, donations are welcome, but you never have to." }
            if let Some(link) = DONATE {
                p { a { class: "button", href: link, "Donate" } }
            }
            p { class: "muted", "{TERMS}" }
            button { onclick: move |_| app.open_guide(USE_PAGE), "Responsible use" }
        }
        PortLists {}
    }
}

/// The list of who made which network adapter.
#[component]
fn Adapters() -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let mut makers = app.makers;
    let mut asking = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let now = |config: &Config| addresses(&config.maker_addresses).unwrap_or_default().join("\n");
    let mut typed = use_signal(|| now(&app.config.peek()));
    // Goes up when the field is filled in rather than typed in, which makes a new one.
    let mut filled = use_signal(|| 0u32);
    let used = addresses(&app.config.read().maker_addresses).unwrap_or_default();
    let wanted = addresses(&typed.read());
    let changed = wanted.as_ref().map_or(true, |wanted| *wanted != used);
    let save = move |_| {
        if app.update_config(|c| c.set_maker_addresses(&typed.peek())) {
            typed.set(now(&app.config.peek()));
            filled += 1;
        }
    };
    let default = move |_| {
        if app.update_config(|c| c.set_maker_addresses("")) {
            typed.set(SOURCES.join("\n"));
            filled += 1;
        }
    };
    let from = used.clone();
    let update = move |_| {
        let (folder, from) = (services.paths.data_folder().to_path_buf(), from.clone());
        async move {
            asking.set(false);
            busy.set(true);
            let today = chrono::Local::now().format("%Y-%m-%d").to_string();
            match blocking(move || Makers::update(&folder, &today, &from)).await {
                Ok(new) => makers.set(new),
                Err(error) => app.report(error),
            }
            busy.set(false);
        }
    };
    let (date, count) = (makers.read().date.clone(), makers.read().count());
    rsx! {
        section { class: "panel",
            h2 { "Makers of network adapters" }
            p { "The list from IEEE of {date}, with {count} blocks of MAC addresses. It names who made the adapter of each device." }
            div { class: "field",
                label { r#for: "maker-addresses", "Fetched from these addresses, one on each line" }
                for number in [filled()] {
                    textarea {
                        key: "{number}",
                        id: "maker-addresses",
                        rows: "5",
                        initial_value: "{typed.peek()}",
                        spellcheck: "false",
                        oninput: move |e| typed.set(e.value()),
                    }
                }
            }
            if let Err(error) = &wanted {
                p { class: "note error", "{error}" }
            }
            div { class: "row spaced",
                button { disabled: !changed || wanted.is_err(), onclick: save, "Save addresses" }
                button { disabled: !changed && used == SOURCES, onclick: default, "Back to the default addresses" }
            }
            p { class: "muted", "Change them only if IEEE moves its list. Any address with a file in the same form works." }
            if asking() {
                div { class: "ask",
                    p { "Fetch the newest list from the addresses above?" }
                    p { "The files from IEEE are about 5 MB together. The MAC addresses of your devices are not sent anywhere." }
                    div { class: "row",
                        button { class: "primary", onclick: update, "Fetch it" }
                        button { onclick: move |_| asking.set(false), "Cancel" }
                    }
                }
            } else {
                div { class: "row",
                    button { disabled: busy() || changed, title: if changed { "Save the addresses first" }, onclick: move |_| asking.set(true), if busy() { "Fetching…" } else { "Update list…" } }
                    button { onclick: move |_| app.open_guide("MAC ADDRESSES AND MAKERS"), "Open the guide" }
                }
            }
        }
    }
}

#[derive(Clone, PartialEq)]
enum Question {
    Settings,
    /// With what would be lost.
    Scans(String),
    Restore(Backup),
    Delete(Backup),
}

#[component]
fn StartOver() -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let mut asking = use_signal(|| None::<Question>);
    let mut told = use_signal(|| None::<String>);
    let sorting = use_sorting();
    let ask_scans = {
        let store = services.store.clone();
        move |_| match store.counts() {
            Ok(counts) => {
                told.set(None);
                asking.set(Some(Question::Scans(report::erased(counts))));
            }
            Err(error) => app.report(error),
        }
    };
    let clear = {
        let path = services.paths.config.clone();
        move |_| {
            asking.set(None);
            match Config::clear(&path) {
                Ok(copy) => {
                    app.start_anew(Config::default());
                    let copy = copy.map_or(String::new(), |c| {
                        format!(" The old settings are in {}, and you can restore them below.", c.display())
                    });
                    told.set(Some(format!("The settings are cleared.{copy}")));
                }
                Err(error) => app.report(error),
            }
        }
    };
    let erase = {
        let (store, database) = (services.store.clone(), services.paths.database.clone());
        move |_| {
            let (store, backup) = (store.clone(), backups::new_name(&database));
            async move {
                asking.set(None);
                let place = backup.clone();
                match blocking(move || store.erase_all(&place)).await {
                    Ok(()) => {
                        app.forget_scans();
                        told.set(Some(format!(
                            "All saved scans are erased. The backup is {}. You can restore it below, or delete it too if nobody may see these scans again.",
                            backup.display()
                        )));
                    }
                    Err(error) => app.report(error),
                }
            }
        }
    };
    let restore = {
        let (store, paths) = (services.store.clone(), services.paths.clone());
        move |backup: Backup| {
            let (store, paths) = (store.clone(), paths.clone());
            async move {
                asking.set(None);
                let (kind, config) = (backup.kind, paths.config.clone());
                let done = blocking(move || match kind {
                    Kind::Scans => store.restore(&backup.path, &backups::new_name(&paths.database)),
                    Kind::Settings => Config::restore(&paths.config, &backup.path).map(drop),
                });
                // Scans have nothing to do with the settings file, whatever state it is in.
                let shown = done.await.and_then(|()| match kind {
                    Kind::Scans => {
                        app.forget_scans();
                        Ok(())
                    }
                    Kind::Settings => Config::load(&config).map(|settings| app.start_anew(settings)),
                });
                match shown {
                    Ok(()) => told.set(Some(format!("Your {} are restored.", kind.title()))),
                    Err(error) => app.report(error),
                }
            }
        }
    };
    let mut delete = move |backup: Backup| {
        asking.set(None);
        match backup.delete() {
            Ok(()) => told.set(Some(format!("Deleted {}.", backup.name()))),
            Err(error) => app.report(error),
        }
    };
    // Read again after every answer, because each one may add or remove a file.
    told.read();
    let found = backups::list(&services.paths).unwrap_or_default();
    let lost = app.config.read().contents();
    let cancel = move |_: MouseEvent| asking.set(None);
    rsx! {
        section { class: "panel",
            h2 { "Start over" }
            p { class: "muted", "Both ask first and make a backup, which you can restore or delete here." }
            div { class: "row",
                button {
                    onclick: move |_| {
                        told.set(None);
                        asking.set(Some(Question::Settings));
                    },
                    "Clear settings…"
                }
                button { onclick: ask_scans, "Erase all scans…" }
            }
            if let Some(text) = told() {
                p { class: "wrap spaced", "{text}" }
            }
            if !found.is_empty() {
                h3 { "Backups" }
                table {
                    Heads { sorting, names: &["Made", "Holds", "Size", "File", ""] }
                    tbody {
                        for backup in sorting.apply(found, |b| vec![made(b), b.kind.title().into(), b.bytes.to_string(), b.path.display().to_string()]) {
                            tr { key: "{backup.path.display()}",
                                td { {made(&backup)} }
                                td { {backup.kind.title()} }
                                td { {backup.size()} }
                                td { class: "wrap", "{backup.path.display()}" }
                                td {
                                    div { class: "row",
                                        button { onclick: { let backup = backup.clone(); move |_| asking.set(Some(Question::Restore(backup.clone()))) }, "Restore…" }
                                        button { class: "danger", onclick: move |_| asking.set(Some(Question::Delete(backup.clone()))), "Delete…" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(question) = asking() {
            div { class: "veil",
                div {
                    class: "dialog",
                    role: "alertdialog",
                    aria_modal: "true",
                    onkeydown: move |e| if e.key() == Key::Escape { asking.set(None) },
                    match question {
                        Question::Settings => rsx! {
                            h2 { "Clear all settings?" }
                            p { "This removes {lost}. The program will look the way it did the first time you opened it. Schedules stop working, because they need their profiles." }
                            p { "Your saved scans stay. If you are not sure, keep everything." }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, "No, keep everything" }
                                button { class: "danger", onclick: clear, "Yes, clear the settings" }
                            }
                        },
                        Question::Scans(lost) => rsx! {
                            h2 { "Erase all saved scans?" }
                            p { "This erases {lost}, for every network and every client. You will not see them in this program any more, and there will be nothing to compare new scans with." }
                            p { "Your profiles, port lists and settings stay. A backup is saved first. If you are not sure, keep everything." }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, "No, keep everything" }
                                button { class: "danger", onclick: erase, "Yes, erase them all" }
                            }
                        },
                        Question::Restore(backup) => rsx! {
                            h2 { "Restore this backup?" }
                            p { "All your {backup.kind.title()} go back to how they were in {backup.name()}. The {backup.kind.title()} that you have now are replaced, and saved as another backup first." }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, "No, change nothing" }
                                button { class: "danger", onclick: move |_| restore(backup.clone()), "Yes, restore it" }
                            }
                        },
                        Question::Delete(backup) => rsx! {
                            h2 { "Delete this backup for good?" }
                            p { class: "wrap", "{backup.path.display()}" }
                            p { "It holds {backup.kind.title()}. Nobody can bring it back after this, and no other copy is made. What you see in the program now stays." }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, "No, keep it" }
                                button { class: "danger", onclick: move |_| delete(backup.clone()), "Yes, delete it" }
                            }
                        },
                    }
                }
            }
        }
    }
}

fn made(backup: &Backup) -> String {
    super::history::local(backup.made.into())
}

/// So that Enter picks the safe answer.
async fn focus(button: Event<MountedData>) {
    let _ = button.set_focus(true).await;
}

#[component]
fn PortLists() -> Element {
    let app: App = use_context();
    let mut name = use_signal(String::new);
    let mut tcp = use_signal(String::new);
    let mut udp = use_signal(String::new);
    // Goes up when the fields are filled in rather than typed in, which makes new ones.
    let mut filled = use_signal(|| 0u32);
    let mut told = use_signal(|| None::<String>);
    let mut waiting = use_signal(|| None::<(String, Vec<String>)>);
    let mut fill = move |list: (&str, &str, &str)| {
        name.set(list.0.into());
        tcp.set(list.1.into());
        udp.set(list.2.into());
        told.set(None);
        filled += 1;
    };
    let config = app.config.read();
    let own = config.port_lists.clone();
    let exists = own.contains_key(name.read().trim());
    let wrong = PortSet::parse(&tcp.read(), Proto::Tcp).err().or_else(|| PortSet::parse(&udp.read(), Proto::Udp).err());
    let nothing = tcp.read().trim().is_empty() && udp.read().trim().is_empty();
    let export = move |_| {
        let done = downloads().and_then(|folder| {
            let path = folder.join("my-port-lists.json");
            std::fs::write(&path, app.config.read().exported_lists()?)?;
            Ok::<_, Error>(path)
        });
        match done {
            Ok(path) => told.set(Some(format!("Saved to {}", path.display()))),
            Err(error) => app.report(error),
        }
    };
    let mut import = move |text: &str| {
        let mut names = Vec::new();
        if app.update_config(|c| c.import_lists(text).map(|found| names = found)) {
            told.set(Some(format!("Added {}.", names.join(", "))));
        }
        waiting.set(None);
    };
    rsx! {
        section { id: "port-lists", class: "panel table",
            h2 { "My port lists" }
            p { class: "muted", "A list works for both TCP and UDP. Your lists come first under \"Ports to look for\" on the Scan page. The {LISTS.len()} lists that come with the program stay as they are." }
            if own.is_empty() {
                p { "No lists of your own yet. Make one below." }
            } else {
                table {
                    thead { tr { th { "Name" } th { "Ports" } th { "Other ports for UDP" } th { "" } } }
                    tbody {
                        for (list, ports) in own.clone() {
                            tr { key: "{list}",
                                td { "{list}" }
                                td { class: "mono wrap", {shown(&ports.tcp)} }
                                td { class: "mono wrap", {shown(&ports.udp)} }
                                td {
                                    div { class: "row",
                                        button { onclick: { let list = list.clone(); move |_| fill((&list, typed(&ports.tcp), typed(&ports.udp))) }, "Change" }
                                        button { class: "danger", onclick: move |_| { app.update_config(|c| c.remove_port_list(&list)); }, "Remove" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "row spaced",
                button { disabled: own.is_empty(), onclick: export, "Export to a file" }
                label { class: "file", "Import from a file: "
                    input {
                        r#type: "file",
                        accept: ".json",
                        onchange: move |e| async move {
                            let Some(file) = e.files().into_iter().next() else { return };
                            let text = match file.read_string().await {
                                Ok(text) => text,
                                Err(error) => return app.report(error),
                            };
                            let mut copy = app.config.peek().clone();
                            match copy.import_lists(&text) {
                                Ok(names) => {
                                    let known: Vec<_> = names.into_iter().filter(|n| app.config.peek().port_lists.contains_key(n)).collect();
                                    if known.is_empty() { import(&text) } else { waiting.set(Some((text, known))) }
                                }
                                Err(error) => app.report(error),
                            }
                        },
                    }
                }
            }
            if let Some((text, known)) = waiting() {
                div { class: "ask",
                    p { "You already have {known.join(\", \")}. Replace with the lists from the file?" }
                    div { class: "row",
                        button { class: "danger", onclick: move |_| import(&text), "Replace" }
                        button { onclick: move |_| waiting.set(None), "Cancel" }
                    }
                }
            }
            if let Some(text) = told() {
                p { class: "wrap", "{text}" }
            }
        }
        section { class: "panel",
            h2 { if exists { "Change a list" } else { "New list" } }
            for number in [filled()] {
                div { key: "{number}",
                    Text { label: "Name", value: name.peek().clone(), hint: "Such as: door cameras", oninput: move |v| name.set(v) }
                    div { class: "pair",
                        Text { label: "Ports", value: tcp.peek().clone(), hint: "80,554,8000-8010", oninput: move |v| tcp.set(v) }
                        Text { label: "Other ports for UDP (optional)", value: udp.peek().clone(), hint: "the same", oninput: move |v| udp.set(v) }
                    }
                }
            }
            div { class: "row",
                button {
                    class: "primary",
                    disabled: name.read().trim().is_empty() || nothing || wrong.is_some(),
                    onclick: move |_| {
                        let wanted = name().trim().to_string();
                        if app.update_config(|c| c.set_port_list(&wanted, &tcp(), &udp())) {
                            told.set(Some(format!("Saved \"{wanted}\".")));
                        }
                    },
                    if exists { "Save changes" } else { "Save list" }
                }
                button { onclick: move |_| fill(("", "", "")), "Empty the fields" }
                select {
                    aria_label: "Start from a list that comes with the program",
                    onchange: move |e| if let Some(list) = LISTS.iter().find(|l| l.word == e.value()) {
                        // As numbers, so that single ports can be taken out.
                        let ports = |text, proto| PortSet::parse(text, proto).unwrap_or_default().to_string();
                        let kept = name();
                        let (tcp, udp) = (ports(list.ports(Proto::Tcp), Proto::Tcp), ports(list.ports(Proto::Udp), Proto::Udp));
                        fill((&kept, &tcp, if tcp == udp { "" } else { &udp }));
                    },
                    option { value: "", selected: true, "Start from a ready-made list…" }
                    for list in LISTS.iter().filter(|l| l.word != "none") {
                        option { value: "{list.word}", "{list.title}" }
                    }
                }
            }
            if let Some(error) = &wrong {
                p { class: "note error spaced", "{error}" }
            }
            p { class: "muted spaced", "Click a port to add it to the list, or to take it out again. Point at one to see what it is for. You can also type any other number in the fields." }
            Pick { title: "TCP services", proto: Proto::Tcp, ports: tcp(), onchange: move |text| { tcp.set(text); filled += 1; } }
            Pick { title: "UDP services, for \"Other ports for UDP\"", proto: Proto::Udp, ports: udp(), onchange: move |text| { udp.set(text); filled += 1; } }
        }
    }
}

/// A field for ports, where nothing means the same ports as the other one.
fn typed(ports: &str) -> &str {
    if ports == "none" { "" } else { ports }
}

fn shown(ports: &str) -> &str {
    if ports == "none" { "the same" } else { ports }
}

/// Every port the program knows a name for, to switch on and off.
#[component]
fn Pick(title: String, proto: Proto, ports: String, onchange: EventHandler<String>) -> Element {
    // While a field holds a mistake there is nothing sensible to add to.
    let set = PortSet::parse(&ports, proto).ok();
    let mut known: Vec<u16> = services::common(proto).collect();
    known.sort_unstable();
    let known = known.into_iter().map(|port| {
        let chosen = set.as_ref().is_some_and(|s| s.iter().any(|p| p == port));
        (port, services::name(proto, port).unwrap_or_default(), chosen)
    });
    rsx! {
        h3 { "{title}" }
        div { class: "picks",
            for (port, service, chosen) in known {
                button {
                    key: "{port}",
                    class: if chosen { "small chosen" } else { "small" },
                    aria_pressed: "{chosen}",
                    title: purpose(proto, port),
                    disabled: set.is_none(),
                    onclick: {
                        let set = set.clone();
                        move |_| if let Some(set) = &set { onchange.call(set.flip(port).to_string()) }
                    },
                    b { "{port}" }
                    " {service}"
                }
            }
        }
    }
}
