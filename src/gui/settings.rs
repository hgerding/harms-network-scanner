//! Preferences, and the port lists the person makes.

use dioxus::prelude::*;
use harms_network_scanner_core::backups::{self, Backup, Kind};
use harms_network_scanner_core::config::Config;
use harms_network_scanner_core::makers::{Makers, SOURCES, addresses};
use harms_network_scanner_core::ports::{LISTS, PortSet};
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{AUTHOR, COMPANY, DISPLAY_NAME, DONATE, Error, Proto, TERMS, report, services};

use super::history::downloads;
use super::language::{self, FEEDBACK, LANGUAGE_PAGE, t};
use super::scan::{Check, Text};
use super::table::{Heads, use_sorting};
use super::{App, Services};
use crate::cli::{ABOUT_PAGE, USE_PAGE, purpose};

#[component]
pub fn Page() -> Element {
    let app: App = use_context();
    let paths = use_context::<Services>().paths;
    let config = app.config.read();
    rsx! {
        section { class: "panel",
            h2 { {t("When the program opens")} }
            Check {
                label: t("Start with the defaults, not with the last setup"),
                checked: config.start_fresh,
                onchange: move |on| {
                    app.update_config(|c| {
                        c.start_fresh = on;
                        Ok(())
                    });
                },
            }
            Check {
                label: t("Show the box \"Before you scan\""),
                checked: !config.notice_dismissed,
                onchange: move |on: bool| {
                    app.update_config(|c| {
                        c.notice_dismissed = !on;
                        Ok(())
                    });
                },
            }
            p { class: "muted", {t("Without the first check mark, the Scan page opens the way you left it. Reset on the Scan page goes back to the defaults once.")} }
        }
        section { class: "panel",
            h2 { {t("Your router or firewall")} }
            Check {
                label: t("Leave out the gateway in new scans"),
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
            p { class: "muted", {t("Some firewalls block a computer that scans them, and then it loses the internet or the whole network. The gateway is filled in under \"Leave out\" on the Scan page, where you can empty the field to scan it once. Profiles keep what they were saved with.")} }
        }
        OwnAddresses {}
        Languages {}
        Adapters {}
        super::ai::Connector {}
        PortLists {}
        StartOver {}
        section { class: "panel",
            h2 { {t("Files")} }
            p { {t("Settings, profiles and port lists")} ": " span { class: "mono wrap", "{paths.config.display()}" } }
            p { {t("Saved scans")} ": " span { class: "mono wrap", "{paths.database.display()}" } }
        }
        section { class: "panel",
            h2 { {t("About")} }
            p { "{DISPLAY_NAME} " {env!("CARGO_PKG_VERSION")} }
            p { "{AUTHOR}, {COMPANY}" }
            if let Some(link) = DONATE {
                p { a { class: "button", href: link, {t("Donate")} } }
            }
            p { class: "muted", {t(TERMS)} }
            div { class: "row",
                button { onclick: move |_| app.open_guide(ABOUT_PAGE), {t("About this program")} }
                button { onclick: move |_| app.open_guide(USE_PAGE), {t("Responsible use")} }
            }
        }
    }
}

/// The web addresses that the person chose for ports.
#[component]
fn OwnAddresses() -> Element {
    let app: App = use_context();
    let mut port = use_signal(String::new);
    let mut address = use_signal(|| "https://{address}:{port}/".to_string());
    // Goes up when the fields are filled in rather than typed in, which makes new ones.
    let mut filled = use_signal(|| 0u32);
    let mut fill = move |new: (&str, &str)| {
        port.set(new.0.into());
        address.set(new.1.into());
        filled += 1;
    };
    let mut own: Vec<(u16, String)> =
        app.config.read().own_addresses.iter().filter_map(|(p, a)| Some((p.parse().ok()?, a.clone()))).collect();
    own.sort();
    rsx! {
        section { class: "panel",
            h2 { {t("Own addresses for ports")} }
            p { {t("A click on a port opens what usually belongs to it. For any port you can have your own web address first, such as the page of a program that you use there.")} }
            if !own.is_empty() {
                table {
                    thead { tr { th { {t("Port")} } th { {t("Address")} } th { "" } } }
                    tbody {
                        for (number, text) in own {
                            tr { key: "{number}",
                                td { "{number}" }
                                td { class: "mono wrap", "{text}" }
                                td {
                                    div { class: "row",
                                        button { onclick: move |_| fill((&number.to_string(), &text)), {t("Change")} }
                                        button { class: "danger", onclick: move |_| { app.update_config(|c| c.remove_own_address(number)); }, {t("Remove")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for time in [filled()] {
                div { key: "{time}", class: "pair spaced",
                    Text { label: t("Port"), value: port.peek().clone(), hint: "8006", oninput: move |v| port.set(v) }
                    Text { label: t("Address"), value: address.peek().clone(), oninput: move |v| address.set(v) }
                }
            }
            div { class: "row",
                button {
                    disabled: port.read().trim().is_empty(),
                    onclick: move |_| if app.update_config(|c| c.set_own_address(&port.peek(), &address.peek())) {
                        fill(("", "https://{address}:{port}/"));
                    },
                    {t("Save")}
                }
            }
            p { class: "muted spaced", {t(super::device::OWN_ADDRESS_HELP)} }
        }
    }
}

/// How to add a language, or to better the words of one.
#[component]
fn Languages() -> Element {
    let app: App = use_context();
    let folder = language::folder(use_context::<Services>().paths.data_folder());
    let mut told = use_signal(|| None::<String>);
    let mut checked = use_signal(|| false);
    let shown = folder.display().to_string();
    // Reading the menu's list makes this look again together with it.
    let files = if app.languages.read().is_empty() { Vec::new() } else { language::examine(&folder) };
    let save = {
        let folder = folder.clone();
        move |_| match language::save_templates(&folder) {
            Ok(()) => told.set(Some(format!("Saved to {}", folder.display()))),
            Err(error) => app.report(error),
        }
    };
    let open = move |_| {
        let opened = super::device::show_folder(&folder);
        told.set(opened.is_err().then(|| "The folder could not be opened from here. Its name is above.".into()));
    };
    rsx! {
        section { class: "panel",
            h2 { {t("Languages")} }
            p { {t("Choose the language at the top right. Would you like to add one, or better words? Two text files are all it takes, and you do not have to be a programmer.")} }
            p { {t("The guide shows every step, with Spanish as the example. Your own files belong in this folder:")} " " span { class: "mono wrap", "{shown}" } }
            p { class: "muted", {t("A text that is missing or broken shows in English, and one that is too long for its place is cut off.")} }
            div { class: "row",
                button { onclick: save, {t("Save the templates")} }
                button { onclick: open, {t("Open the folder")} }
                button {
                    onclick: move |_| {
                        app.read_languages();
                        checked.set(true);
                    },
                    {t("Check languages")}
                }
                button { onclick: move |_| app.open_guide(LANGUAGE_PAGE), {t("Open the guide")} }
                a { class: "button", href: FEEDBACK, {t("Suggest better words")} }
            }
            if let Some(text) = told() {
                p { class: "wrap spaced", {t(text)} }
            }
            if checked() && files.is_empty() {
                p { class: "spaced", {t("There are no language files of your own in this folder.")} }
            }
            for file in files {
                if file.wrong.is_empty() {
                    p { class: "wrap spaced", b { "{file.name}: " } {t(file.done.as_deref().unwrap_or_default())} " " {t(file.verdict())} }
                } else {
                    details { key: "{file.name}",
                        summary { b { "{file.name}: " } {t(file.done.as_deref().unwrap_or_default())} " " {t(file.verdict())} }
                        for line in file.wrong {
                            p { class: "note", {t(line)} }
                        }
                    }
                }
            }
        }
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
            h2 { {t("Makers of network adapters")} }
            p { {t(format!("The list from IEEE of {date}, with {count} blocks of MAC addresses. It names who made the adapter of each device."))} }
            div { class: "field",
                label { r#for: "maker-addresses", {t("Fetched from these addresses, one on each line")} }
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
                p { class: "note error", {t(error.to_string())} }
            }
            div { class: "row spaced",
                button { disabled: !changed || wanted.is_err(), onclick: save, {t("Save addresses")} }
                button { disabled: !changed && used == SOURCES, onclick: default, {t("Back to the default addresses")} }
            }
            p { class: "muted", {t("Change them only if IEEE moves its list. Any address with a file in the same form works.")} }
            if asking() {
                div { class: "ask",
                    p { {t("Fetch the newest list from the addresses above?")} }
                    p { {t("The files from IEEE are about 5 MB together. The MAC addresses of your devices are not sent anywhere.")} }
                    div { class: "row",
                        button { class: "primary", onclick: update, {t("Fetch it")} }
                        button { onclick: move |_| asking.set(false), {t("Cancel")} }
                    }
                }
            } else {
                div { class: "row",
                    button { disabled: busy() || changed, title: if changed { t("Save the addresses first") }, onclick: move |_| asking.set(true), if busy() { {t("Fetching…")} } else { {t("Update list…")} } }
                    button { onclick: move |_| app.open_guide("MAC ADDRESSES AND MAKERS"), {t("Open the guide")} }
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
            h2 { {t("Start over")} }
            p { class: "muted", {t("Both ask first and make a backup, which you can restore or delete here.")} }
            div { class: "row",
                button {
                    onclick: move |_| {
                        told.set(None);
                        asking.set(Some(Question::Settings));
                    },
                    {t("Clear settings…")}
                }
                button { onclick: ask_scans, {t("Erase all scans…")} }
            }
            if let Some(text) = told() {
                p { class: "wrap spaced", {t(text)} }
            }
            if !found.is_empty() {
                h3 { {t("Backups")} }
                table {
                    Heads { sorting, names: &["Made", "Holds", "Size", "File", ""] }
                    tbody {
                        for backup in sorting.apply(found, |b| vec![made(b), t(b.kind.title()), b.bytes.to_string(), b.path.display().to_string()]) {
                            tr { key: "{backup.path.display()}",
                                td { {made(&backup)} }
                                td { {t(backup.kind.title())} }
                                td { {backup.size()} }
                                td { class: "wrap", "{backup.path.display()}" }
                                td {
                                    div { class: "row",
                                        button { onclick: { let backup = backup.clone(); move |_| asking.set(Some(Question::Restore(backup.clone()))) }, {t("Restore…")} }
                                        button { class: "danger", onclick: move |_| asking.set(Some(Question::Delete(backup.clone()))), {t("Delete…")} }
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
                            h2 { {t("Clear all settings?")} }
                            p { {t(format!("This removes {lost}. The program will look the way it did the first time you opened it. Schedules stop working, because they need their profiles."))} }
                            p { {t("Your saved scans stay. If you are not sure, keep everything.")} }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, {t("No, keep everything")} }
                                button { class: "danger", onclick: clear, {t("Yes, clear the settings")} }
                            }
                        },
                        Question::Scans(lost) => rsx! {
                            h2 { {t("Erase all saved scans?")} }
                            p { {t(format!("This erases {lost}, for every network. You will not see them in this program any more, and there will be nothing to compare new scans with. The scans of clients stay."))} }
                            p { {t("Your profiles, port lists and settings stay. A backup is saved first. If you are not sure, keep everything.")} }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, {t("No, keep everything")} }
                                button { class: "danger", onclick: erase, {t("Yes, erase them all")} }
                            }
                        },
                        Question::Restore(backup) => rsx! {
                            h2 { {t("Restore this backup?")} }
                            p { {t(format!("All your {0} go back to how they were in {1}. The {0} that you have now are replaced, and saved as another backup first.", backup.kind.title(), backup.name()))} }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, {t("No, change nothing")} }
                                button { class: "danger", onclick: move |_| restore(backup.clone()), {t("Yes, restore it")} }
                            }
                        },
                        Question::Delete(backup) => rsx! {
                            h2 { {t("Delete this backup for good?")} }
                            p { class: "wrap", "{backup.path.display()}" }
                            p { {t(format!("It holds {}. Nobody can bring it back after this, and no other copy is made. What you see in the program now stays.", backup.kind.title()))} }
                            div { class: "row",
                                button { class: "primary", onmounted: focus, onclick: cancel, {t("No, keep it")} }
                                button { class: "danger", onclick: move |_| delete(backup.clone()), {t("Yes, delete it")} }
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
            h2 { {t("My port lists")} }
            p { class: "muted", {t(format!("A list works for both TCP and UDP. Your lists come first under \"Ports to look for\" on the Scan page. The {} lists that come with the program stay as they are.", LISTS.len()))} }
            if own.is_empty() {
                p { {t("No lists of your own yet. Make one below.")} }
            } else {
                table {
                    thead { tr { th { {t("Name")} } th { {t("Ports")} } th { {t("Other ports for UDP")} } th { "" } } }
                    tbody {
                        for (list, ports) in own.clone() {
                            tr { key: "{list}",
                                td { "{list}" }
                                td { class: "mono wrap", {shown(&ports.tcp)} }
                                td { class: "mono wrap", {shown(&ports.udp)} }
                                td {
                                    div { class: "row",
                                        button { onclick: { let list = list.clone(); move |_| fill((&list, typed(&ports.tcp), typed(&ports.udp))) }, {t("Change")} }
                                        button { class: "danger", onclick: move |_| { app.update_config(|c| c.remove_port_list(&list)); }, {t("Remove")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "row spaced",
                button { disabled: own.is_empty(), onclick: export, {t("Export to a file")} }
                label { class: "file", {t("Import from a file")} ": "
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
                    p { {t(format!("You already have {}. Replace with the lists from the file?", known.join(", ")))} }
                    div { class: "row",
                        button { class: "danger", onclick: move |_| import(&text), {t("Replace")} }
                        button { onclick: move |_| waiting.set(None), {t("Cancel")} }
                    }
                }
            }
            if let Some(text) = told() {
                p { class: "wrap", {t(text)} }
            }
        }
        section { class: "panel",
            h2 { if exists { {t("Change a list")} } else { {t("New list")} } }
            for number in [filled()] {
                div { key: "{number}",
                    Text { label: t("Name"), value: name.peek().clone(), hint: t("Such as: door cameras"), oninput: move |v| name.set(v) }
                    div { class: "pair",
                        Text { label: t("Ports"), value: tcp.peek().clone(), hint: "80,554,8000-8010", oninput: move |v| tcp.set(v) }
                        Text { label: t("Other ports for UDP (optional)"), value: udp.peek().clone(), hint: t("the same"), oninput: move |v| udp.set(v) }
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
                    if exists { {t("Save changes")} } else { {t("Save list")} }
                }
                button { onclick: move |_| fill(("", "", "")), {t("Empty the fields")} }
                select {
                    aria_label: t("Start from a list that comes with the program"),
                    onchange: move |e| if let Some(list) = LISTS.iter().find(|l| l.word == e.value()) {
                        // As numbers, so that single ports can be taken out.
                        let ports = |text, proto| PortSet::parse(text, proto).unwrap_or_default().to_string();
                        let kept = name();
                        let (tcp, udp) = (ports(list.ports(Proto::Tcp), Proto::Tcp), ports(list.ports(Proto::Udp), Proto::Udp));
                        fill((&kept, &tcp, if tcp == udp { "" } else { &udp }));
                    },
                    option { value: "", selected: true, {t("Start from a ready-made list…")} }
                    for list in LISTS.iter().filter(|l| l.word != "none") {
                        option { value: "{list.word}", {t(list.title)} }
                    }
                }
            }
            if let Some(error) = &wrong {
                p { class: "note error spaced", {t(error.to_string())} }
            }
            p { class: "muted spaced", {t("Click a port to add it to the list, or to take it out again. Point at one to see what it is for. You can also type any other number in the fields.")} }
            Pick { title: t("TCP services"), proto: Proto::Tcp, ports: tcp(), onchange: move |text| { tcp.set(text); filled += 1; } }
            Pick { title: t("UDP services, for \"Other ports for UDP\""), proto: Proto::Udp, ports: udp(), onchange: move |text| { udp.set(text); filled += 1; } }
        }
    }
}

/// A field for ports, where nothing means the same ports as the other one.
fn typed(ports: &str) -> &str {
    if ports == "none" { "" } else { ports }
}

fn shown(ports: &str) -> String {
    if ports == "none" { t("the same") } else { ports.to_string() }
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
                    title: purpose(proto, port).map(t),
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
