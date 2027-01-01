//! Scans that somebody else sent, each under the name of a client and apart from the person's own.

use std::sync::Arc;

use dioxus::prelude::*;
use harms_network_scanner_core::backups;
use harms_network_scanner_core::history::{History, MOST_NOTE};
use harms_network_scanner_core::locked::MOST_PASSWORD;
use harms_network_scanner_core::report;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::store::Client;

use super::history::{Scans, local};
use super::language::t;
use super::table::{Heads, Search, use_sorting};
use super::{App, Services};

/// More rows would make the page slow, and nobody reads through so many. The search looks at all of them.
const MOST_ROWS: usize = 200;
/// Files of one client, of which each can have a note.
const MOST_FILES: usize = 100;
/// Names that are offered while typing one.
const MOST_NAMES: usize = 20;
/// The page of the guide about this.
const PAGE: &str = "SCANS OF CLIENTS";

#[component]
pub fn Page() -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let clients = use_resource(move || {
        (app.revision)();
        let store = store.clone();
        async move { blocking(move || store.clients()).await.map_err(|e| e.to_string()) }
    });
    let (mut open, mut viewing) = (app.client, app.client_viewing);
    let list = match &*clients.read() {
        None => return rsx! { p { class: "muted", {t("Loading…")} } },
        Some(Err(error)) => return rsx! { p { class: "note error", {t(error)} } },
        Some(Ok(list)) => list.clone(),
    };
    if let Some(client) = list.iter().find(|client| Some(client.id) == open()) {
        return rsx! {
            if viewing.read().is_none() {
                p { button { onclick: move |_| open.set(None), {t("← All clients")} } }
                Received { client: client.id }
            }
            for client in [client.clone()] {
                Scans { key: "{client.id}", viewing, client: Some(client) }
            }
        };
    }
    rsx! {
        Import { clients: list.clone() }
        if !list.is_empty() {
            List { clients: list, onopen: move |id| {
                viewing.set(None);
                open.set(Some(id));
            } }
        }
    }
}

/// A file that was read and waits for the name of the client.
#[derive(Clone)]
pub struct Waiting {
    pub file: String,
    pub content: Content,
}

#[derive(Clone)]
pub enum Content {
    History(Arc<History>),
    /// It has a password, which nobody has typed yet.
    Locked(Arc<Vec<u8>>),
}

#[component]
fn Import(clients: Vec<Client>) -> Element {
    let app: App = use_context();
    let waiting = app.waiting;
    let mut told = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    // Another number empties the field for the file, so that the same file can be chosen again.
    let round = (app.received)() * 2 + u64::from(waiting.read().is_some());
    rsx! {
        section { class: "panel",
            div { class: "row",
                h2 { {t("Import scans of a client")} }
                button { class: "push", onclick: move |_| app.open_guide(PAGE), {t("Open the guide")} }
            }
            if let Some(Waiting { file, content }) = waiting() {
                for number in [round] {
                    match content.clone() {
                        Content::History(_) => rsx! {
                            Ask { key: "{number}", file: file.clone(), clients: clients.clone(), ondone: move |text| told.set(Some(text)) }
                        },
                        Content::Locked(bytes) => rsx! {
                            Password { key: "{number}", file: file.clone(), bytes }
                        },
                    }
                }
            } else {
                p { {t("Drag the file you received onto this window, or choose it here.")} }
                p { class: "muted", {t("Your client opens this program, chooses \"Send scans…\" in History and sends you the file. Scans you import stay here, apart from your own.")} }
                for number in [round] {
                    label { key: "{number}", class: "file", {t("File")} ": "
                        input {
                            r#type: "file",
                            accept: ".zip,.json",
                            disabled: busy(),
                            onchange: move |e| async move {
                                told.set(None);
                                let Some(file) = e.files().into_iter().next() else { return };
                                busy.set(true);
                                app.receive(file).await;
                                busy.set(false);
                            },
                        }
                    }
                }
                if let Some(text) = told() {
                    p { class: "wrap spaced", role: "status", {t(text)} }
                }
            }
        }
    }
}

/// Asks for the password of a file, until it is right.
#[component]
fn Password(file: String, bytes: Arc<Vec<u8>>) -> Element {
    let app: App = use_context();
    let mut waiting = app.waiting;
    let mut password = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut wrong = use_signal(|| None::<String>);
    let name = file.clone();
    let open = move || {
        let (bytes, file) = (bytes.clone(), name.clone());
        async move {
            busy.set(true);
            wrong.set(None);
            let typed = password();
            match blocking(move || History::read(&bytes, Some(&typed))).await {
                Ok(history) => waiting.set(Some(Waiting { file, content: Content::History(Arc::new(history)) })),
                Err(error) => wrong.set(Some(error.to_string())),
            }
            busy.set(false);
        }
    };
    rsx! {
        form {
            onsubmit: move |e| { e.prevent_default(); open() },
            p { class: "wrap", b { "{file}" } ": " {t("this file has a password; ask the sender for it")} }
            label { class: "field",
                span { {t("Password")} }
                input {
                    id: "file-password",
                    autocomplete: "off",
                    spellcheck: "false",
                    autocapitalize: "off",
                    maxlength: MOST_PASSWORD as i64,
                    oninput: move |e| password.set(e.value()),
                    onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                }
            }
            if let Some(error) = wrong() {
                p { class: "note error", role: "alert", {t(error)} }
            }
            div { class: "row",
                button { class: "primary", r#type: "submit", disabled: busy() || password.read().trim().is_empty(), {t("Open")} }
                button { r#type: "button", onclick: move |_| waiting.set(None), {t("Cancel")} }
            }
        }
    }
}

/// Whose scans the file has, and why they came.
#[component]
fn Ask(file: String, clients: Vec<Client>, ondone: EventHandler<String>) -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let mut waiting = app.waiting;
    let history = use_hook(|| match waiting.peek().as_ref().map(|file| &file.content) {
        Some(Content::History(history)) => Some(history.clone()),
        _ => None,
    });
    let mut name =
        use_signal(|| history.as_ref().map_or(String::new(), |history| history.suggested_name().to_string()));
    let mut note = use_signal(|| history.as_ref().map_or(String::new(), |history| history.note().to_string()));
    let mut busy = use_signal(|| false);
    let Some(history) = history else { return rsx! {} };
    let wanted = name.read().trim().to_lowercase();
    let known = clients.iter().find(|client| client.name.to_lowercase() == wanted).map(|client| client.name.clone());
    let other = known.as_ref().map(|known| free_name(known, &clients));
    let (count, when) = (report::scans(history.scans().len()), period(&history));
    let (sender, skipped) = (history.sender().to_string(), history.skipped());
    let save = move |name: String, add: bool| {
        let (store, history, note) = (store.clone(), history.clone(), note());
        async move {
            busy.set(true);
            match blocking(move || store.import(&name, add, &note, &history)).await {
                Ok(done) => {
                    let (new, client) = (report::scans(done.added), &done.client.name);
                    ondone.call(match done.known {
                        0 => format!("Added {new} under {client}."),
                        known => format!(
                            "Added {new} under {client}. {} in the file were there already.",
                            report::scans(known)
                        ),
                    });
                    waiting.set(None);
                    app.changed();
                }
                Err(error) => app.report(error),
            }
            busy.set(false);
        }
    };
    rsx! {
        p { class: "wrap", b { "{file}" } ": " {t(count)} ", {when}" }
        if skipped > 0 {
            p { class: "note", {t(format!("Left out because this version does not know them: {skipped}. Update the program and import the file again."))} }
        }
        label { class: "field",
            span { {t("Name of the client or site")} }
            input {
                id: "client-name",
                list: "client-names",
                maxlength: 80,
                initial_value: "{name.peek()}",
                oninput: move |e| name.set(e.value()),
            }
            datalist { id: "client-names",
                for client in clients.iter().filter(|client| client.name.to_lowercase().contains(&wanted)).take(MOST_NAMES) {
                    option { key: "{client.id}", value: "{client.name}" }
                }
            }
        }
        p { class: "muted",
            if !sender.is_empty() { {t(format!("The sender wrote: {sender}."))} " " }
            {t("Keep this name, change it, or type the name of a client you already have.")}
        }
        label { class: "field",
            span { {t("Note: what it is for and why you got it")} }
            textarea { class: "words", id: "client-note", maxlength: MOST_NOTE as i64, initial_value: "{note.peek()}", oninput: move |e| note.set(e.value()) }
        }
        if let (Some(known), Some(other)) = (known, other) {
            p { class: "note", {t(format!("You already have a client named {known}. Is this the same one?"))} }
            div { class: "row",
                button {
                    class: "primary",
                    disabled: busy(),
                    onclick: { let (save, known) = (save.clone(), known.clone()); move |_| save(known.clone(), true) },
                    {t(format!("Yes, add to {known}"))}
                }
                button {
                    disabled: busy(),
                    onclick: { let other = other.clone(); move |_| save(other.clone(), false) },
                    {t(format!("No, keep apart as {other}"))}
                }
                button { onclick: move |_| waiting.set(None), {t("Cancel")} }
            }
        } else {
            div { class: "row",
                button { class: "primary", disabled: busy() || wanted.is_empty(), onclick: move |_| save(name(), false), {t("Import")} }
                button { onclick: move |_| waiting.set(None), {t("Cancel")} }
            }
        }
    }
}

/// The name with the first number that no client has yet.
fn free_name(name: &str, clients: &[Client]) -> String {
    let taken = |name: &str| clients.iter().any(|client| client.name.to_lowercase() == name.to_lowercase());
    // Together they may not be longer than a name can be.
    let start: String = name.chars().take(70).collect();
    (2..).map(|number| format!("{start} ({number})")).find(|name| !taken(name)).expect("numbers do not run out")
}

/// The files that came from a client, with the notes.
#[component]
fn Received(client: i64) -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let mut changing = use_signal(|| None::<(i64, String)>);
    (app.revision)();
    let list = match store.imports(client) {
        Ok(list) => list,
        Err(error) => return rsx! { p { class: "note error", {t(error.to_string())} } },
    };
    let hidden = list.len().saturating_sub(MOST_FILES);
    rsx! {
        section { class: "panel table",
            h2 { {t("Received")} }
            table {
                thead { tr { th { {t("Date")} } th { {t("Sender")} } th { {t("Scans")} } th { {t("Note")} } th { "" } } }
                tbody {
                    for one in list.into_iter().take(MOST_FILES) {
                        tr { key: "{one.id}",
                            td { {local(one.imported_at)} }
                            td { class: "wrap", "{one.sender}" }
                            td { "{one.scans}" }
                            if changing.read().as_ref().is_some_and(|(id, _)| *id == one.id) {
                                td {
                                    textarea {
                                        class: "words",
                                        aria_label: t("Note"),
                                        maxlength: MOST_NOTE as i64,
                                        initial_value: "{one.note}",
                                        oninput: move |e| changing.set(Some((one.id, e.value()))),
                                    }
                                }
                                td { div { class: "row",
                                    button {
                                        onclick: { let store = store.clone(); move |_| {
                                            let Some((id, note)) = changing() else { return };
                                            match store.set_note(id, &note) {
                                                Ok(()) => { changing.set(None); app.changed(); }
                                                Err(error) => app.report(error),
                                            }
                                        } },
                                        {t("Save")}
                                    }
                                    button { onclick: move |_| changing.set(None), {t("Cancel")} }
                                } }
                            } else {
                                td { class: "wrap lines", "{one.note}" }
                                td { button { onclick: { let note = one.note.clone(); move |_| changing.set(Some((one.id, note.clone()))) }, {t("Change note")} } }
                            }
                        }
                    }
                }
            }
            if hidden > 0 {
                p { class: "muted", {t(format!("{hidden} older ones are not shown."))} }
            }
        }
    }
}

/// From the first scan to the last.
fn period(history: &History) -> String {
    let time = |scan: Option<&harms_network_scanner_core::ScanRecord>| {
        scan.map_or(String::new(), |scan| local(scan.summary.started_at))
    };
    let (first, last) = (time(history.scans().first()), time(history.scans().last()));
    if first == last { first } else { format!("{first} – {last}") }
}

#[component]
fn List(clients: Vec<Client>, onopen: EventHandler<i64>) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let sorting = use_sorting();
    let mut deleting = use_signal(|| None::<i64>);
    let mut told = use_signal(|| None::<String>);
    let mut renaming = use_signal(|| None::<(i64, String)>);
    let newest = |client: &Client| client.newest.map_or(String::new(), local);
    let delete = {
        let services = services.clone();
        move |client: Client| {
            let (store, backup) = (services.store.clone(), backups::new_name(&services.paths.database));
            async move {
                deleting.set(None);
                let place = backup.clone();
                match blocking(move || store.delete_client(client.id, &place)).await {
                    Ok(()) => {
                        told.set(Some(format!("{} is deleted. The backup is {}.", client.name, backup.display())));
                        app.changed();
                    }
                    Err(error) => app.report(error),
                }
            }
        }
    };
    let rename = {
        let store = services.store.clone();
        move |_: MouseEvent| {
            let Some((id, name)) = renaming() else { return };
            match store.rename_client(id, &name) {
                Ok(()) => {
                    renaming.set(None);
                    app.changed();
                }
                Err(error) => app.report(error),
            }
        }
    };
    let shown = sorting.apply(clients, |client| vec![client.name.clone(), client.scans.to_string(), newest(client)]);
    let hidden = shown.len().saturating_sub(MOST_ROWS);
    rsx! {
        section { class: "panel table",
            div { class: "row",
                h2 { {t("Clients")} }
                Search { sorting, hint: t("Search the clients") }
            }
            table {
                Heads { sorting, names: &["Name", "Scans", "Last scan", ""] }
                tbody {
                    for client in shown.into_iter().take(MOST_ROWS) {
                        tr { key: "{client.id}",
                            td { class: "wrap",
                                if renaming.read().as_ref().is_some_and(|(id, _)| *id == client.id) {
                                    input {
                                        aria_label: t("Name of the client or site"),
                                        maxlength: 80,
                                        initial_value: "{client.name}",
                                        oninput: move |e| renaming.set(Some((client.id, e.value()))),
                                    }
                                } else {
                                    "{client.name}"
                                }
                            }
                            td { "{client.scans}" }
                            td { {newest(&client)} }
                            td {
                                div { class: "row",
                                    if renaming.read().as_ref().is_some_and(|(id, _)| *id == client.id) {
                                        button { onclick: rename.clone(), {t("Save")} }
                                        button { onclick: move |_| renaming.set(None), {t("Cancel")} }
                                    } else if deleting() == Some(client.id) {
                                        button {
                                            class: "danger",
                                            onclick: { let (delete, client) = (delete.clone(), client.clone()); move |_| delete(client.clone()) },
                                            {t("Delete with all scans")}
                                        }
                                        button { onclick: move |_| deleting.set(None), {t("Keep")} }
                                    } else {
                                        button { onclick: move |_| onopen.call(client.id), {t("Open")} }
                                        button {
                                            onclick: { let name = client.name.clone(); move |_| renaming.set(Some((client.id, name.clone()))) },
                                            {t("Rename")}
                                        }
                                        button { onclick: move |_| deleting.set(Some(client.id)), {t("Delete")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if hidden > 0 {
                p { class: "muted", {t(format!("{hidden} more clients are not shown. Search for a name to find them."))} }
            }
            if let Some(text) = told() {
                p { class: "wrap", role: "status", {t(text)} }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_is_taken_gets_a_number() {
        let clients: Vec<_> = ["Default", "default (2)", "Other"]
            .map(|name| Client { id: 0, name: name.into(), scans: 0, newest: None })
            .into();
        assert_eq!(free_name("default", &clients), "default (3)");
        assert_eq!(free_name("Other", &clients), "Other (2)");
    }
}
