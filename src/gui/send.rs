//! One file with scans for somebody else, and the way to their email. Where the email program cannot take the
//! file along, the folder opens with the file selected, ready to be dragged into it.

use std::path::PathBuf;

use dioxus::prelude::*;
use harms_network_scanner_core::DISPLAY_NAME;
use harms_network_scanner_core::history::{MOST_NOTE, export, file_name, finished};
use harms_network_scanner_core::locked::{LEAST_PASSWORD, MOST_PASSWORD};
use harms_network_scanner_core::report;
use harms_network_scanner_core::runner::blocking;

use super::device::show_file;
use super::history::write_new;
use super::language::t;
use super::mail::{Letter, name_of, open};
use super::{App, Services};

#[derive(Clone, Copy, PartialEq)]
pub enum Choice {
    /// The list with so many scans of a client, or of the person's own.
    List(Option<i64>),
    Scan(i64),
}

/// The box behind "Send scans…". `ticked` are those that the person picked in the list.
#[component]
pub fn Send(what: Choice, ticked: Vec<i64>, onclose: EventHandler) -> Element {
    let app: App = use_context();
    let Services { store, paths, .. } = use_context();
    let count = ticked.len();
    let mut only_ticked = use_signal(|| count > 0);
    let mut sender = use_signal(|| app.config.peek().sender_name.clone());
    let mut note = use_signal(|| app.config.peek().sender_note.clone());
    let mut encrypt = use_signal(|| false);
    let mut password = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut saved = use_signal(|| None::<PathBuf>);
    let inside = use_signal(|| false);
    let mut wrong = use_signal(|| None::<String>);
    let mail = move |path: &PathBuf| {
        let (mut inside, mut wrong) = (inside, wrong);
        match open(&letter(path.clone(), &note.peek(), *encrypt.peek()), &paths.emails()) {
            Ok(attached) => inside.set(attached),
            Err(error) => wrong.set(Some(error.to_string())),
        }
    };
    let again = mail.clone();
    let make = move |email: bool| {
        let (store, ticked, from, why) = (store.clone(), ticked.clone(), sender(), note());
        let mail = mail.clone();
        let secret = if encrypt() { Some(password()) } else { None };
        async move {
            busy.set(true);
            wrong.set(None);
            let known = (app.config.peek().sender_name.clone(), app.config.peek().sender_note.clone());
            if known != (from.clone(), why.clone()) {
                app.update_config(|c| {
                    c.sender_name = from.clone();
                    c.sender_note = why.clone();
                    Ok(())
                });
            }
            let few = only_ticked();
            let done = blocking(move || {
                let (scans, name) = match what {
                    Choice::Scan(id) => (vec![id], file_name(Some(id))),
                    Choice::List(_) if few => (ticked, file_name(None)),
                    Choice::List(client) => (finished(&store, client)?, file_name(None)),
                };
                write_new(&name, &export(&store, &scans, &from, &why, secret.as_deref())?)
            });
            match done.await {
                Ok(path) => {
                    if email {
                        mail(&path);
                    }
                    if !inside()
                        && let Err(error) = show_file(&path)
                    {
                        wrong.set(Some(error.to_string()));
                    }
                    saved.set(Some(path));
                }
                Err(error) => wrong.set(Some(error.to_string())),
            }
            busy.set(false);
        }
    };
    rsx! {
        div {
            class: "veil",
            onkeydown: move |e| if e.key() == Key::Escape { onclose.call(()) },
            div { class: "dialog wide", role: "dialog", aria_modal: "true", aria_labelledby: "send-title",
                h2 { id: "send-title", {t("Send scans")} }
                if let Some(path) = saved() {
                    p { class: "wrap", b { {t(format!("The file is ready: {}", name_of(&path)))} } }
                    ol {
                        if inside() {
                            li { {t("A new email opens with the file in it. If the file is missing, choose \"Show the file\" and drag it in.")} }
                        } else {
                            li { {t("Your email program opens with a new email. If it does not, open your email yourself, also when that is a web page.")} }
                            li { {t("Drag the file from the folder into the email, or add it with the paper clip.")} }
                        }
                        li { {t("Fill in who it is for, and send it.")} }
                        if encrypt() {
                            li { {t("Tell the password by phone or in a message, not in the same email.")} }
                        }
                    }
                    if encrypt() {
                        p { class: "note wrap", {t("Password")} ": " b { class: "mono", {password.read().trim().to_string()} } }
                    }
                    p { class: "muted", {t("The other side drags the file onto this program, or chooses it in History under Clients.")} }
                    p { class: "muted wrap", "{path.display()}" }
                    if let Some(error) = wrong() {
                        p { class: "note error", {t(error)} }
                    }
                    div { class: "row",
                        button { class: "primary", onclick: move |_| onclose.call(()), {t("Done")} }
                        button {
                            onclick: {
                                let path = path.clone();
                                move |_| if let Err(error) = show_file(&path) { wrong.set(Some(error.to_string())) }
                            },
                            {t("Show the file")}
                        }
                        button {
                            onclick: move |_| again(&path),
                            {t("Open my email")}
                        }
                    }
                } else {
                    if matches!(what, Choice::List(_)) && count > 0 {
                        div { class: "choices", role: "radiogroup", aria_label: t("Which scans"),
                            label { class: "check",
                                input { r#type: "radio", name: "which", checked: only_ticked(), onchange: move |_| only_ticked.set(true) }
                                {t(format!("Only what I ticked: {}", report::scans(count)))}
                            }
                            label { class: "check",
                                input { r#type: "radio", name: "which", checked: !only_ticked(), onchange: move |_| only_ticked.set(false) }
                                {t("All scans in this list")}
                            }
                        }
                    } else if matches!(what, Choice::List(_)) {
                        p { {t("All scans in this list go into one file. To send only a few, tick them first.")} }
                    }
                    label { class: "field",
                        span { {t("Your name or company (optional)")} }
                        input { id: "sender", maxlength: 80, initial_value: "{sender.peek()}", oninput: move |e| sender.set(e.value()) }
                    }
                    label { class: "field",
                        span { {t("Why you send it (optional)")} }
                        textarea { class: "words", id: "why", maxlength: MOST_NOTE as i64, initial_value: "{note.peek()}", oninput: move |e| note.set(e.value()) }
                    }
                    label { class: "check",
                        input { r#type: "checkbox", checked: encrypt(), onchange: move |e| encrypt.set(e.checked()) }
                        {t("Encrypt the file with a password")}
                    }
                    if encrypt() {
                        label { class: "field",
                            span { {t(format!("Password, at least {LEAST_PASSWORD} letters. A few words are easy to tell and hard to guess."))} }
                            input {
                                id: "password",
                                autocomplete: "off",
                                spellcheck: "false",
                                autocapitalize: "off",
                                maxlength: MOST_PASSWORD as i64,
                                initial_value: "{password.peek()}",
                                oninput: move |e| password.set(e.value()),
                            }
                        }
                        p { class: "muted", {t("Nobody can open the file without the password, and nobody can find it back when it is forgotten.")} }
                    } else {
                        p { class: "muted", {t("Anybody who has this file can read everything about these networks. Send it only to somebody you trust.")} }
                    }
                    if let Some(error) = wrong() {
                        p { class: "note error", {t(error)} }
                    }
                    div { class: "row",
                        button { class: "primary", disabled: busy(), onclick: { let make = make.clone(); move |_| make(true) }, {t("Make the file and open my email")} }
                        button { disabled: busy(), onclick: move |_| make(false), {t("Only make the file")} }
                        button { onclick: move |_| onclose.call(()), {t("Cancel")} }
                    }
                }
            }
        }
    }
}

/// Everything but the address. With a password the note stays inside the file, and the email never has the password.
fn letter(file: PathBuf, note: &str, locked: bool) -> Letter {
    let name = name_of(&file);
    Letter {
        subject: t(format!("Scans from {DISPLAY_NAME}")),
        text: t(format!("The file {name} goes with this email. To open it, drag it onto {DISPLAY_NAME}.")),
        note: if locked { t("The file has a password. You get it separately.") } else { note.to_string() },
        file,
    }
}
