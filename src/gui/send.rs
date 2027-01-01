//! One file with scans for somebody else, and the way to their email. Where the email program cannot take the
//! file along, the folder opens with the file selected, ready to be dragged into it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use dioxus::prelude::*;
use harms_network_scanner_core::DISPLAY_NAME;
use harms_network_scanner_core::history::{MOST_NOTE, export, file_name, finished};
use harms_network_scanner_core::locked::{LEAST_PASSWORD, MOST_PASSWORD};
use harms_network_scanner_core::report;
use harms_network_scanner_core::runner::blocking;

use super::device::show_file;
use super::history::write_new;
use super::language::t;
use super::mail::{Letter, Shown, Windows, name_of, open};
use super::{App, Services};

/// An email program that was closed can need this long to start: half a minute.
const LOOKS: u32 = 120;
const BETWEEN_LOOKS: Duration = Duration::from_millis(250);
/// To bring its window to the front: three seconds.
const TRIES: u32 = 12;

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
    let mut wrong = use_signal(|| None::<String>);
    let make = move |email: bool| {
        let (store, ticked, from, why) = (store.clone(), ticked.clone(), sender(), note());
        let (emails, secret) = (paths.emails(), encrypt().then(|| password().trim().to_string()));
        async move {
            // A second click can come before the button is off.
            if *busy.peek() {
                return;
            }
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
            let (text, lock) = (why.clone(), secret.clone());
            let done = blocking(move || {
                let (scans, name) = match what {
                    Choice::Scan(id) => (vec![id], file_name(Some(id))),
                    Choice::List(_) if few => (ticked, file_name(None)),
                    Choice::List(client) => (finished(&store, client)?, file_name(None)),
                };
                write_new(&name, &export(&store, &scans, &from, &text, lock.as_deref())?)
            });
            let result = match done.await {
                Ok(file) => finish(app, file, &why, secret, email.then_some(emails.as_path())),
                Err(error) => Err(error.to_string()),
            };
            busy.set(false);
            match result {
                Ok(()) => onclose.call(()),
                Err(error) => wrong.set(Some(error)),
            }
        }
    };
    rsx! {
        div {
            class: "veil",
            onkeydown: move |e| if e.key() == Key::Escape { onclose.call(()) },
            div { class: "dialog wide", role: "dialog", aria_modal: "true", aria_labelledby: "send-title",
                h2 { id: "send-title", {t("Send scans")} }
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
                        button { class: "primary", disabled: busy(), onclick: { let make = make.clone(); move |_| make(true) }, {if busy() { t("Opening your email…") } else { t("Open an email with the scans") }} }
                        button { disabled: busy(), onclick: move |_| make(false), {t("Only save the file")} }
                        button { onclick: move |_| onclose.call(()), {t("Cancel")} }
                    }
            }
        }
    }
}

/// What became of the file, told above every page until the person has read it.
#[derive(Clone, PartialEq)]
pub struct Sent {
    file: PathBuf,
    how: How,
    password: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Saved,
    /// An email opens, but the file has to be put in by hand.
    Without,
    /// An email opens with the file in it.
    Attached,
    /// The same, and its window is there.
    Open(Shown),
}

/// Opens the email or the folder. `emails` is for the files that an email program reads, or nothing when the
/// person only wants the file.
fn finish(
    mut app: App,
    file: PathBuf,
    why: &str,
    password: Option<String>,
    emails: Option<&Path>,
) -> Result<(), String> {
    let letter = letter(file.clone(), why, password.is_some());
    let before = Windows::now();
    let how = match emails.map(|folder| open(&letter, folder)) {
        None => How::Saved,
        Some(Ok(true)) => How::Attached,
        Some(Ok(false)) => How::Without,
        Some(Err(error)) => {
            // The file is there all the same.
            let _ = show_file(&file);
            return Err(error.to_string());
        }
    };
    if how != How::Attached {
        show_file(&file).map_err(|error| error.to_string())?;
    }
    app.sent.set(Some(Sent { file: file.clone(), how, password }));
    if how == How::Attached {
        // The box is gone by then.
        dioxus::core::spawn_forever(async move {
            for _ in 0..LOOKS {
                tokio::time::sleep(BETWEEN_LOOKS).await;
                let Some(email) = before.new_email(&letter.subject) else { continue };
                if let Some(sent) = app.sent.write().as_mut().filter(|sent| sent.file == file) {
                    sent.how = How::Open(email);
                }
                // An email program that is still busy with its new window can put it behind again.
                let mut elsewhere = 0;
                for _ in 0..TRIES {
                    // Another window can be in use for a moment while the email opens, so once says nothing.
                    elsewhere = if email.not_wanted() { elsewhere + 1 } else { 0 };
                    if email.in_front() || elsewhere == 2 {
                        return;
                    }
                    if elsewhere == 0 {
                        email.to_front();
                    }
                    tokio::time::sleep(BETWEEN_LOOKS).await;
                }
                return;
            }
        });
    }
    Ok(())
}

#[component]
pub fn SentNote() -> Element {
    let mut app: App = use_context();
    let Some(Sent { file, how, password }) = (app.sent)() else { return rsx! {} };
    let name = name_of(&file);
    rsx! {
        div { class: "note info banner-line", role: "status",
            div {
                p {
                    b {
                        {match how {
                            How::Saved => t(format!("The file is saved in your Downloads folder: {name}")),
                            How::Without => t("Your email program opens a new email, and the folder opens with the file."),
                            How::Attached => t("Your email program opens a new email with the file in it. This can take a moment."),
                            How::Open(_) => t("The new email is open, with the file in it."),
                        }}
                    }
                }
                p {
                    {match how {
                        How::Saved => t("The other side drags the file onto this program, or chooses it in History under Clients."),
                        How::Without => t("Drag the file into the email, or add it with the paper clip. If no email opens, open your email yourself, also when that is a web page."),
                        How::Attached | How::Open(_) => t("Fill in who it is for, and send it. If you do not see the email, look behind this window."),
                    }}
                }
                if let Some(password) = password {
                    p { {t("Password")} ": " b { class: "mono", "{password}" } }
                    p { {t("Tell the password by phone or in a message, not in the same email.")} }
                }
                div { class: "row",
                    if let How::Open(email) = how {
                        button { onclick: move |_| email.to_front(), {t("Show the email")} }
                    }
                    button {
                        onclick: move |_| if let Err(error) = show_file(&file) { app.report(error) },
                        {t("Show the file")}
                    }
                }
            }
            button { aria_label: t("Dismiss"), onclick: move |_| app.sent.set(None), "✕" }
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
