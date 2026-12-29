//! What an AI program may do with the scanner. Only a person can change this: the connector itself
//! has no function for it.

use dioxus::prelude::*;
use harms_network_scanner_core::config::Config;
use harms_network_scanner_core::connector::networks;
use harms_network_scanner_core::{APP_NAME, NOTICE};
use serde_json::json;

use super::language::t;
use super::scan::Check;
use super::{App, Services, device};
use crate::cli::{AI_PAGE, AI_WARNING};

/// What goes into the settings of the AI program, in the form that most of them read.
fn entry(folder: Option<String>) -> String {
    let program = std::env::current_exe().map(|path| path.display().to_string()).unwrap_or_else(|_| APP_NAME.into());
    let mut words = Vec::new();
    if let Some(folder) = folder {
        words.extend(["--data-dir".to_string(), folder]);
    }
    words.extend(["connector".into(), "run".into()]);
    let entry = json!({ "mcpServers": { APP_NAME: { "command": program, "args": words } } });
    serde_json::to_string_pretty(&entry).unwrap_or_default()
}

#[component]
pub fn Connector() -> Element {
    let app: App = use_context();
    let paths = use_context::<Services>().paths;
    let mut asking = use_signal(|| false);
    let mut typed = use_signal(String::new);
    let mut emptied = use_signal(|| 0u32);
    let mut copied = use_signal(|| None::<bool>);
    let config = app.config.read();
    let (on, any) = (config.ai_connector, config.ai_any_network);
    let approved = networks(&config.ai_networks).unwrap_or_default().describe_spans();
    let change = move |what: fn(&mut Config, bool), value: bool| {
        app.update_config(|c| {
            what(c, value);
            Ok(())
        });
    };
    let mut wrong = use_signal(|| None::<String>);
    let mut approve = move |network: String| {
        // Told here, because the usual place for errors may be out of sight.
        wrong.set(networks(&network).err().map(|error| error.to_string()));
        if wrong.peek().is_some() || network.trim().is_empty() {
            return;
        }
        if app.update_config(|c| c.approve(&network)) {
            typed.set(String::new());
            emptied += 1;
        }
    };
    // Only when this window does not use the usual folder.
    let folder = harms_network_scanner_core::config::Paths::find(None)
        .ok()
        .filter(|usual| usual.config != paths.config)
        .and_then(|_| Some(paths.config.parent()?.display().to_string()));
    let entry = entry(folder);
    let own = app.own_target().filter(|target| networks(target).is_ok());
    rsx! {
        section { class: "panel",
            h2 { {t("AI connector (MCP)")} }
            p { {t("Lets an AI program on this computer start scans and read the results. You can then ask it, for example, what is new on your network.")} }
            p { class: "note", {t(AI_WARNING)} }
            Check {
                key: "{on}-{asking}",
                label: t("Let an AI program use the scanner"),
                checked: on,
                onchange: move |wanted: bool| {
                    asking.set(wanted);
                    if !wanted {
                        change(|c, on| c.ai_connector = on, false);
                    }
                },
            }
            if asking() && !on {
                div { class: "row spaced",
                    button {
                        class: "danger",
                        onclick: move |_| {
                            change(|c, on| c.ai_connector = on, true);
                            asking.set(false);
                        },
                        {t("I understand the risk. Turn it on")}
                    }
                    button { onclick: move |_| asking.set(false), {t("Leave it off")} }
                }
            }
            Check {
                label: t("Only networks that I approve"),
                checked: !any,
                onchange: move |only: bool| change(|c, any| c.ai_any_network = any, !only),
            }
            if any {
                p { class: "note error", {t("The AI may now scan every address that this computer reaches, also on the internet, and read all your saved scans. You answer for what it does.")} }
            } else if approved.is_empty() {
                p { class: "muted", {t("No network is approved yet, so the AI cannot scan anything.")} }
            }
            for network in approved {
                div { key: "{network}", class: "row spaced",
                    span { class: "mono", "{network}" }
                    button {
                        onclick: {
                            let network = network.clone();
                            move |_| {
                                app.update_config(|c| c.disapprove(&network));
                            }
                        },
                        {t("Remove")}
                    }
                }
            }
            div { class: "row spaced",
                // A new field after each network, because the program does not write into one that is typed in.
                for time in [emptied()] {
                    input {
                        key: "{time}",
                        aria_label: t("Network to approve"),
                        placeholder: "192.168.1.0/24",
                        spellcheck: "false",
                        initial_value: "",
                        oninput: move |e| typed.set(e.value()),
                        onkeydown: move |e| if e.key() == Key::Enter { approve(typed()) },
                    }
                }
                button { onclick: move |_| approve(typed()), {t("Approve")} }
                if let Some(own) = own {
                    button { onclick: move |_| approve(own.clone()), {t("Approve the network of my adapter")} }
                }
            }
            if let Some(wrong) = wrong() {
                p { class: "note error spaced", {t(wrong)} }
            }
            p { class: "muted", {t(NOTICE)} }
            p { class: "muted", {t("The AI cannot change any of these settings, approve a network or delete a scan, and the gateway is always left out. If the AI runs at a company, the results of the scans go to that company.")} }
            details {
                summary { {t("Connect an AI program")} }
                p { {t("Put this into the MCP settings of the AI program. The guide says where.")} }
                pre { "{entry}" }
                div { class: "row",
                    button {
                        onclick: move |_| {
                            let entry = entry.clone();
                            async move { copied.set(Some(device::copy(entry).await)) }
                        },
                        {t("Copy")}
                    }
                    if let Some(done) = copied() {
                        span { if done { {t("Copied.")} } else { {t("Copying did not work here.")} } }
                    }
                    button { onclick: move |_| app.open_guide(AI_PAGE), {t("Open the guide")} }
                }
            }
        }
    }
}
