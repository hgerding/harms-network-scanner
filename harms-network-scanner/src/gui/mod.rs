//! The desktop window. It only calls what the command line calls; no scan logic lives here.

mod history;
mod other;
mod scan;
mod worker;

use std::path::Path;

use anyhow::{Context, Result};
use dioxus::desktop::{Config as WindowConfig, LogicalSize, WindowBuilder};
use dioxus::prelude::*;
use harms_network_scanner_core::config::{Config, Paths};
use harms_network_scanner_core::store::Store;
use harms_network_scanner_core::{DISPLAY_NAME, NOTICE, ScanSettings};
use tokio_util::sync::CancellationToken;
use worker::{Live, Request};

#[derive(Clone)]
struct Services {
    store: Store,
    paths: Paths,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Scan,
    History,
    Profiles,
    Adapters,
    Guide,
}

/// Everything more than one page needs. All fields are handles, so this copies cheaply.
#[derive(Clone, Copy)]
struct App {
    tab: Signal<Tab>,
    form: Signal<ScanSettings>,
    /// Goes up when the form is replaced rather than typed in.
    loaded: Signal<u64>,
    config: Signal<Config>,
    live: Signal<Live>,
    running: Signal<Option<CancellationToken>>,
    /// Goes up whenever saved scans or schedules change, so lists know to read again.
    revision: Signal<u64>,
    message: Signal<Option<String>>,
    viewing: Signal<Option<history::View>>,
}

impl App {
    fn report(mut self, error: impl std::fmt::Display) {
        self.message.set(Some(error.to_string()));
    }

    fn load(mut self, settings: ScanSettings) {
        self.form.set(settings);
        self.loaded += 1;
    }

    fn changed(mut self) {
        self.revision += 1;
    }

    fn update_config(
        mut self,
        change: impl FnOnce(&mut Config) -> harms_network_scanner_core::Result<()>,
    ) -> bool {
        let services: Services = consume_context();
        match Config::update(&services.paths.config, change) {
            Ok(config) => {
                self.config.set(config);
                true
            }
            Err(error) => {
                self.report(error);
                false
            }
        }
    }
}

pub fn launch(folder: Option<&Path>) -> Result<()> {
    let paths = Paths::find(folder)?;
    let store = Store::open(&paths.database)
        .with_context(|| format!("could not open the scan history at {}", paths.database.display()))?;
    let browser_data = paths.database.with_file_name("window");
    let window = WindowBuilder::new().with_title(DISPLAY_NAME).with_inner_size(LogicalSize::new(1180.0, 780.0));
    let config = WindowConfig::new()
        .with_window(window)
        .with_menu(None)
        .with_data_directory(browser_data)
        .with_custom_head(format!("<style>{}</style>", include_str!("style.css")));
    LaunchBuilder::desktop().with_cfg(config).with_context(Services { store, paths }).launch(Root);
    Ok(())
}

#[component]
fn Root() -> Element {
    let services: Services = use_context();
    let loaded = use_hook(|| Config::load(&services.paths.config).map_err(|e| e.to_string()));
    let app = App {
        tab: use_signal(|| Tab::Scan),
        form: use_signal(worker::starting_settings),
        loaded: use_signal(|| 0),
        config: use_signal(|| loaded.clone().unwrap_or_default()),
        live: use_signal(Live::default),
        running: use_signal(|| None),
        revision: use_signal(|| 0),
        message: use_signal(|| loaded.clone().err()),
        viewing: use_signal(|| None),
    };
    use_context_provider(|| app);
    use_coroutine(move |requests: UnboundedReceiver<Request>| worker::run(app, services.clone(), requests));

    let mut tab = app.tab;
    let mut message = app.message;
    let tabs = [
        (Tab::Scan, "Scan"),
        (Tab::History, "History"),
        (Tab::Profiles, "Profiles and schedules"),
        (Tab::Adapters, "Adapters"),
        (Tab::Guide, "Guide"),
    ];
    let show_notice = !app.config.read().notice_dismissed;
    let progress = app.live.read().progress;
    rsx! {
        div { class: "app",
            header {
                h1 { "{DISPLAY_NAME}" }
                nav {
                    for (which, label) in tabs {
                        button {
                            class: if tab() == which { "current" },
                            onclick: move |_| tab.set(which),
                            "{label}"
                        }
                    }
                }
                if app.running.read().is_some() {
                    span { class: "now", "Scanning {progress.fraction() * 100.0:.0}%" }
                }
            }
            main {
                if let Some(text) = message() {
                    div { class: "note error banner-line", role: "alert",
                        span { "{text}" }
                        button { aria_label: "Dismiss", onclick: move |_| message.set(None), "✕" }
                    }
                }
                match tab() {
                    Tab::Scan => rsx! { scan::Page {} },
                    Tab::History => rsx! { history::Page {} },
                    Tab::Profiles => rsx! { other::Profiles {} },
                    Tab::Adapters => rsx! { other::Adapters {} },
                    Tab::Guide => rsx! { other::Guide {} },
                }
            }
            footer { "{NOTICE}" }
        }
        if show_notice {
            Notice {}
        }
    }
}

#[component]
fn Notice() -> Element {
    let app: App = use_context();
    let mut open = use_signal(|| true);
    let mut never_again = use_signal(|| false);
    if !open() {
        return rsx! {};
    }
    rsx! {
        div { class: "veil",
            div { class: "dialog", role: "dialog", aria_modal: "true", aria_labelledby: "notice-title",
                h2 { id: "notice-title", "Before you scan" }
                p { "{NOTICE}" }
                label { class: "check",
                    input {
                        r#type: "checkbox",
                        checked: never_again(),
                        onchange: move |e| never_again.set(e.checked()),
                    }
                    "Do not show this again"
                }
                button {
                    class: "primary",
                    onclick: move |_| {
                        open.set(false);
                        if never_again() {
                            app.update_config(|c| {
                                c.notice_dismissed = true;
                                Ok(())
                            });
                        }
                    },
                    "OK"
                }
            }
        }
    }
}
