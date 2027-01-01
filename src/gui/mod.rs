//! The desktop window. It only calls what the command line calls; no scan logic lives here.

mod ai;
mod browser;
mod clients;
mod device;
#[cfg(windows)]
mod dropped;
mod history;
mod language;
mod mail;
mod other;
mod scan;
mod send;
mod settings;
mod start;
mod table;
mod worker;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use dioxus::desktop::{Config as WindowConfig, LogicalSize, WindowBuilder};
use dioxus::html::HasFileData;
use dioxus::prelude::*;
use harms_network_scanner_core::check::Report;
use harms_network_scanner_core::config::{Config, Paths};
use harms_network_scanner_core::history::{History, MOST_BYTES, too_large};
use harms_network_scanner_core::makers::Makers;
use harms_network_scanner_core::plan;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::store::Store;
use harms_network_scanner_core::{AUTHOR, COMPANY, COMPANY_SITE, DISPLAY_NAME, NOTICE, ScanSettings, VERSION, net};
use language::{Language, WORDS, Words, t};
use tokio_util::sync::CancellationToken;
use worker::{Live, Request};

use crate::cli::{ABOUT_PAGE, USE_PAGE};

const LOOK_AROUND: Duration = Duration::from_secs(3);
/// After so many looks the adapters are read again, also when nothing seems to have changed. The gateway of a
/// network can change by itself.
const READ_ANYWAY: u32 = 20;
const REMEMBER_AFTER: Duration = Duration::from_millis(400);

#[derive(Clone)]
struct Services {
    store: Store,
    paths: Paths,
    /// Where the history went when it could not be read.
    damaged: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Scan,
    History,
    Profiles,
    Adapters,
    Settings,
    Guide,
}

/// Everything more than one page needs. All fields are handles, so this copies cheaply.
#[derive(Clone, Copy)]
struct App {
    tab: Signal<Tab>,
    form: Signal<ScanSettings>,
    /// The profile the form belongs to, or nothing. Stays while the form is changed.
    profile: Signal<String>,
    /// Goes up when the form is replaced rather than typed in.
    loaded: Signal<u64>,
    /// Goes up when only "Leave out" is replaced, for the same reason.
    refilled: Signal<u64>,
    /// Whether the program emptied "Leave out" because the gateway is none of the targets. Nothing until that
    /// was looked at for the setup in the form.
    taken_out: Signal<Option<bool>>,
    /// The gateway that the program filled in last under "Leave out", to tell it from a typed one.
    gateway: Signal<String>,
    /// Goes up when only the targets are replaced.
    retargeted: Signal<u64>,
    /// The targets that the program filled in last, to tell them from typed ones.
    filled_in: Signal<String>,
    /// Typed targets that filled in ones took the place of.
    before: Signal<Option<Before>>,
    /// What happened when targets were filled in.
    outcome: Signal<Option<String>>,
    /// The page of the guide that is open.
    topic: Signal<usize>,
    config: Signal<Config>,
    live: Signal<Live>,
    running: Signal<Option<CancellationToken>>,
    /// Goes up whenever saved scans or schedules change, so lists know to read again.
    revision: Signal<u64>,
    message: Signal<Option<String>>,
    viewing: Signal<Option<history::View>>,
    /// Whether the History page shows the scans of clients instead of the person's own.
    of_clients: Signal<bool>,
    /// The client whose scans are open, and what is open of them.
    client: Signal<Option<i64>>,
    client_viewing: Signal<Option<history::View>>,
    /// A file with scans that was read and waits for the name of the client.
    waiting: Signal<Option<clients::Waiting>>,
    /// Goes up with every new file, so that its name and note are filled in.
    received: Signal<u64>,
    /// The address the person clicked.
    place: Signal<Option<device::Place>>,
    /// The scans that were sent or saved last, until the note about it is closed.
    sent: Signal<Option<send::Sent>>,
    /// The address under the right mouse button, and where that was.
    menu: Signal<Option<(device::Place, f64, f64)>>,
    /// Who made which network adapter.
    makers: Signal<Makers>,
    /// Read once, because Windows can take a while to list them.
    adapters: Signal<Vec<net::Interface>>,
    /// What can be chosen at the top right.
    languages: Signal<Vec<Language>>,
}

#[derive(Clone, PartialEq)]
struct Before {
    targets: String,
    /// The adapter and what to leave out, where those changed along with the targets.
    adapter: Option<(String, String)>,
    /// The gateway that was filled in then.
    gateway: String,
}

impl App {
    fn report(mut self, error: impl std::fmt::Display) {
        self.message.set(Some(error.to_string()));
    }

    /// Fills the form with settings that belong to a profile, or to none when the name is empty.
    fn load(mut self, profile: &str, settings: ScanSettings) {
        self.profile.set(profile.to_string());
        self.form.set(settings);
        self.taken_out.set(None);
        self.gateway.set(String::new());
        self.before.set(None);
        self.outcome.set(None);
        self.loaded += 1;
    }

    /// Opens the guide at the topic with this title.
    fn open_guide(mut self, title: &str) {
        self.topic.set(crate::cli::topics().iter().position(|topic| topic.key == title).unwrap_or(0));
        self.tab.set(Tab::Guide);
    }

    fn defaults(self) -> ScanSettings {
        worker::defaults(&self.adapters.peek(), self.config.peek().include_gateway)
    }

    /// Sends from another adapter. A gateway that was filled in under "Leave out" goes along, and what
    /// the person typed there, or emptied, stays.
    fn choose_adapter(mut self, name: &str) {
        let (old, new) = {
            let list = self.adapters.peek();
            (net::gateway_to_leave_out(&list, &self.form.peek().interface), net::gateway_to_leave_out(&list, name))
        };
        let include = self.config.peek().include_gateway;
        let filled_in = match self.form.peek().exclude.trim() {
            "" => old.is_empty() && !include,
            // The list of adapters may already be about another network than the gateway in the field.
            now => now == old || now == *self.gateway.peek(),
        };
        if filled_in && !new.is_empty() {
            self.gateway.set(new.clone());
        }
        self.form.with_mut(|form| {
            form.interface = name.to_string();
            if filled_in {
                form.exclude = new;
            }
        });
        self.refilled += 1;
    }

    /// Takes the gateway out of "Leave out" when it is none of the targets, puts it back when it is, and
    /// replaces it after this computer has moved to another network.
    fn follow_targets(mut self) {
        let form = self.form.peek().clone();
        if self.adapters.peek().is_empty() {
            return;
        }
        let gateway = net::gateway_to_leave_out(&self.adapters.peek(), &form.interface);
        let before = self.gateway.peek().clone();
        // A setup from before may have been emptied for the same reason.
        let taken_out = self.taken_out.peek().unwrap_or_else(|| {
            !self.config.peek().include_gateway && plan::contains(&form.targets, &gateway) == Some(false)
        });
        let next = plan::leave_out_now(&form.targets, &form.exclude, &gateway, &before, taken_out);
        self.taken_out.set(Some(next.as_ref().map_or(taken_out, String::is_empty)));
        let now = next.as_deref().unwrap_or(form.exclude.trim()).to_string();
        if let Some(next) = next {
            self.form.write().exclude = next;
            self.refilled += 1;
        }
        if !gateway.is_empty() && now == gateway && before != gateway {
            self.gateway.set(gateway);
        }
    }

    /// The adapters were read again. When the network in the targets was filled in and this computer has left
    /// it, the new one takes its place, and the old targets can be put back.
    fn look_around(mut self, list: Vec<net::Interface>) {
        let targets = self.form.peek().targets.trim().to_string();
        let own = !targets.is_empty() && self.own_target().as_ref() == Some(&targets);
        let left = !list.iter().any(|i| i.target().as_ref() == Some(&targets));
        self.adapters.set(list);
        if own && left && self.profile.peek().is_empty() && self.own_target().is_some() {
            let name = self.form.peek().interface.clone();
            self.choose_network(&name);
        }
    }

    /// The person chose an adapter, so its network takes the place of whatever the targets were, and
    /// that can be put back. An adapter without an address to fill in leaves the targets alone.
    fn choose_network(mut self, name: &str) {
        let old = (self.form.peek().interface.clone(), self.form.peek().exclude.clone());
        let gateway = self.gateway.peek().clone();
        self.choose_adapter(name);
        let (chosen, known) = {
            let list = self.adapters.peek();
            let chosen = net::chosen_or_default(name, &list)
                .and_then(|i| Some((i.name.clone(), i.target()?, i.own_network().is_some())));
            (chosen, list.iter().filter_map(net::Interface::target).collect::<Vec<_>>())
        };
        let Some((adapter, target, whole)) = chosen else {
            self.outcome.set(Some("This adapter has no network of its own, so the targets stay as they were.".into()));
            return;
        };
        let now = std::mem::replace(&mut self.form.write().targets, target.clone());
        let before = match self.before.take() {
            // Trying one adapter after the other, the targets to put back are still the first ones.
            Some(before) if now == *self.filled_in.peek() => before,
            // The network of an adapter comes back with that adapter. What was typed may be meant for this one.
            // What was left out of it has to come back too.
            _ => {
                let together =
                    known.iter().any(|network| network == now.trim()) || plan::contains(&now, &old.1) == Some(true);
                Before { adapter: together.then_some(old), targets: now, gateway }
            }
        };
        if !before.targets.trim().is_empty() && before.targets.trim() != target {
            self.before.set(Some(before));
        }
        self.outcome.set(Some(if whole {
            format!("The network of \"{adapter}\" is filled in.")
        } else {
            format!("\"{adapter}\" has one address and no network around it, so check the targets.")
        }));
        self.filled_in.set(target);
        self.retargeted += 1;
    }

    /// What to fill in for the adapter that is chosen now.
    fn own_target(self) -> Option<String> {
        net::chosen_or_default(&self.form.read().interface, &self.adapters.read())?.target()
    }

    /// A list says nothing when the same adapter is picked again, so an empty field is filled in as soon
    /// as the list opens. Nothing else changes, because that could move the list away from the mouse.
    fn fill_empty_targets(mut self) {
        if self.form.peek().targets.trim().is_empty()
            && let Some(target) = self.own_target()
        {
            self.form.write().targets.clone_from(&target);
            self.filled_in.set(target);
            self.retargeted += 1;
        }
    }

    /// After the settings are cleared or replaced.
    fn start_anew(mut self, config: Config) {
        let last = config.last.clone().filter(|_| !config.start_fresh);
        let profile = config.last_profile.clone();
        self.config.set(config);
        match last {
            Some(settings) => self.load(&profile, settings),
            None => self.load("", self.defaults()),
        }
    }

    /// After the history is erased.
    fn forget_scans(mut self) {
        self.live.set(Live::default());
        self.viewing.set(None);
        self.client.set(None);
        self.client_viewing.set(None);
        self.changed();
    }

    /// Fills or empties "Leave out" right away, unless it holds something else.
    fn gateway_setting_changed(mut self) {
        let include = self.config.peek().include_gateway;
        let gateway = net::gateway_to_leave_out(&self.adapters.peek(), &self.form.peek().interface);
        let now = self.form.peek().exclude.trim().to_string();
        if include && !now.is_empty() && (now == gateway || now == *self.gateway.peek()) {
            self.form.write().exclude.clear();
        } else if !include && now.is_empty() {
            self.form.write().exclude = gateway;
        }
        self.taken_out.set(Some(false));
        self.refilled += 1;
        self.follow_targets();
    }

    fn find_adapters(mut self) {
        spawn(async move {
            match blocking(|| Ok(net::interfaces())).await {
                Ok(list) => self.adapters.set(list),
                Err(error) => self.report(error),
            }
        });
    }

    /// Notices when this computer moves to another network while the window is open.
    async fn watch_network(self) {
        let mut place = net::whereabouts();
        let mut quiet = 0;
        loop {
            tokio::time::sleep(LOOK_AROUND).await;
            let now = net::whereabouts();
            quiet += 1;
            if now != place {
                place = now;
                // Once more soon, because not everything about a new network is known at once.
                quiet = READ_ANYWAY - 2;
            } else if quiet < READ_ANYWAY {
                continue;
            } else {
                quiet = 0;
            }
            if let Ok(list) = blocking(|| Ok(net::interfaces())).await
                && list != *self.adapters.peek()
            {
                self.look_around(list);
            }
        }
    }

    /// Reads the language files again, such as after one was added or changed.
    fn read_languages(mut self) {
        let services: Services = consume_context();
        let folder = language::folder(services.paths.data_folder());
        self.languages.set(language::all(&folder));
        *WORDS.write() = Words::load(&self.config.peek().language, &folder);
    }

    /// Reads a file with scans from somebody else, and opens the page that asks whose they are.
    async fn receive(mut self, file: dioxus::html::FileData) {
        self.waiting.set(None);
        self.message.set(None);
        if file.size() > MOST_BYTES {
            return self.report(too_large());
        }
        match file.read_bytes().await {
            Ok(bytes) => self.receive_content(file.name(), bytes.to_vec()).await,
            Err(error) => self.report(error),
        }
    }

    #[cfg(windows)]
    async fn receive_dropped(mut self, dropped: dropped::Dropped) {
        self.waiting.set(None);
        self.message.set(None);
        match dropped {
            dropped::Dropped::Attachment { name, content } => self.receive_content(name, content).await,
            dropped::Dropped::Unreadable => {
                self.report(t("The email program did not hand over the file. Save it first, and drag it from there."));
            }
            dropped::Dropped::File(path) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let content = blocking(move || {
                    if std::fs::metadata(&path)?.len() > MOST_BYTES {
                        return Err(too_large());
                    }
                    Ok(std::fs::read(&path)?)
                });
                match content.await {
                    Ok(content) => self.receive_content(name, content).await,
                    Err(error) => self.report(error),
                }
            }
        }
    }

    async fn receive_content(mut self, file: String, bytes: Vec<u8>) {
        let bytes = Arc::new(bytes);
        let again = bytes.clone();
        let content = match blocking(move || History::read(&bytes, None)).await {
            Ok(history) => clients::Content::History(Arc::new(history)),
            Err(harms_network_scanner_core::Error::Locked) => clients::Content::Locked(again),
            Err(error) => return self.report(error),
        };
        self.waiting.set(Some(clients::Waiting { file, content }));
        self.received += 1;
        self.client.set(None);
        self.of_clients.set(true);
        self.tab.set(Tab::History);
    }

    fn changed(mut self) {
        self.revision += 1;
    }

    fn update_config(mut self, change: impl FnOnce(&mut Config) -> harms_network_scanner_core::Result<()>) -> bool {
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
    start::watch();
    prepare(folder).inspect_err(|error| start::report(&format!("{error:#}")))
}

fn prepare(folder: Option<&Path>) -> Result<()> {
    let paths = Paths::find(folder)?;
    let (store, damaged) = Store::open_or_set_aside(&paths.database)
        .with_context(|| format!("could not open the scan history at {}", paths.database.display()))?;
    let damaged = damaged.map(|file| file.display().to_string());
    mail::tidy(&paths.emails());
    let browser = browser::Folder::find(paths.data_folder())?;
    let window =
        with_logo(WindowBuilder::new()).with_title(DISPLAY_NAME).with_inner_size(LogicalSize::new(1180.0, 780.0));
    let config = WindowConfig::new()
        .with_window(window)
        .with_data_directory(browser.path.clone())
        .with_custom_head(format!("<style>{}</style>", include_str!("style.css")));
    // On a Mac the keys for copy, paste and quit only work with the menu they belong to.
    let config = if cfg!(target_os = "macos") { config } else { config.with_menu(None) };
    start::read();
    LaunchBuilder::desktop()
        .with_cfg(config)
        .with_context(Services { store, paths, damaged })
        .with_context(browser.works())
        .launch(Root);
    Ok(())
}

/// The logo is part of the program file, with the number that build.rs gives it.
#[cfg(windows)]
fn with_logo(window: WindowBuilder) -> WindowBuilder {
    use dioxus::desktop::tao::dpi::PhysicalSize;
    use dioxus::desktop::tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows};
    use dioxus::desktop::tao::window::Icon;
    let logo = |size| Icon::from_resource(1, Some(PhysicalSize::new(size, size))).ok();
    window.with_window_icon(logo(32)).with_taskbar_icon(logo(40))
}

#[cfg(not(windows))]
fn with_logo(window: WindowBuilder) -> WindowBuilder {
    window.with_window_icon(dioxus::desktop::icon_from_memory(include_bytes!("../../logo/logo.png")).ok())
}

#[component]
fn Root() -> Element {
    let browser: browser::Works = use_context();
    // After the page is there for the first time.
    use_effect(move || {
        start::opened();
        browser.remember();
    });
    let services: Services = use_context();
    let loaded = use_hook(|| Config::read(&services.paths.config).map_err(|e| e.to_string()));
    let mistakes = use_signal(|| loaded.as_ref().map_or_else(|_| Report::default(), |(_, report)| report.clone()));
    let loaded = loaded.map(|(config, _)| config);
    let last = use_hook(|| {
        let config = loaded.clone().unwrap_or_default();
        let last = config.last.filter(|_| !config.start_fresh).map(|settings| (config.last_profile, settings));
        last.unwrap_or_else(|| (String::new(), worker::defaults(&net::interfaces(), config.include_gateway)))
    });
    let gateway = use_hook(|| {
        let config = loaded.clone().unwrap_or_default();
        let known = Some(config.last_gateway).filter(|gateway| !gateway.is_empty());
        // Versions up to 0.11.105 did not write it down. Most gateways have one of these addresses.
        known.or_else(|| {
            let old = last.1.exclude.trim().parse::<std::net::Ipv4Addr>().ok()?;
            (last.0.is_empty() && [1, 254].contains(&old.octets()[3])).then(|| old.to_string())
        })
    });
    let app = App {
        gateway: use_signal(|| gateway.clone().unwrap_or_default()),
        tab: use_signal(|| Tab::Scan),
        form: use_signal(|| last.1.clone()),
        profile: use_signal(|| last.0.clone()),
        loaded: use_signal(|| 0),
        topic: use_signal(|| 0),
        refilled: use_signal(|| 0),
        taken_out: use_signal(|| None),
        retargeted: use_signal(|| 0),
        filled_in: use_signal(String::new),
        before: use_signal(|| None),
        outcome: use_signal(|| None),
        config: use_signal(|| loaded.clone().unwrap_or_default()),
        live: use_signal(Live::default),
        running: use_signal(|| None),
        revision: use_signal(|| 0),
        message: use_signal(|| {
            let damaged = services.damaged.as_ref();
            let told = damaged.map(|file| {
                format!("The scan history was damaged, so a new one was started. The old one is kept as {file}.")
            });
            loaded.clone().err().or(told)
        }),
        viewing: use_signal(|| None),
        of_clients: use_signal(|| false),
        client: use_signal(|| None),
        client_viewing: use_signal(|| None),
        waiting: use_signal(|| None),
        received: use_signal(|| 0),
        place: use_signal(|| None),
        sent: use_signal(|| None),
        menu: use_signal(|| None),
        adapters: use_signal(Vec::new),
        languages: use_signal(Vec::new),
        makers: use_signal(|| Makers::load(services.paths.data_folder())),
    };
    use_context_provider(|| app);
    use_hook(move || {
        app.find_adapters();
        app.read_languages();
    });
    use_future(move || app.watch_network());
    // Also when the settings are cleared or restored. The page has to know it too: Chinese and Japanese
    // draw some letters differently.
    let language = use_memo(move || app.config.read().language.clone());
    use_effect(move || {
        if WORDS.peek().code != language() {
            app.read_languages();
        }
        document::eval(&format!("document.documentElement.lang = '{}'", WORDS.peek().tag()));
    });
    // Not while something is typed under "Leave out" itself.
    let aimed = use_memo(move || {
        let form = app.form.read();
        let adapters = app.adapters.read();
        let gateway = net::gateway_to_leave_out(&adapters, &form.interface);
        (form.targets.clone(), form.interface.clone(), (app.loaded)(), adapters.is_empty(), gateway)
    });
    use_effect(move || {
        aimed.read();
        app.follow_targets();
    });
    // Remembers the setup for the next time, after a pause in the typing.
    let config_path = services.paths.config.clone();
    use_resource(move || {
        let (profile, settings, path) = ((app.profile)(), (app.form)(), config_path.clone());
        let gateway = (app.gateway)();
        async move {
            tokio::time::sleep(REMEMBER_AFTER).await;
            // Not worth a message. Mistakes in the file are reported when the window opens.
            let _ = Config::remember_setup(&path, profile, settings, gateway);
        }
    });
    use_coroutine(move |requests: UnboundedReceiver<Request>| worker::run(app, services.clone(), requests));
    #[cfg(windows)]
    use_hook(|| {
        use dioxus::desktop::tao::platform::windows::WindowExtWindows;
        let (to, mut from) = tokio::sync::mpsc::unbounded_channel();
        dropped::take(dioxus::desktop::window().hwnd(), to);
        spawn(async move {
            while let Some(dropped) = from.recv().await {
                app.receive_dropped(dropped).await;
            }
        })
    });

    let mut tab = app.tab;
    let mut message = app.message;
    let tabs = [
        (Tab::Scan, "Scan"),
        (Tab::History, "History"),
        (Tab::Profiles, "Profiles and schedules"),
        (Tab::Adapters, "Adapters"),
        (Tab::Settings, "Settings"),
        (Tab::Guide, "Guide"),
    ];
    // Only as the window opens, not when the setting is changed later.
    let show_notice = use_hook(|| !app.config.peek().notice_dismissed);
    let progress = app.live.read().progress;
    rsx! {
        div {
            class: "app",
            // Without this the page would show the file itself. On Windows, `dropped` takes the file before this.
            ondragover: move |e| e.prevent_default(),
            ondrop: move |e| {
                e.prevent_default();
                let file = e.files().into_iter().next();
                async move {
                    if let Some(file) = file {
                        app.receive(file).await;
                    }
                }
            },
            header {
                h1 { "{DISPLAY_NAME}" }
                nav {
                    for (which, label) in tabs {
                        button {
                            class: if tab() == which { "current" },
                            onclick: move |_| tab.set(which),
                            {t(label)}
                        }
                    }
                }
                if app.running.read().is_some() {
                    span { class: "now", {t("Scanning")} " {progress.fraction() * 100.0:.0}%" }
                }
                nav { class: "aside",
                    button { onclick: move |_| app.open_guide(ABOUT_PAGE), {t("About")} }
                }
                language::Menu {}
            }
            main {
                if let Some(text) = message() {
                    div { class: "note error banner-line", role: "alert",
                        span { {t(text)} }
                        button { aria_label: t("Dismiss"), onclick: move |_| message.set(None), "✕" }
                    }
                }
                send::SentNote {}
                language::Note {}
                match tab() {
                    Tab::Scan => rsx! { scan::Page {} },
                    Tab::History => rsx! { history::Page {} },
                    Tab::Profiles => rsx! { other::Profiles {} },
                    Tab::Adapters => rsx! { other::Adapters {} },
                    Tab::Settings => rsx! { settings::Page {} },
                    Tab::Guide => rsx! { other::Guide {} },
                }
            }
            footer {
                {t(NOTICE)} " "
                button { class: "link", onclick: move |_| app.open_guide(USE_PAGE), {t("Responsible use")} }
            }
        }
        if let Some((place, x, y)) = (app.menu)() {
            device::Menu { place, x, y }
        }
        if let Some(place) = (app.place)() {
            device::Dialog { key: "{place}", place }
        }
        if !mistakes.read().is_clean() {
            Mistakes { report: mistakes }
        } else if show_notice {
            Notice {}
        }
    }
}

/// Shown once when the window opens and somebody made mistakes in the settings file.
#[component]
fn Mistakes(report: Signal<Report>) -> Element {
    let app: App = use_context();
    let mut report = report;
    let path = use_context::<Services>().paths.config;
    let shown = path.display().to_string();
    let can_correct = report.read().can_correct();
    rsx! {
        div { class: "veil",
            div { class: "dialog wide", role: "dialog", aria_modal: "true", aria_labelledby: "mistakes-title",
                h2 { id: "mistakes-title", {t("Your settings file needs a look")} }
                p { class: "wrap", {t(format!("Everything else in {shown} is used as you wrote it."))} }
                ul { class: "mistakes",
                    for line in report.read().lines() {
                        li { {t(line)} }
                    }
                }
                if can_correct {
                    p { {t("Write the file anew with the defaults for these? A copy of your file is kept. Profiles and port lists that are not used stay in it as you typed them.")} }
                    p { class: "muted", {t("Until then your last setup is not remembered.")} }
                }
                div { class: "row",
                    button { class: "primary", onclick: move |_| report.set(Report::default()), if can_correct { {t("Not now")} } else { {t("OK")} } }
                    if can_correct {
                        button {
                            onclick: move |_| {
                                match Config::correct(&path) {
                                    Ok(Some(copy)) => app.report(format!("The settings file is in order again. Copy of the old one: {}", copy.display())),
                                    Ok(None) => {}
                                    Err(error) => app.report(error),
                                }
                                report.set(Report::default());
                            },
                            {t("Yes, use the defaults")}
                        }
                    }
                }
            }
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
                div { class: "name", "{DISPLAY_NAME}" }
                div { class: "version", {t(format!("Version {VERSION}"))} }
                h2 { id: "notice-title", {t("Before you scan")} }
                p { {t(NOTICE)} }
                div {
                    class: "logo",
                    aria_hidden: "true",
                    dangerous_inner_html: include_str!("../../logo/logo.svg"),
                }
                div { class: "by",
                    div { "{AUTHOR}" }
                    div { "{COMPANY}" }
                    div { {t("Managed IT services provider (MSP)")} }
                    a { href: COMPANY_SITE, "www.hstone.com" }
                }
                div { class: "ends",
                    // Not a label: a click on the words, such as to copy them, must not tick the box.
                    div { class: "check",
                        input {
                            r#type: "checkbox",
                            aria_labelledby: "notice-again",
                            checked: never_again(),
                            onchange: move |e| never_again.set(e.checked()),
                        }
                        span { id: "notice-again", {t("Do not show this again")} }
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
                        {t("OK")}
                    }
                }
            }
        }
    }
}

/// The folder with the settings and scans, when this window does not use the usual one.
fn own_folder(paths: &Paths) -> Option<String> {
    let usual = Paths::find(None).ok()?;
    (usual.config != paths.config).then_some(())?;
    let folder = paths.config.parent()?;
    // A command has to work from any folder.
    Some(std::path::absolute(folder).unwrap_or_else(|_| folder.into()).display().to_string())
}
