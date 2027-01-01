//! An address on the screen: text to select and copy, and a way to go to the device.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Local, Utc};
use dioxus::core::Task;
use dioxus::html::input_data::MouseButton;
use dioxus::prelude::*;
use harms_network_scanner_core::Proto;
use harms_network_scanner_core::certificate::{self, Certificate};
use harms_network_scanner_core::tools::{
    Check, KNOWN_NAME, NO_WHOIS, Question, Recursion, WOKEN, dns_name, domain_of, own_domain, wake,
};
use harms_network_scanner_core::ways::{Action, Way, fits, may_have_certificate, own_address, way_to};

use super::language::t;
use super::{App, Services};
use crate::cli::purpose;

/// A device, or one of its TCP ports.
#[derive(Clone, PartialEq)]
pub struct Place {
    pub ip: IpAddr,
    pub port: Option<u16>,
    /// What the port said in the scan.
    pub banner: String,
    /// The name of the device, which may say to which domain it belongs.
    pub name: String,
    pub mac: String,
    pub list: List,
    /// Chosen in the menu. The box asks this at once and shows nothing else.
    pub start: Option<Ask>,
}

/// The list of devices that an address stands in.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum List {
    /// The scan that runs, or ran last.
    #[default]
    Live,
    Saved(i64),
    /// A saved scan of this client.
    Client(String),
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => SocketAddr::new(self.ip, port).fmt(f),
            None => self.ip.fmt(f),
        }
    }
}

/// Shows a folder in the program that the computer uses for files.
pub fn show_folder(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)?;
    let program = if cfg!(windows) {
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        Path::new(&windows).join("explorer.exe")
    } else if cfg!(target_os = "macos") {
        "/usr/bin/open".into()
    } else {
        "xdg-open".into()
    };
    start(&program, &[std::path::absolute(folder)?.display().to_string()])
}

/// Shows a file in its folder, selected where the computer can do that.
pub fn show_file(file: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        // Explorer wants the quotes around the file alone. A file name on Windows cannot hold any itself.
        let file = format!("/select,\"{}\"", std::path::absolute(file)?.display());
        Command::new(Path::new(&windows).join("explorer.exe")).raw_arg(file).spawn().map(drop)
    }
    #[cfg(target_os = "macos")]
    return start(Path::new("/usr/bin/open"), &["-R".into(), std::path::absolute(file)?.display().to_string()]);
    #[cfg(not(any(windows, target_os = "macos")))]
    show_folder(file.parent().unwrap_or(Path::new(".")))
}

/// Opens a link for an email in the email program. The browser is not asked, because it may have another one.
pub fn open_mail(link: &str) -> std::io::Result<()> {
    debug_assert!(link.starts_with("mailto:") && !link.contains(['"', '\'', ' ']));
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (open, link) = (wide("open"), wide(link));
        let none = std::ptr::null();
        // SAFETY: both texts end with a zero and live until the call is over.
        let done =
            unsafe { ShellExecuteW(std::ptr::null_mut(), open.as_ptr(), link.as_ptr(), none, none, SW_SHOWNORMAL) };
        // Up to 32 is the number of an error.
        if done as usize > 32 { Ok(()) } else { Err(std::io::Error::other(NO_MAIL)) }
    }
    #[cfg(not(windows))]
    {
        let program = if cfg!(target_os = "macos") { "/usr/bin/open" } else { "xdg-open" };
        start(Path::new(program), &[link.to_string()]).map_err(|_| std::io::Error::other(NO_MAIL))
    }
}

const NO_MAIL: &str = "No email program could be opened. Open your email yourself and add the file there.";

/// A program that goes on by itself. Without somebody who waits for its end, Linux and a Mac keep an entry for it.
pub fn let_go(child: std::process::Child) {
    #[cfg(unix)]
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    #[cfg(not(unix))]
    drop(child);
}

fn start(path: &Path, arguments: &[String]) -> std::io::Result<()> {
    let mut command = Command::new(path);
    command.args(arguments);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        command.creation_flags(CREATE_NEW_CONSOLE);
    }
    command.spawn().map(let_go)
}

/// The window's own clipboard needs a secure page, which it is not on Windows.
#[cfg(windows)]
pub async fn copy(text: String) -> bool {
    // clip.exe garbles other letters.
    if !text.is_ascii() {
        return copy_in_page(text).await;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    // By its full path, so a file with the same name elsewhere is never run.
    let mut command = Command::new(Path::new(&windows).join("System32\\clip.exe"));
    command.creation_flags(CREATE_NO_WINDOW);
    pipe(command, &text).is_ok_and(|done| done)
}

/// The page may only copy right after a click, and macOS counts that strictly.
#[cfg(target_os = "macos")]
pub async fn copy(text: String) -> bool {
    pipe(Command::new("/usr/bin/pbcopy"), &text).is_ok_and(|done| done)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub use copy_in_page as copy;

#[cfg(not(target_os = "macos"))]
pub async fn copy_in_page(text: String) -> bool {
    let script = "const area = document.createElement('textarea'); area.value = await dioxus.recv(); \
                  document.body.append(area); area.select(); const done = document.execCommand('copy'); \
                  area.remove(); return done;";
    let eval = document::eval(script);
    eval.send(text).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
fn pipe(mut command: Command, text: &str) -> std::io::Result<bool> {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(text.as_bytes())?;
    }
    Ok(child.wait()?.success())
}

/// Text that can be selected like any other. A click without a selection asks where to go.
#[component]
pub fn Address(
    ip: IpAddr,
    #[props(default)] port: Option<u16>,
    #[props(default)] proto: Option<Proto>,
    #[props(default)] banner: String,
    #[props(default)] name: String,
    #[props(default)] mac: String,
    #[props(default)] list: List,
) -> Element {
    let app: App = use_context();
    let mut asked = app.place;
    let place = Place { ip, port, banner, name, mac, list, start: None };
    let mut menu = app.menu;
    let right = place.clone();
    let title = t(format!("Click to open, check or copy {place}, or drag over it to select"));
    let same = place.clone();
    let text = match (port, proto) {
        (Some(port), Some(proto)) => format!("{port}/{proto}"),
        _ => ip.to_string(),
    };
    rsx! {
        span {
            class: "address",
            role: "button",
            tabindex: "0",
            // It would cover the menu.
            title: if menu.read().is_none() { title },
            onclick: move |_| { let place = place.clone(); async move {
                let chosen = document::eval("return String(window.getSelection());").join::<String>().await;
                if chosen.is_ok_and(|text| text.trim().is_empty()) {
                    asked.set(Some(place));
                }
            } },
            onkeydown: move |e| if e.key() == Key::Enter { asked.set(Some(same.clone())) },
            oncontextmenu: move |e| {
                e.prevent_default();
                let at = e.client_coordinates();
                menu.set(Some((right.clone(), at.x, at.y)));
            },
            "{text}"
        }
    }
}

#[component]
pub fn Dialog(place: Place) -> Element {
    let app: App = use_context();
    let mut asked = app.place;
    let mut copied = use_signal(|| None::<String>);
    let (ip, port, whole) = (place.ip, place.port, place.to_string());
    let way = use_hook(|| way_to(ip, port, &place.banner, port.and_then(|port| purpose(Proto::Tcp, port)).as_deref()));
    let config = app.config.read();
    let own = port.and_then(|port| {
        let typed = config.own_address(port).filter(|typed| fits(typed, ip))?;
        own_address(typed, ip, port).ok()
    });
    let mut changing = use_signal(|| false);
    let wide = use_signal(|| false);
    let asks = !choices(&place).is_empty();
    // Chosen in the menu, so there is nothing more to ask. The words are those of the menu.
    let alone = place
        .start
        .as_ref()
        .and_then(|start| choices(&place).into_iter().find(|(_, ask)| ask == start).map(|(label, _)| t(label)));
    let only = alone.is_some();
    // When nothing else takes the focus. Without it, Escape does not reach the box.
    let to_close =
        if only { !matches!(place.start, Some(Ask::OwnDomain(..))) } else { own.is_none() && way.main.is_none() };
    let client = if let List::Client(client) = &place.list { Some(client.clone()) } else { None };
    // Only one button is the first choice.
    let usual = if own.is_some() { "button" } else { "button primary" };
    let copy_text = move |text: String| {
        spawn(async move {
            if copy(text.clone()).await {
                copied.set(Some(text));
            } else {
                let keys = if cfg!(target_os = "macos") { "Command+C" } else { "Ctrl+C" };
                app.report(format!("The address could not be copied. Select it with the mouse and press {keys}."));
            }
        });
    };
    rsx! {
        div {
            class: "veil",
            // Not a click, which also ends here when somebody selects text and lets go outside of the box.
            onmousedown: move |e| if e.trigger_button() == Some(MouseButton::Primary) { asked.set(None) },
            // The browser's own menu has nothing for here.
            oncontextmenu: move |e| { e.prevent_default(); asked.set(None); },
            onkeydown: move |e| if e.key() == Key::Escape { asked.set(None) },
            div {
                class: if wide() { "dialog wide asking" } else { "dialog" }, role: "dialog", aria_modal: "true", aria_labelledby: "place-title",
                onmousedown: move |e| e.stop_propagation(),
                oncontextmenu: move |e| e.stop_propagation(),
                h2 { id: "place-title",
                    if let Some(label) = alone.clone() { "{label} " }
                    span { class: "mono", "{place}" }
                }
                if !only {
                for text in way.text.split("\n\n") {
                    p { {t(text)} }
                }
                if let Some(address) = own.clone() {
                    div { class: "row spaced",
                        a { class: "button primary", href: "{address}", onmounted: focus, {t(format!("Open {address}"))} }
                    }
                    p { class: "muted", {t("This is your own address for this port. The usual way is below.")} }
                }
                match way.main {
                    Some((button, Action::Page(address))) => rsx! {
                        a { class: usual, href: "{address}", onmounted: move |e| async move { if usual != "button" { focus(e).await } }, {t(button)} }
                    },
                    Some((button, Action::Program { path, arguments })) => rsx! {
                        button {
                            class: if usual != "button" { "primary" },
                            onmounted: move |e| async move { if usual != "button" { focus(e).await } },
                            onclick: move |_| {
                                asked.set(None);
                                if let Err(error) = start(&path, &arguments) {
                                    app.report(format!("{} could not be started: {error}", path.display()));
                                }
                            },
                            {t(&button)}
                        }
                    },
                    None => rsx! {},
                }
                }
                if let Some(client) = client {
                    p { class: "note spaced", {t(format!("This is the network of {client}. Where you are now, the same addresses can be other devices."))} }
                }
                if asks {
                    Questions { place: place.clone(), wide }
                }
                div { class: "row spaced",
                    if let Some(address) = way.maybe.filter(|_| !only) {
                        a { class: "button", href: "{address}", {t("Try in browser")} }
                    }
                    if !only {
                        button { onclick: move |_| copy_text(ip.to_string()), {t("Copy address")} }
                    }
                    if port.is_some() && !only {
                        button { onclick: move |_| copy_text(whole.clone()), {t("Copy address and port")} }
                    }
                    if port.is_some() && !only {
                        button { aria_expanded: changing(), onclick: move |_| changing.toggle(), {t("Own address…")} }
                    }
                    button {
                        class: "push",
                        // For the keyboard, and so that Escape works.
                        onmounted: move |e| async move { if to_close { focus(e).await } },
                        onclick: move |_| asked.set(None),
                        {t("Close")}
                    }
                }
                if let Some(port) = port.filter(|_| changing()) {
                    OwnAddress { port, done: move |()| changing.set(false) }
                }
                if let Some(text) = copied() {
                    p { class: "muted", role: "status", {t(format!("Copied {text}"))} }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Ask {
    Question(Question),
    /// A device that was seen with this MAC address.
    Wake(IpAddr, String),
    /// Of this port, and for this name.
    Certificate(IpAddr, u16, String),
    /// A DNS server about a domain of its own, which may still have to be typed.
    OwnDomain(IpAddr, String),
}

#[derive(Debug, Clone, PartialEq)]
enum Answer {
    Check(Check),
    Woken,
    /// With what is wrong with it.
    Certificate(Certificate, Vec<String>),
}

/// What fits this device or port, with the words on the button.
fn choices(place: &Place) -> Vec<(String, Ask)> {
    let ip = place.ip;
    if let Some(port) = place.port {
        return if port == 53 {
            vec![
                (
                    "Recursive query".to_string(),
                    Ask::Question(Question::Server(ip, KNOWN_NAME.into(), Recursion::Wanted)),
                ),
                ("Iterative query".to_string(), Ask::OwnDomain(ip, own_domain(&place.name).unwrap_or_default())),
            ]
        } else if may_have_certificate(port, &place.banner) {
            vec![("Certificate".to_string(), Ask::Certificate(ip, port, place.name.clone()))]
        } else {
            Vec::new()
        };
    }
    let mut list = vec![
        ("Ping".to_string(), Ask::Question(Question::Ping(ip))),
        ("Trace route".to_string(), Ask::Question(Question::Route(ip))),
        ("DNS lookup".to_string(), Ask::Question(Question::Name(ip))),
    ];
    let whois = domain_of(&place.name);
    list.extend(whois.map(|domain| (format!("Whois {domain}"), Ask::Question(Question::Whois(domain)))));
    // The devices of a client are somewhere else.
    if !place.mac.is_empty() && !matches!(place.list, List::Client(_)) {
        list.push(("Wake on LAN".to_string(), Ask::Wake(ip, place.mac.clone())));
    }
    list
}

/// Sentences that are translated one line at a time.
pub fn each_line(text: &str) -> String {
    text.lines().map(t).collect::<Vec<_>>().join("\n")
}

/// The same choices as in the box, for who uses the right mouse button. Each does its work at once.
#[component]
pub fn Menu(place: Place, x: f64, y: f64) -> Element {
    let app: App = use_context();
    let (mut menu, mut asked) = (app.menu, app.place);
    let list = choices(&place);
    let box_of = place.clone();
    let (ip, port) = (place.ip, place.port);
    // At a client the same address is another device, and the box says so.
    let way = use_hook(|| match &place.list {
        List::Client(_) => Way::default(),
        _ => way_to(ip, port, &place.banner, port.and_then(|port| purpose(Proto::Tcp, port)).as_deref()),
    });
    let own = port.filter(|_| !matches!(place.list, List::Client(_))).and_then(|port| {
        let config = app.config.read();
        let typed = config.own_address(port).filter(|typed| fits(typed, ip))?;
        own_address(typed, ip, port).ok()
    });
    let about = each_line(&way.text.replace("\n\n", "\n"));
    let more = [own.is_some(), way.main.is_some(), way.maybe.is_some()].iter().filter(|there| **there).count();
    let whole = place.to_string();
    // Kept inside of the window, also near its edges.
    let style = format!(
        "left: min({x}px, calc(100vw - 350px)); top: min({y}px, calc(100vh - {}px));",
        (list.len() + more) * 32 + 90
    );
    rsx! {
        div {
            class: "menu-veil",
            // The right button ends with a menu of the browser when this is gone before that comes.
            onmousedown: move |e| if e.trigger_button() == Some(MouseButton::Primary) { menu.set(None) },
            oncontextmenu: move |e| { e.prevent_default(); menu.set(None); },
            onkeydown: move |e| if e.key() == Key::Escape { menu.set(None) },
            div { class: "menu", role: "menu", style, onmousedown: move |e| e.stop_propagation(),
                if let Some(address) = own {
                    a { role: "menuitem", href: "{address}", onclick: move |_| menu.set(None), {t(format!("Open {address}"))} }
                }
                match way.main {
                    Some((button, Action::Page(address))) => rsx! {
                        a { role: "menuitem", href: "{address}", title: "{about}", onclick: move |_| menu.set(None), {t(button)} }
                    },
                    Some((button, Action::Program { path, arguments })) => rsx! {
                        button {
                            role: "menuitem",
                            title: "{about}",
                            onclick: move |_| {
                                menu.set(None);
                                if let Err(error) = start(&path, &arguments) {
                                    app.report(format!("{} could not be started: {error}", path.display()));
                                }
                            },
                            {t(&button)}
                        }
                    },
                    None => rsx! {},
                }
                if let Some(address) = way.maybe {
                    a { role: "menuitem", href: "{address}", title: "{about}", onclick: move |_| menu.set(None), {t("Try in browser")} }
                }
                for (label, chosen) in list {
                    button {
                        key: "{label}",
                        role: "menuitem",
                        onclick: { let place = place.clone(); move |_| {
                            menu.set(None);
                            asked.set(Some(Place { start: Some(chosen.clone()), ..place.clone() }));
                        } },
                        {t(&label)}
                    }
                }
                button {
                    role: "menuitem",
                    onclick: move |_| { let whole = whole.clone(); async move {
                        // Before the menu goes, because its end also ends this.
                        if !copy(whole).await {
                            app.report("The address could not be copied. Select it with the mouse and press Ctrl+C.");
                        }
                        menu.set(None);
                    } },
                    if place.port.is_some() { {t("Copy address and port")} } else { {t("Copy address")} }
                }
                button { role: "menuitem", onmounted: focus, onclick: move |_| { menu.set(None); asked.set(Some(box_of.clone())); }, {t("More…")} }
            }
        }
    }
}

/// The certificate of a port, and what is wrong with it first.
#[component]
fn Shown(found: Certificate, problems: Vec<String>) -> Element {
    let day = |time: DateTime<Utc>| time.with_timezone(&Local).format("%Y-%m-%d").to_string();
    let rows = [
        ("Valid until", day(found.until)),
        ("Valid from", day(found.from)),
        ("Issued by", found.issuer.clone()),
        ("Made out to", found.subject.clone()),
        // Said also when there are none, because people look for them.
        ("Alternative names", if found.names.is_empty() { t("none") } else { found.names.join("\n") }),
        ("Came along", found.chain.join("\n")),
        ("Key", found.key.clone()),
        ("Signature", found.signature.clone()),
        ("Serial number", found.serial.clone()),
    ];
    let whole: Vec<_> = rows.iter().filter(|(_, value)| !value.is_empty()).cloned().collect();
    let text = whole.iter().map(|(what, value)| format!("{}: {}", t(what), value.replace('\n', ", ")));
    let text = problems.iter().map(t).chain(text).collect::<Vec<_>>().join("\n");
    let mut copied = use_signal(|| false);
    rsx! {
        div { role: "status",
            if !problems.is_empty() {
                div { class: "note",
                    for problem in problems { div { {t(&problem)} } }
                }
            }
            table { class: "used certificate",
                tbody {
                    for (what, value) in whole {
                        tr { td { class: "muted", {t(what)} } td { class: "mono lines wrap", "{value}" } }
                    }
                }
            }
            p { class: "muted small-text", {t("The program only reads the certificate. It does not check whether the issuer can be trusted.")} }
            div { class: "row",
                button {
                    onclick: move |_| { let text = text.clone(); async move {
                        let done = copy(text).await;
                        copied.set(done);
                    } },
                    {t("Copy the answer")}
                }
                if copied() { span { class: "muted", role: "status", {t("Copied")} } }
            }
        }
    }
}

/// What can be asked about a device, with the answer below. One at a time, and closing the box stops it.
#[component]
fn Questions(place: Place, wide: Signal<bool>) -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let mut wide = wide;
    let mut running = use_signal(|| None::<Task>);
    let mut text = use_signal(String::new);
    let mut answer = use_signal(|| None::<Result<Answer, String>>);
    let mut kept = use_signal(|| None::<Result<(), String>>);
    let mut copied = use_signal(|| false);
    // When the answer came. The same answer again would look as if the button did nothing.
    let mut answered = use_signal(|| None::<String>);
    let mut choices = choices(&place);
    if let Some(start) = &place.start {
        choices.retain(|(_, ask)| ask == start);
    }
    let alone = place.start.is_some();
    // This one has a field, so it is not in the row of buttons.
    let domain = choices.iter().find_map(|(_, ask)| match ask {
        Ask::OwnDomain(ip, domain) => Some((*ip, domain.clone())),
        _ => None,
    });
    choices.retain(|(_, ask)| !matches!(ask, Ask::OwnDomain(..)));
    let mut typed = use_signal(|| domain.as_ref().map(|(_, domain)| domain.clone()).unwrap_or_default());
    // With only one choice, the button under the answer can only mean this.
    let again = domain.is_none() && choices.len() == 1 && !matches!(choices[0].1, Ask::Wake(..));
    let mut ask = move |ask: Ask| {
        let ask = match ask {
            Ask::OwnDomain(ip, typed) => match dns_name(&typed) {
                Some(name) => Ask::Question(Question::Server(ip, name, Recursion::Without)),
                // Nothing to ask for yet.
                None => return wide.set(true),
            },
            ask => ask,
        };
        text.set(String::new());
        answer.set(None);
        kept.set(None);
        copied.set(false);
        wide.set(true);
        running.set(Some(spawn(async move {
            let result = match ask {
                Ask::Question(question) => {
                    let check = question.ask(|so_far| text.set(so_far.to_string())).await;
                    if let Ok(check) = &check {
                        text.set(check.text.clone());
                    }
                    check.map(Answer::Check)
                }
                Ask::Wake(ip, mac) => wake(ip, &mac).await.map(|()| Answer::Woken),
                // Became a question above.
                Ask::OwnDomain(..) => return running.set(None),
                Ask::Certificate(ip, port, name) => certificate::read(ip, port, &name).await.map(|found| {
                    let problems = found.problems(ip, &name, Utc::now());
                    Answer::Certificate(found, problems)
                }),
            };
            answer.set(Some(result.map_err(|error| error.to_string())));
            answered.set(Some(Local::now().format("%H:%M:%S").to_string()));
            running.set(None);
        })));
    };
    // Chosen in the menu of the right mouse button.
    use_hook(|| {
        if let Some(chosen) = place.start.clone() {
            ask(chosen);
        }
    });
    let scan = match &place.list {
        List::Live => app.live.read().finished.map(|(id, _)| id),
        List::Saved(id) => Some(*id),
        List::Client(_) => None,
    };
    let of_client = matches!(place.list, List::Client(_));
    let keep = move |_| {
        let (Some(scan), Some(Ok(Answer::Check(check)))) = (scan, &*answer.peek()) else { return };
        kept.set(Some(store.keep_check(scan, check).map_err(|error| error.to_string())));
        app.changed();
    };
    rsx! {
        div { class: if alone { "questions alone" } else { "questions" },
            if place.port.is_none() && !alone {
                h3 { {t("Check this device")} }
            }
            div { class: "row",
                for (label, chosen) in choices {
                    button {
                        key: "{label}",
                        class: if !alone && matches!(chosen, Ask::Question(Question::Server(..))) { "primary" },
                        disabled: running.read().is_some(),
                        onclick: move |_| ask(chosen.clone()),
                        if again && answered.read().is_some() { {t("Check again")} } else { {t(&label)} }
                    }
                }
                if let Some(task) = running() {
                    button { onclick: move |_| { task.cancel(); running.set(None); answered.set(None); }, {t("Stop")} }
                    span { class: "muted", role: "status", {t("Asking…")} }
                } else if let Some(time) = answered() {
                    span { class: "muted", role: "status", {t(format!("Answered at {time}"))} }
                }
            }
            if let Some((ip, _)) = domain {
                div { class: "ask",
                    label { class: "field",
                        span { {t("A domain of this DNS server")} }
                        input {
                            class: "mono",
                            initial_value: "{typed.peek()}",
                            placeholder: "example.com",
                            spellcheck: "false",
                            onmounted: move |e| async move { if alone { focus(e).await } },
                            oninput: move |e| typed.set(e.value()),
                            onkeydown: move |e| if e.key() == Key::Enter && running.peek().is_none() {
                                ask(Ask::OwnDomain(ip, typed.peek().clone()));
                            },
                        }
                    }
                    p { class: "muted", {t(OWN_DOMAIN_HELP)} }
                    div { class: "row",
                        button {
                            class: if alone { "primary" },
                            disabled: running.read().is_some() || dns_name(&typed.read()).is_none(),
                            onclick: move |_| ask(Ask::OwnDomain(ip, typed.peek().clone())),
                            {t("Iterative query")}
                        }
                    }
                }
            }
            match &*answer.read() {
                Some(Ok(Answer::Check(check))) if !check.summary.is_empty() => rsx! {
                    p { class: "note info lines", role: "status", {each_line(&check.summary)} }
                    if check.summary == NO_WHOIS {
                        p { a { href: "https://lookup.icann.org/", "lookup.icann.org" } }
                    }
                },
                Some(Ok(Answer::Woken)) => rsx! { p { class: "note info", role: "status", {t(WOKEN)} } },
                Some(Ok(Answer::Certificate(found, problems))) => rsx! {
                    Shown { found: found.clone(), problems: problems.clone() }
                },
                Some(Err(error)) => rsx! { p { class: "note error", role: "alert", {t(error)} } },
                _ => rsx! {},
            }
            if !text.read().is_empty() {
                pre { class: "answer", tabindex: "0", "{text}" }
            }
            if matches!(&*answer.read(), Some(Ok(Answer::Check(_)))) {
                div { class: "row",
                    if !of_client {
                        button { disabled: scan.is_none() || matches!(&*kept.read(), Some(Ok(()))), onclick: keep, {t("Keep with the scan")} }
                    }
                    if !text.read().is_empty() {
                        button {
                            onclick: move |_| async move {
                                let done = copy(text()).await;
                                copied.set(done);
                            },
                            {t("Copy the answer")}
                        }
                    }
                    match &*kept.read() {
                        Some(Ok(())) => rsx! { span { class: "muted", role: "status", {t("Kept. It is under this scan in History.")} } },
                        Some(Err(error)) => rsx! { span { class: "error", role: "alert", {t(error)} } },
                        None if copied() => rsx! { span { class: "muted", role: "status", {t("Copied")} } },
                        None if scan.is_none() && !of_client => rsx! { span { class: "muted", {t("You can keep it once the scan is finished.")} } },
                        None => rsx! {},
                    }
                }
            }
        }
    }
}

/// The web address to open for a port, on every device.
#[component]
fn OwnAddress(port: u16, done: EventHandler) -> Element {
    let app: App = use_context();
    let known = use_hook(|| app.config.peek().own_address(port).map(str::to_string));
    let mut typed = use_signal(|| known.clone().unwrap_or_else(|| "https://{address}:{port}/".into()));
    let wrong = own_address(&typed.read(), std::net::Ipv4Addr::LOCALHOST.into(), port).err();
    rsx! {
        div { class: "ask",
            label { class: "field",
                span { {t(format!("Open this for port {port}, on every device"))} }
                input { class: "mono", initial_value: "{typed.peek()}", spellcheck: "false", oninput: move |e| typed.set(e.value()) }
            }
            p { class: "muted", {t(OWN_ADDRESS_HELP)} }
            if let Some(error) = &wrong {
                p { class: "note error", {t(error.to_string())} }
            }
            div { class: "row",
                button {
                    class: "primary",
                    disabled: wrong.is_some(),
                    onclick: move |_| if app.update_config(|c| c.set_own_address(&port.to_string(), &typed.peek())) { done.call(()) },
                    {t("Save")}
                }
                if known.is_some() {
                    button { onclick: move |_| if app.update_config(|c| c.remove_own_address(port)) { done.call(()) }, {t("Remove")} }
                }
                button { onclick: move |_| done.call(()), {t("Cancel")} }
            }
        }
    }
}

const OWN_DOMAIN_HELP: &str = "An iterative query asks the server only for what it knows already. That works for its own domains. For other domains it can refuse, name other servers, or answer from its memory.";

pub const OWN_ADDRESS_HELP: &str = "{address} and {port} stand for those of the device. Only addresses that begin with http:// or https:// work, and they open in your browser.";

async fn focus(element: MountedEvent) {
    // Without focus the dialog still works with the mouse.
    let _ = element.set_focus(true).await;
}
