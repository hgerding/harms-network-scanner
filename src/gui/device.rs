//! An address on the screen: text to select and copy, and a way to go to the device.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};

use dioxus::prelude::*;
use harms_network_scanner_core::Proto;
use harms_network_scanner_core::ways::{Action, fits, own_address, way_to};

use super::App;
use super::language::t;
use crate::cli::purpose;

/// A device, or one of its TCP ports.
#[derive(Clone, PartialEq)]
pub struct Place {
    pub ip: IpAddr,
    pub port: Option<u16>,
    /// What the port said in the scan.
    pub banner: String,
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

fn start(path: &Path, arguments: &[String]) -> std::io::Result<()> {
    let mut command = Command::new(path);
    command.args(arguments);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        command.creation_flags(CREATE_NEW_CONSOLE);
    }
    command.spawn().map(drop)
}

/// Terminal on a Mac opens a file with this ending and runs what is in it, without asking for a permission.
/// The folder for such files belongs to this person alone there.
fn run_in_terminal(line: &str) -> std::io::Result<()> {
    let file = std::env::temp_dir().join("harms-network-scanner.command");
    let _ = std::fs::remove_file(&file);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
    options.open(&file)?.write_all(format!("#!/bin/sh\n{line}\n").as_bytes())?;
    start(Path::new("/usr/bin/open"), &["-a".into(), "Terminal".into(), file.display().to_string()])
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
) -> Element {
    let app: App = use_context();
    let mut asked = app.place;
    let place = Place { ip, port, banner };
    let title = t(format!("Click to open or copy {place}, or drag over it to select"));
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
            title,
            onclick: move |_| { let place = place.clone(); async move {
                let chosen = document::eval("return String(window.getSelection());").join::<String>().await;
                if chosen.is_ok_and(|text| text.trim().is_empty()) {
                    asked.set(Some(place));
                }
            } },
            onkeydown: move |e| if e.key() == Key::Enter { asked.set(Some(same.clone())) },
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
            onclick: move |_| asked.set(None),
            onkeydown: move |e| if e.key() == Key::Escape { asked.set(None) },
            div {
                class: "dialog", role: "dialog", aria_modal: "true", aria_labelledby: "place-title",
                onclick: move |e| e.stop_propagation(),
                h2 { id: "place-title", class: "mono", "{place}" }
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
                    Some((button, Action::Script(line))) => rsx! {
                        button {
                            class: if usual != "button" { "primary" },
                            onmounted: move |e| async move { if usual != "button" { focus(e).await } },
                            onclick: move |_| {
                                asked.set(None);
                                if let Err(error) = run_in_terminal(&line) {
                                    app.report(format!("Terminal could not be started: {error}"));
                                }
                            },
                            {t(&button)}
                        }
                    },
                    None => rsx! {},
                }
                div { class: "row spaced",
                    if let Some(address) = way.maybe {
                        a { class: "button", href: "{address}", {t("Try in browser")} }
                    }
                    button { onclick: move |_| copy_text(ip.to_string()), {t("Copy address")} }
                    if port.is_some() {
                        button { onclick: move |_| copy_text(whole.clone()), {t("Copy address and port")} }
                    }
                    if port.is_some() {
                        button { aria_expanded: changing(), onclick: move |_| changing.toggle(), {t("Own address…")} }
                    }
                    button { class: "push", onclick: move |_| asked.set(None), {t("Close")} }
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

pub const OWN_ADDRESS_HELP: &str = "{address} and {port} stand for those of the device. Only addresses that begin with http:// or https:// work, and they open in your browser.";

async fn focus(element: MountedEvent) {
    // Without focus the dialog still works with the mouse.
    let _ = element.set_focus(true).await;
}
