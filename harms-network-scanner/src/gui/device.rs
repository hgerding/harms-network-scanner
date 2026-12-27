//! An address on the screen: text to select and copy, and a way to go to the device.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

use dioxus::prelude::*;
use harms_network_scanner_core::{Proto, services};

use super::App;

/// A device, or one of its TCP ports.
#[derive(Clone, Copy, PartialEq)]
pub struct Place {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => SocketAddr::new(self.ip, port).fmt(f),
            None => self.ip.fmt(f),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Way {
    /// Opened by the person's own browser.
    Page(String),
    /// A program that comes with Windows, and what to pass to it.
    Program { button: &'static str, path: &'static str, argument: String },
}

fn way_to(place: Place, windows: bool) -> Way {
    let at = |port: u16| SocketAddr::new(place.ip, port);
    let program = |button, path, argument| Way::Program { button, path, argument };
    match place.port {
        None if place.ip.is_ipv6() => Way::Page(format!("http://[{}]/", place.ip)),
        None => Way::Page(format!("http://{}/", place.ip)),
        Some(22) if windows => program("Start SSH", "System32\\OpenSSH\\ssh.exe", place.ip.to_string()),
        Some(3389) if windows => program("Open Remote Desktop", "System32\\mstsc.exe", format!("/v:{}", at(3389))),
        Some(139 | 445) if windows && place.ip.is_ipv4() => {
            program("Open shared folders", "explorer.exe", format!("\\\\{}", place.ip))
        }
        Some(port) if services::speaks_https(port) => Way::Page(format!("https://{}/", at(port))),
        Some(port) => Way::Page(format!("http://{}/", at(port))),
    }
}

/// Programs are started by their full path, so a file with the same name elsewhere is never run.
fn system_program(path: &str) -> Command {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Command::new(std::path::Path::new(&windows).join(path))
}

fn start(path: &str, argument: &str) -> std::io::Result<()> {
    let mut command = system_program(path);
    command.arg(argument);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        command.creation_flags(CREATE_NEW_CONSOLE);
    }
    command.spawn().map(drop)
}

/// The window's own clipboard needs a secure page, which it is not on Windows.
#[cfg(windows)]
async fn copy(text: String) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut command = system_program("System32\\clip.exe");
    command.creation_flags(CREATE_NO_WINDOW);
    pipe(command, &text).is_ok_and(|done| done)
}

#[cfg(not(windows))]
async fn copy(text: String) -> bool {
    let script = "const area = document.createElement('textarea'); area.value = await dioxus.recv(); \
                  document.body.append(area); area.select(); const done = document.execCommand('copy'); \
                  area.remove(); return done;";
    let eval = document::eval(script);
    eval.send(text).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn pipe(mut command: Command, text: &str) -> std::io::Result<bool> {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(text.as_bytes())?;
    }
    Ok(child.wait()?.success())
}

/// Text that can be selected like any other. A click without a selection asks where to go.
#[component]
pub fn Address(ip: IpAddr, #[props(default)] port: Option<u16>, #[props(default)] proto: Option<Proto>) -> Element {
    let app: App = use_context();
    let mut asked = app.place;
    let place = Place { ip, port };
    let text = match (port, proto) {
        (Some(port), Some(proto)) => format!("{port}/{proto}"),
        _ => ip.to_string(),
    };
    rsx! {
        span {
            class: "address",
            role: "button",
            tabindex: "0",
            title: "Click to open or copy {place}, or drag over it to select",
            onclick: move |_| async move {
                let chosen = document::eval("return String(window.getSelection());").join::<String>().await;
                if chosen.is_ok_and(|text| text.trim().is_empty()) {
                    asked.set(Some(place));
                }
            },
            onkeydown: move |e| if e.key() == Key::Enter { asked.set(Some(place)) },
            "{text}"
        }
    }
}

#[component]
pub fn Dialog(place: Place) -> Element {
    let app: App = use_context();
    let mut asked = app.place;
    let mut copied = use_signal(|| None::<String>);
    let copy_text = move |text: String| {
        spawn(async move {
            if copy(text.clone()).await {
                copied.set(Some(text));
            } else {
                app.report("The address could not be copied. Select it with the mouse and press Ctrl+C.");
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
                match way_to(place, cfg!(windows)) {
                    Way::Page(address) => rsx! {
                        p {
                            if place.port.is_some_and(|p| !services::speaks_http(p) && !services::speaks_https(p)) {
                                "This port is not usually a web page. You can still try it in your browser."
                            } else {
                                "Go to this device in your browser?"
                            }
                        }
                        a { class: "button primary", href: "{address}", onmounted: focus, "Open {address}" }
                    },
                    Way::Program { button, path, argument } => rsx! {
                        p { "Go to this device?" }
                        button {
                            class: "primary",
                            onmounted: focus,
                            onclick: move |_| match start(path, &argument) {
                                Ok(()) => asked.set(None),
                                Err(error) => {
                                    asked.set(None);
                                    app.report(format!("Windows could not start {path}: {error}"));
                                }
                            },
                            "{button}"
                        }
                    },
                }
                div { class: "row spaced",
                    button { onclick: move |_| copy_text(place.ip.to_string()), "Copy address" }
                    if place.port.is_some() {
                        button { onclick: move |_| copy_text(place.to_string()), "Copy address and port" }
                    }
                    button { class: "push", onclick: move |_| asked.set(None), "Close" }
                }
                if let Some(text) = copied() {
                    p { class: "muted", role: "status", "Copied {text}" }
                }
            }
        }
    }
}

async fn focus(element: MountedEvent) {
    // Without focus the dialog still works with the mouse.
    let _ = element.set_focus(true).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_port_opens_with_what_fits() {
        let way = |ip: &str, port| way_to(Place { ip: ip.parse().unwrap(), port }, true);
        let page = |text: &str| Way::Page(text.into());
        assert_eq!(way("10.0.0.5", None), page("http://10.0.0.5/"));
        assert_eq!(way("fe80::1", None), page("http://[fe80::1]/"));
        assert_eq!(way("10.0.0.5", Some(443)), page("https://10.0.0.5:443/"));
        assert_eq!(way("10.0.0.5", Some(8080)), page("http://10.0.0.5:8080/"));
        assert!(matches!(way("10.0.0.5", Some(3389)), Way::Program { argument, .. } if argument == "/v:10.0.0.5:3389"));
        assert!(matches!(way("10.0.0.5", Some(445)), Way::Program { argument, .. } if argument == "\\\\10.0.0.5"));
    }
}
