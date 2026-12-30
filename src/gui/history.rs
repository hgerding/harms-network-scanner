use std::io::Write;
use std::path::PathBuf;

use chrono::{DateTime, Local, Utc};
use dioxus::prelude::*;
use harms_network_scanner_core::export::{Format, Netbox, export};
use harms_network_scanner_core::makers::Makers;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{Error, HostReport, Liveness, PortState, ScanRecord, compare, report};

use super::device::Address;
use super::language::t;
use super::scan::{Check, DeviceKind, Mac, OnlyOpen, Ports, SameDevice, ShowMacs, kind_text, mac_text};
use super::table::{Heads, Search, use_sorting};
use super::{App, Services, Tab};

const MOST_ROWS: usize = 500;

#[derive(Clone, Copy, PartialEq)]
pub enum View {
    Scan(i64),
    Changes { before: i64, after: i64 },
}

#[derive(Clone, Copy, PartialEq)]
enum Column {
    Started,
    Name,
    Site,
    Status,
    Alive,
    Open,
}

const COLUMNS: [(Column, &str); 6] = [
    (Column::Started, "Started"),
    (Column::Name, "Name"),
    (Column::Site, "Site"),
    (Column::Status, "Status"),
    (Column::Alive, "Alive"),
    (Column::Open, "Open ports"),
];

pub fn local(time: DateTime<Utc>) -> String {
    time.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

#[component]
pub fn Page() -> Element {
    let app: App = use_context();
    let mut viewing = app.viewing;
    let Some(view) = viewing() else { return rsx! { List {} } };
    rsx! {
        p { button { onclick: move |_| viewing.set(None), {t("← All scans")} } }
        match view {
            View::Scan(id) => rsx! { Details { key: "{id}", id } },
            View::Changes { before, after } => rsx! { Changes { key: "{before}-{after}", before, after } },
        }
    }
}

#[component]
fn List() -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let scans = use_resource(move || {
        (app.revision)();
        let store = store.clone();
        async move { blocking(move || store.scans(MOST_ROWS)).await.map_err(|e| e.to_string()) }
    });
    let mut chosen = use_signal(Vec::<i64>::new);
    let mut deleting = use_signal(|| None::<i64>);
    let mut viewing = app.viewing;
    let delete = move |id: i64| {
        let store = services.store.clone();
        async move {
            deleting.set(None);
            match blocking(move || store.delete_scan(id)).await {
                Ok(()) => {
                    chosen.write().retain(|c| *c != id);
                    app.changed();
                }
                Err(error) => app.report(error),
            }
        }
    };
    let mut sorted = use_signal(|| (Column::Started, true));
    let mut wanted = use_signal(String::new);
    let mut list = match &*scans.read() {
        None => return rsx! { p { class: "muted", {t("Loading…")} } },
        Some(Err(error)) => return rsx! { p { class: "note error", {t(error)} } },
        Some(Ok(list)) => list.clone(),
    };
    if list.is_empty() {
        return rsx! { section { class: "panel", p { class: "muted", {t("No scans are saved yet. Start one on the Scan tab.")} } } };
    }
    let words = wanted.read().to_lowercase();
    list.retain(|s| {
        let text = format!("{} {} {} {} {}", local(s.started_at), s.name, s.site, t(s.status.to_string()), s.targets)
            .to_lowercase();
        words.split_whitespace().all(|word| text.contains(word))
    });
    let (column, down) = sorted();
    list.sort_by(|a, b| {
        let order = match column {
            Column::Started => a.started_at.cmp(&b.started_at),
            Column::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            Column::Site => a.site.to_lowercase().cmp(&b.site.to_lowercase()),
            Column::Status => a.status.to_string().cmp(&b.status.to_string()),
            Column::Alive => a.alive.cmp(&b.alive),
            Column::Open => a.open.cmp(&b.open),
        };
        // Equal ones stay with the newest first.
        (if down { order.reverse() } else { order }).then(b.id.cmp(&a.id))
    });
    rsx! {
        section { class: "panel table",
            div { class: "row",
                h2 { {t("Saved scans")} }
                input {
                    class: "search",
                    r#type: "search",
                    aria_label: t("Search the saved scans"),
                    placeholder: t("Search name, site, target or date"),
                    oninput: move |e| wanted.set(e.value()),
                }
                button {
                    class: "push",
                    disabled: chosen.read().len() != 2,
                    onclick: move |_| {
                        let mut pair = chosen();
                        pair.sort();
                        viewing.set(Some(View::Changes { before: pair[0], after: pair[1] }));
                    },
                    if chosen.read().len() == 2 { {t("Compare the two")} } else { {t("Tick two scans to compare")} }
                }
            }
            table {
                thead { tr {
                    th { "" }
                    for (which, label) in COLUMNS {
                        th { aria_sort: if column != which { "none" } else if down { "descending" } else { "ascending" },
                            button {
                                class: "sort",
                                onclick: move |_| {
                                    // Text starts at A; dates and numbers start with the most.
                                    let first = !matches!(which, Column::Name | Column::Site | Column::Status);
                                    sorted.set((which, if column == which { !down } else { first }));
                                },
                                {t(label)}
                                if column == which { if down { " ▼" } else { " ▲" } }
                            }
                        }
                    }
                    th { "" }
                } }
                tbody {
                    for scan in list {
                        tr { key: "{scan.id}",
                            td {
                                input {
                                    r#type: "checkbox",
                                    aria_label: t(format!("Compare scan {}", scan.id)),
                                    checked: chosen.read().contains(&scan.id),
                                    onchange: move |e| {
                                        let mut chosen = chosen.write();
                                        chosen.retain(|id| *id != scan.id);
                                        if e.checked() {
                                            // A third tick replaces the oldest one.
                                            if chosen.len() == 2 { chosen.remove(0); }
                                            chosen.push(scan.id);
                                        }
                                    },
                                }
                            }
                            td { {local(scan.started_at)} }
                            td { class: "wrap", "{scan.name}" }
                            td { "{scan.site}" }
                            td { class: "{scan.status}", {t(scan.status.to_string())} }
                            td { "{scan.alive}" }
                            td { "{scan.open}" }
                            td {
                                div { class: "row",
                                    button { onclick: move |_| viewing.set(Some(View::Scan(scan.id))), {t("Open")} }
                                    if deleting() == Some(scan.id) {
                                        button { class: "danger", onclick: { let delete = delete.clone(); move |_| delete(scan.id) }, {t("Really delete")} }
                                        button { onclick: move |_| deleting.set(None), {t("Keep")} }
                                    } else {
                                        button { onclick: move |_| deleting.set(Some(scan.id)), {t("Delete")} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The person's Downloads folder, or the home folder where there is none.
pub fn downloads() -> Result<PathBuf, Error> {
    let folder = directories::UserDirs::new()
        .and_then(|dirs| dirs.download_dir().map(PathBuf::from).or_else(|| Some(dirs.home_dir().to_path_buf())))
        .ok_or_else(|| Error::Config("could not find your Downloads folder".into()))?;
    std::fs::create_dir_all(&folder)?;
    Ok(folder)
}

/// What each file is good for.
fn purpose(format: Format) -> String {
    match format {
        Format::Csv => t("Every port in a row of its own, for spreadsheets and scripts"),
        Format::Json => t("Everything the scan knows, for scripts"),
        Format::Excel => t("Devices and open ports on pages of their own, with filters"),
        Format::Pdf => t("A report to print or send"),
        Format::Html => t("The same report for the browser, in one file"),
        Format::Markdown => t("The same report for notes and wikis"),
        Format::Addresses => t("One address on each line, for any program"),
        Format::Nmap => t("For programs that read the results of Nmap"),
        Format::NetboxAddresses => t("The addresses with their names"),
        Format::NetboxDevices => t("Asks for the site, role and type, because a scan cannot know them"),
        Format::NetboxServices => t("The open ports. Import the devices first."),
        Format::Zabbix => t("The devices as hosts, ready for your templates"),
        Format::Ansible => t("The devices as hosts, with groups for SSH, WinRM and web"),
    }
}

/// Writes the file without replacing an earlier one, which may have been worked on since.
fn save(format: Format, scan: &ScanRecord, makers: &Makers, netbox: &Netbox) -> Result<PathBuf, Error> {
    let content = export(format, scan, makers, netbox, &|text| t(text))?;
    let (folder, name) = (downloads()?, format.file_name(scan.summary.id));
    let (start, end) = name.rsplit_once('.').unwrap_or((&name, ""));
    for number in 1..1000 {
        let name = if number == 1 { name.clone() } else { format!("{start} ({number}).{end}") };
        let path = folder.join(name);
        match std::fs::File::create_new(&path) {
            Ok(mut file) => {
                file.write_all(&content)?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::Config("there are too many exports of this scan in your Downloads folder".into()))
}

/// The list behind "Export as…".
#[component]
fn Exports(id: i64, site: String) -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let mut saved = use_signal(|| None::<PathBuf>);
    let mut asking = use_signal(|| false);
    let mut netbox = use_signal(|| Netbox { site, ..Netbox::default() });
    let mut write = move |format| {
        let done = store.scan(id).and_then(|scan| save(format, &scan, &app.makers.peek(), &netbox.peek()));
        match done {
            Ok(path) => saved.set(Some(path)),
            Err(error) => app.report(error),
        }
    };
    let open = move |_| {
        let folder = saved.peek().as_ref().and_then(|path| path.parent().map(PathBuf::from));
        if let Some(Err(error)) = folder.map(|folder| super::device::show_folder(&folder)) {
            app.report(error);
        }
    };
    rsx! {
        div { class: "exports",
            for format in Format::ALL {
                button {
                    key: "{format.word()}",
                    onclick: {
                        let mut write = write.clone();
                        move |_| {
                            saved.set(None);
                            asking.set(format == Format::NetboxDevices);
                            if format != Format::NetboxDevices {
                                write(format);
                            }
                        }
                    },
                    b { {t(format.name())} }
                    span { class: "muted small-text", {purpose(format)} }
                }
            }
        }
        if asking() {
            p { {t("NetBox wants these names for every device. Each has to exist in your NetBox already, spelled the same. You can change them there afterwards.")} }
            div { class: "row",
                input { aria_label: t("Site"), placeholder: t("Site"), initial_value: "{netbox.peek().site}", oninput: move |e| netbox.write().site = e.value() }
                input { aria_label: t("Device role"), placeholder: t("Device role"), initial_value: "{netbox.peek().role}", oninput: move |e| netbox.write().role = e.value() }
                input { aria_label: t("Manufacturer"), placeholder: t("Manufacturer"), initial_value: "{netbox.peek().manufacturer}", oninput: move |e| netbox.write().manufacturer = e.value() }
                input { aria_label: t("Device type"), placeholder: t("Device type"), initial_value: "{netbox.peek().device_type}", oninput: move |e| netbox.write().device_type = e.value() }
                button { class: "primary", onclick: move |_| write(Format::NetboxDevices), {t("Save the file")} }
            }
        }
        if let Some(path) = saved() {
            div { class: "row spaced",
                span { class: "wrap", {t(format!("Saved to {}", path.display()))} }
                button { onclick: open, {t("Open the folder")} }
            }
        }
    }
}

#[component]
fn Details(id: i64) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let record = use_resource(move || {
        let store = store.clone();
        async move { blocking(move || Ok((store.scan(id)?, store.previous_scan(id)?))).await.map_err(|e| e.to_string()) }
    });
    let mut exporting = use_signal(|| false);
    let sorting = use_sorting();
    let (mut viewing, mut tab) = (app.viewing, app.tab);
    let guard = record.read();
    let (scan, previous) = match &*guard {
        None => return rsx! { p { class: "muted", {t("Loading…")} } },
        Some(Err(error)) => return rsx! { p { class: "note error", {t(error)} } },
        Some(Ok(pair)) => (&pair.0, pair.1),
    };
    let s = &scan.summary;
    let options = &scan.snapshot.settings;
    let alive: Vec<_> = scan.results.iter().filter(|h| h.liveness == Liveness::Alive).collect();
    let only_open = app.config.read().only_open;
    let hide = app.config.read().hide_makers;
    let shown: Vec<_> = alive.iter().filter(|h| !only_open || h.open().next().is_some()).collect();
    let unknown = scan.results.iter().filter(|h| h.liveness == Liveness::Unknown).count();
    let down = scan.results.iter().filter(|h| h.liveness == Liveness::Down).count();
    let not_shown = alive.len() - shown.len();
    let macs = alive.iter().filter_map(|h| Some((h.ip, h.mac.clone()?))).collect();
    let same = report::same_device(&macs);
    let mut shown = shown;
    shown.sort_by_key(|h| report::device_key(h.ip, &same));
    let shown = sorting.apply(shown, |h| {
        let open: Vec<_> = h
            .open()
            .map(|p| {
                format!("{} {} {}", p.label(), p.service.as_deref().unwrap_or(""), p.banner.as_deref().unwrap_or(""))
            })
            .collect();
        let others = others(h);
        let mut cells =
            vec![h.ip.to_string(), h.hostname.clone().unwrap_or_default(), kind_text(Some(h), &app.makers.read())];
        if !hide {
            cells.push(mac_text(h.mac.as_deref(), &app.makers.read()));
        }
        cells.extend([open.join(" "), others]);
        cells
    });
    let hidden = shown.len().saturating_sub(MOST_ROWS);
    rsx! {
        section { class: "panel",
            div { class: "row",
                h2 { {t(format!("Scan {}: {}", s.id, s.name))} }
                if let Some(before) = previous {
                    button { class: "push", onclick: move |_| viewing.set(Some(View::Changes { before, after: id })), {t("What changed?")} }
                }
                button {
                    class: if previous.is_none() { "push" },
                    aria_expanded: exporting(),
                    onclick: move |_| exporting.toggle(),
                    {t("Export as…")}
                }
                button {
                    onclick: { let (settings, name) = (options.clone(), s.name.clone()); move |_| {
                        let known = app.config.read().profiles.contains_key(&name);
                        app.load(if known { &name } else { "" }, settings.clone());
                        tab.set(Tab::Scan);
                    } },
                    {t("Scan again…")}
                }
            }
            if exporting() {
                Exports { id, site: s.site.clone() }
            }
            div { class: "counts",
                span { class: "{s.status}", {t(s.status.to_string())} }
                span { {local(s.started_at)} }
                if !s.site.is_empty() { span { {t(format!("Site: {}", s.site))} } }
                span { b { "{alive.len()}" } " " {t("alive")} }
                span { b { "{unknown}" } " " {t("silent")} }
                span { b { "{down}" } " " {t("down")} }
            }
            details {
                summary { {t("Settings used")} }
                table { class: "used",
                    tbody {
                        for (what, value) in used(scan) {
                            tr { td { class: "muted", {t(what)} } td { class: "mono wrap", "{value}" } }
                        }
                    }
                }
            }
        }
        section { class: "panel table",
            if alive.is_empty() {
                p { class: "muted", {t("No host answered.")} }
            } else {
                div { class: "row",
                    OnlyOpen { hidden: not_shown }
                    ShowMacs {}
                    Search { sorting, hint: t("Search these devices") }
                }
                table {
                    Heads { sorting, names: if hide { &["Address", "Name", "Kind of device", "Open ports", "Other ports"] } else { &["Address", "Name", "Kind of device", "MAC address", "Open ports", "Other ports"] } }
                    tbody {
                        for host in shown.iter().take(MOST_ROWS) {
                            tr { key: "{host.ip}",
                                td { class: "mono", title: t(&host.reason), Address { ip: host.ip } SameDevice { first: report::device_key(host.ip, &same).0, ip: host.ip } }
                                td { class: "wrap", {host.hostname.clone().unwrap_or_default()} }
                                DeviceKind { host: Some((**host).clone()) }
                                if !hide { Mac { mac: host.mac.clone(), reason: host.reason.clone() } }
                                td { Ports { ip: host.ip, open: host.open().cloned().collect::<Vec<_>>() } }
                                td { class: "muted",
                                    {others(host)}
                                }
                            }
                        }
                    }
                }
            }
            if hidden > 0 {
                p { class: "muted", {t(format!("{hidden} more hosts are not shown. The exports contain all of them."))} }
            }
        }
    }
}

/// The settings of a scan, as a name and a value each.
fn used(scan: &ScanRecord) -> Vec<(&'static str, String)> {
    let (snapshot, options) = (&scan.snapshot, &scan.snapshot.settings);
    let mut used = vec![
        ("Targets", scan.summary.targets.clone()),
        ("TCP ports", t(&snapshot.tcp_ports)),
        ("UDP ports", t(&snapshot.udp_ports)),
        ("TCP method", options.technique.to_string()),
        ("Find hosts", options.discovery.to_string()),
        ("Timeout (ms)", options.timeout_ms.to_string()),
        ("Retries", options.retries.to_string()),
        ("Probes at once", options.concurrency.to_string()),
        ("Leave out", options.exclude.clone()),
        ("Adapter", snapshot.outbound.clone().unwrap_or_default()),
        ("Started by", t(&scan.summary.trigger)),
        ("Administrator rights", t(if snapshot.elevated { "yes" } else { "no" })),
        ("Version of the program", snapshot.version.clone()),
    ];
    used.retain(|(_, value)| !value.is_empty());
    used
}

fn others(host: &HostReport) -> String {
    let early = if host.complete { "" } else { ", stopped early" };
    let (closed, silent) = (host.count(PortState::Closed), host.count(PortState::Timeout));
    t(format!("{closed} closed, {silent} silent{early}"))
}

/// A line of the comparison, whose parts stand two spaces apart. Names and greetings stay as they are.
fn compared(line: &str) -> String {
    let part = |(index, part): (usize, &str)| match part.split_once(" -> ") {
        Some((old, new)) => match old.split_once(": ") {
            Some((what, old)) => format!("{}: {} -> {}", t(what), t(old), t(new)),
            None => format!("{} -> {}", t(old), t(new)),
        },
        None if index < 2 || part.starts_with("open: ") => t(part),
        None => part.to_string(),
    };
    line.split("  ").enumerate().map(part).collect::<Vec<_>>().join("  ")
}

#[component]
fn Changes(before: i64, after: i64) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let texts = use_memo(move || app.config.read().text_changes);
    let text = use_resource(move || {
        let texts = texts();
        let store = store.clone();
        async move {
            blocking(move || {
                let diff = compare::compare(&store.scan(before)?, &store.scan(after)?);
                Ok(report::comparison_text(&diff, texts))
            })
            .await
            .map_err(|e| e.to_string())
        }
    });
    rsx! {
        section { class: "panel",
            Check {
                label: t("Also show changed texts of services"),
                checked: texts(),
                onchange: move |on| {
                    app.update_config(|c| {
                        c.text_changes = on;
                        Ok(())
                    });
                },
            }
            p { class: "muted", {t("Such as the greeting of an FTP server, which may hold the time. Ports that open or close, devices that come or go, and another kind of service on a port always show.")} }
            match &*text.read() {
                None => rsx! { p { class: "muted", {t("Comparing…")} } },
                Some(Ok(text)) => rsx! { pre { {text.lines().map(compared).collect::<Vec<_>>().join("\n")} } },
                Some(Err(error)) => rsx! { p { class: "note error", {t(error)} } },
            }
        }
    }
}
