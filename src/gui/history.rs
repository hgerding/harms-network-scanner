use std::path::PathBuf;

use chrono::{DateTime, Local, Utc};
use dioxus::prelude::*;
use harms_network_scanner_core::makers::Makers;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::{APP_NAME, Error, Liveness, PortState, ScanRecord, compare, report};

use super::device::Address;
use super::scan::{DeviceKind, Mac, OnlyOpen, Ports, SameDevice, ShowMacs, kind_text, mac_text};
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
    (Column::Open, "Open"),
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
        p { button { onclick: move |_| viewing.set(None), "← All scans" } }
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
        None => return rsx! { p { class: "muted", "Loading…" } },
        Some(Err(error)) => return rsx! { p { class: "note error", "{error}" } },
        Some(Ok(list)) => list.clone(),
    };
    if list.is_empty() {
        return rsx! { section { class: "panel", p { class: "muted", "No scans are saved yet. Start one on the Scan tab." } } };
    }
    let words = wanted.read().to_lowercase();
    list.retain(|s| {
        let text = format!("{} {} {} {} {}", local(s.started_at), s.name, s.site, s.status, s.targets).to_lowercase();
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
                h2 { "Saved scans" }
                input {
                    class: "search",
                    r#type: "search",
                    aria_label: "Search the saved scans",
                    placeholder: "Search name, site, target or date",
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
                    if chosen.read().len() == 2 { "Compare the two" } else { "Tick two scans to compare" }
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
                                "{label}"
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
                                    aria_label: "Compare scan {scan.id}",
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
                            td { class: "{scan.status}", "{scan.status}" }
                            td { "{scan.alive}" }
                            td { "{scan.open}" }
                            td {
                                div { class: "row",
                                    button { onclick: move |_| viewing.set(Some(View::Scan(scan.id))), "Open" }
                                    if deleting() == Some(scan.id) {
                                        button { class: "danger", onclick: { let delete = delete.clone(); move |_| delete(scan.id) }, "Really delete" }
                                        button { onclick: move |_| deleting.set(None), "Keep" }
                                    } else {
                                        button { onclick: move |_| deleting.set(Some(scan.id)), "Delete" }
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

fn export(scan: &ScanRecord, makers: &Makers, extension: &str) -> Result<PathBuf, Error> {
    let text = if extension == "csv" { report::scan_csv(scan, makers)? } else { report::json(scan)? };
    let path = downloads()?.join(format!("{APP_NAME}-scan-{}.{extension}", scan.summary.id));
    std::fs::write(&path, text)?;
    Ok(path)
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
    let mut saved = use_signal(|| None::<String>);
    let sorting = use_sorting();
    let (mut viewing, mut tab) = (app.viewing, app.tab);
    let guard = record.read();
    let (scan, previous) = match &*guard {
        None => return rsx! { p { class: "muted", "Loading…" } },
        Some(Err(error)) => return rsx! { p { class: "note error", "{error}" } },
        Some(Ok(pair)) => (&pair.0, pair.1),
    };
    let save = move |extension: &'static str| {
        if let Some(Ok((scan, _))) = &*record.read() {
            match export(scan, &app.makers.peek(), extension) {
                Ok(path) => saved.set(Some(format!("Saved to {}", path.display()))),
                Err(error) => app.report(error),
            }
        }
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
        let others = format!("{} closed, {} silent", h.count(PortState::Closed), h.count(PortState::Timeout));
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
                h2 { "Scan {s.id}: {s.name}" }
                if let Some(before) = previous {
                    button { class: "push", onclick: move |_| viewing.set(Some(View::Changes { before, after: id })), "What changed?" }
                }
                button { class: if previous.is_none() { "push" }, onclick: { let mut save = save; move |_| save("csv") }, "Export CSV" }
                button { onclick: { let mut save = save; move |_| save("json") }, "Export JSON" }
                button {
                    onclick: { let (settings, name) = (options.clone(), s.name.clone()); move |_| {
                        let known = app.config.read().profiles.contains_key(&name);
                        app.load(if known { &name } else { "" }, settings.clone());
                        tab.set(Tab::Scan);
                    } },
                    "Scan again…"
                }
            }
            if let Some(text) = saved() {
                p { class: "wrap", "{text}" }
            }
            div { class: "counts",
                span { class: "{s.status}", "{s.status}" }
                span { {local(s.started_at)} }
                if !s.site.is_empty() { span { "Site: {s.site}" } }
                span { b { "{alive.len()}" } " alive" }
                span { b { "{unknown}" } " silent" }
                span { b { "{down}" } " down" }
            }
            details {
                summary { "Settings used" }
                pre { class: "muted",
                    "targets      {s.targets}\n"
                    "tcp ports    {scan.snapshot.tcp_ports}\n"
                    "udp ports    {scan.snapshot.udp_ports}\n"
                    "method       {options.technique}, discovery {options.discovery}\n"
                    "timing       {options.timeout_ms} ms, {options.retries} retries, {options.concurrency} at once\n"
                    if !options.exclude.is_empty() { "left out     {options.exclude}\n" }
                    "interface    {scan.snapshot.outbound.clone().unwrap_or_default()}\n"
                    "started by   {s.trigger}, elevated: {scan.snapshot.elevated}, version {scan.snapshot.version}"
                }
            }
        }
        section { class: "panel table",
            if alive.is_empty() {
                p { class: "muted", "No host answered." }
            } else {
                div { class: "row",
                    OnlyOpen { hidden: not_shown }
                    ShowMacs {}
                    Search { sorting, hint: "Search these devices" }
                }
                table {
                    Heads { sorting, names: if hide { &["Address", "Name", "Kind of device", "Open ports", "Other ports"] } else { &["Address", "Name", "Kind of device", "MAC address", "Open ports", "Other ports"] } }
                    tbody {
                        for host in shown.iter().take(MOST_ROWS) {
                            tr { key: "{host.ip}",
                                td { class: "mono", title: "{host.reason}", Address { ip: host.ip } SameDevice { first: report::device_key(host.ip, &same).0, ip: host.ip } }
                                td { class: "wrap", {host.hostname.clone().unwrap_or_default()} }
                                DeviceKind { host: Some((**host).clone()) }
                                if !hide { Mac { mac: host.mac.clone(), reason: host.reason.clone() } }
                                td { Ports { ip: host.ip, open: host.open().cloned().collect::<Vec<_>>() } }
                                td { class: "muted",
                                    "{host.count(PortState::Closed)} closed, {host.count(PortState::Timeout)} silent"
                                    if !host.complete { ", stopped early" }
                                }
                            }
                        }
                    }
                }
            }
            if hidden > 0 {
                p { class: "muted", "{hidden} more hosts are not shown. The exports contain all of them." }
            }
        }
    }
}

#[component]
fn Changes(before: i64, after: i64) -> Element {
    let services: Services = use_context();
    let store = services.store.clone();
    let text = use_resource(move || {
        let store = store.clone();
        async move {
            blocking(move || {
                let diff = compare::compare(&store.scan(before)?, &store.scan(after)?);
                Ok(report::comparison_text(&diff))
            })
            .await
            .map_err(|e| e.to_string())
        }
    });
    rsx! {
        section { class: "panel",
            match &*text.read() {
                None => rsx! { p { class: "muted", "Comparing…" } },
                Some(Ok(text)) => rsx! { pre { "{text}" } },
                Some(Err(error)) => rsx! { p { class: "note error", "{error}" } },
            }
        }
    }
}
