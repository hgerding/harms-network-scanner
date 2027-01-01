use std::io::Write;
use std::path::PathBuf;

use chrono::{DateTime, Local, NaiveDate, Utc};
use dioxus::prelude::*;
use harms_network_scanner_core::backups;
use harms_network_scanner_core::export::{Format, Netbox, export};
use harms_network_scanner_core::history::profile_from;
use harms_network_scanner_core::makers::Makers;
use harms_network_scanner_core::plan;
use harms_network_scanner_core::runner::blocking;
use harms_network_scanner_core::store::Client;
use harms_network_scanner_core::tools;
use harms_network_scanner_core::{Error, HostReport, Liveness, PortState, ScanRecord, ScanSettings, compare, report};

use super::clients;
use super::device::{Address, List as Devices};
use super::language::t;
use super::scan::{CLICK_HINT, Check, DeviceKind, Mac, OnlyOpen, Ports, SameDevice, ShowMacs, kind_text, mac_text};
use super::send::{Choice, Send};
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
    let mut of_clients = app.of_clients;
    rsx! {
        div { class: "row switch", role: "group", aria_label: t("Whose scans"),
            button { class: if !of_clients() { "chosen" }, aria_pressed: !of_clients(), onclick: move |_| of_clients.set(false), {t("This computer")} }
            button { class: if of_clients() { "chosen" }, aria_pressed: of_clients(), onclick: move |_| of_clients.set(true), {t("Clients")} }
        }
        if of_clients() { clients::Page {} } else { Scans { viewing: app.viewing, client: None } }
    }
}

/// A list of scans and what opens from it: the person's own, or those of one client.
#[component]
pub fn Scans(viewing: Signal<Option<View>>, client: Option<Client>) -> Element {
    let mut viewing = viewing;
    let Some(view) = viewing() else { return rsx! { List { viewing, client } } };
    rsx! {
        p { button { onclick: move |_| viewing.set(None), {t("← All scans")} } }
        match view {
            View::Scan(id) => rsx! { Details { key: "{id}", id, viewing } },
            View::Changes { before, after } => rsx! { Changes { key: "{before}-{after}", before, after } },
        }
    }
}

#[component]
fn List(viewing: Signal<Option<View>>, client: Option<Client>) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let owner = client.as_ref().map(|client| client.id);
    let scans = use_resource(move || {
        (app.revision)();
        let store = store.clone();
        let read = move || owner.map_or_else(|| store.scans(MOST_ROWS), |id| store.client_scans(id, MOST_ROWS));
        async move { blocking(read).await.map_err(|e| e.to_string()) }
    });
    let mut chosen = use_signal(Vec::<i64>::new);
    let mut deleting = use_signal(|| None::<i64>);
    let mut viewing = viewing;
    let mut sending = use_signal(|| false);
    let mut cleaning = use_signal(|| false);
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
    // By time, because files of a client may be imported in any order.
    let started: Vec<_> = list.iter().map(|s| (s.id, s.started_at)).collect();
    if list.is_empty() && client.is_some() {
        return rsx! { section { class: "panel", p { class: "muted", {t("There are no scans of this client.")} } } };
    }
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
                h2 { {client.as_ref().map_or_else(|| t("Saved scans"), |client| client.name.clone())} }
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
                        pair.sort_by_key(|id| (started.iter().find(|s| s.0 == *id).map(|s| s.1), *id));
                        viewing.set(Some(View::Changes { before: pair[0], after: pair[1] }));
                    },
                    if chosen.read().len() == 2 { {t("Compare the two")} } else { {t("Tick two scans to compare")} }
                }
                button { onclick: move |_| sending.set(true), {t("Send scans…")} }
                button { aria_expanded: cleaning(), onclick: move |_| cleaning.toggle(), {t("Clean up…")} }
            }
            if sending() {
                Send { what: Choice::List(owner), ticked: chosen(), onclose: move |()| sending.set(false) }
            }
            if cleaning() {
                CleanUp { client: owner, onclose: move |()| cleaning.set(false) }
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
                                    aria_label: t(format!("Tick scan {}", scan.id)),
                                    checked: chosen.read().contains(&scan.id),
                                    onchange: move |e| {
                                        let mut chosen = chosen.write();
                                        chosen.retain(|id| *id != scan.id);
                                        if e.checked() {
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

/// Deletes the scans from before a day.
#[component]
fn CleanUp(client: Option<i64>, onclose: EventHandler) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let mut day = use_signal(|| None::<DateTime<Utc>>);
    let mut busy = use_signal(|| false);
    let mut told = use_signal(|| None::<String>);
    let count = day().map(|day| {
        (app.revision)();
        services.store.count_older(client, day).unwrap_or(0)
    });
    let delete = move |_| {
        let (store, backup) = (services.store.clone(), backups::new_name(&services.paths.database));
        async move {
            let Some(before) = day() else { return };
            busy.set(true);
            let place = backup.clone();
            match blocking(move || store.delete_older(client, before, &place)).await {
                Ok(gone) => {
                    day.set(None);
                    told.set(Some(format!("Deleted {}. The backup is {}.", report::scans(gone), backup.display())));
                    app.changed();
                }
                Err(error) => app.report(error),
            }
            busy.set(false);
        }
    };
    rsx! {
        div { class: "ask spaced",
            div { class: "row",
                label { class: "file", {t("Delete the scans from before")} " "
                    input {
                        r#type: "date",
                        oninput: move |e| {
                            told.set(None);
                            let start = e.value().parse::<NaiveDate>().ok().and_then(|day| day.and_hms_opt(0, 0, 0));
                            day.set(start.and_then(|time| time.and_local_timezone(Local).earliest()).map(|time| time.to_utc()));
                        },
                    }
                }
                if count.is_some_and(|count| count > 0) {
                    button { class: "danger", disabled: busy(), onclick: delete, {t("Really delete")} }
                }
                button { onclick: move |_| onclose.call(()), {t("Close")} }
            }
            match count {
                Some(0) => rsx! { p { {t("there are no scans from before that day")} } },
                Some(count) => rsx! { p { {t(format!("This deletes {}. A backup is saved first.", report::scans(count)))} } },
                None => rsx! { p { class: "muted", {t("Backups are listed under Settings, where you can restore or delete them.")} } },
            }
            if let Some(text) = told() {
                p { class: "wrap", role: "status", {t(text)} }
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

fn save(format: Format, scan: &ScanRecord, makers: &Makers, netbox: &Netbox) -> Result<PathBuf, Error> {
    let content = export(format, scan, makers, netbox, &|text| t(text))?;
    write_new(&format.file_name(scan.summary.id), &content)
}

/// Writes to the Downloads folder without replacing an earlier file, which may have been worked on since.
pub fn write_new(name: &str, content: &[u8]) -> Result<PathBuf, Error> {
    let folder = downloads()?;
    let (start, end) = name.rsplit_once('.').unwrap_or((name, ""));
    for number in 1..1000 {
        let name = if number == 1 { name.to_string() } else { format!("{start} ({number}).{end}") };
        let path = folder.join(name);
        match std::fs::File::create_new(&path) {
            Ok(mut file) => {
                file.write_all(content)?;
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
    let mut sending = use_signal(|| false);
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
            button {
                onclick: move |_| sending.set(true),
                b { {t("Send the scan…")} }
                span { class: "muted small-text", {t("To somebody with this program, by email")} }
            }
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
        if sending() {
            Send { what: Choice::Scan(id), ticked: Vec::new(), onclose: move |()| sending.set(false) }
        }
    }
}

#[component]
fn Details(id: i64, viewing: Signal<Option<View>>) -> Element {
    let app: App = use_context();
    let services: Services = use_context();
    let store = services.store.clone();
    let record = use_resource(move || {
        // Something may have been kept with the scan.
        (app.revision)();
        let store = store.clone();
        async move { blocking(move || Ok((store.scan(id)?, store.previous_scan(id)?))).await.map_err(|e| e.to_string()) }
    });
    let mut exporting = use_signal(|| false);
    let mut making = use_signal(|| false);
    let sorting = use_sorting();
    let (mut viewing, mut tab) = (viewing, app.tab);
    let guard = record.read();
    let (scan, previous) = match &*guard {
        None => return rsx! { p { class: "muted", {t("Loading…")} } },
        Some(Err(error)) => return rsx! { p { class: "note error", {t(error)} } },
        Some(Ok(pair)) => (&pair.0, pair.1),
    };
    let s = &scan.summary;
    let options = &scan.snapshot.settings;
    let devices = s.client.clone().map_or(Devices::Saved(id), Devices::Client);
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
                button { aria_expanded: making(), onclick: move |_| making.toggle(), {t("Make profile…")} }
                // The addresses of a client are other devices here.
                if s.client.is_none() {
                button {
                    onclick: { let (settings, name) = (options.clone(), s.name.clone()); move |_| {
                        let known = app.config.read().profiles.contains_key(&name);
                        app.load(if known { &name } else { "" }, settings.clone());
                        tab.set(Tab::Scan);
                    } },
                    {t("Scan again…")}
                }
                }
            }
            if making() {
                MakeProfile { settings: profile_from(scan), known: s.name.clone(), from_client: s.client.is_some(), onclose: move |()| making.set(false) }
            }
            if exporting() {
                Exports { id, site: s.site.clone() }
            }
            if let Some(client) = &s.client {
                p { class: "note", {t(format!("This is the network of {client}. Where you are now, the same addresses can be other devices."))} }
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
        if !scan.checks.is_empty() {
            Checks { checks: scan.checks.clone() }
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
                p { class: "muted", {t(CLICK_HINT)} }
                table {
                    Heads { sorting, names: if hide { &["Address", "Name", "Kind of device", "Open ports", "Other ports"] } else { &["Address", "Name", "Kind of device", "MAC address", "Open ports", "Other ports"] } }
                    tbody {
                        for host in shown.iter().take(MOST_ROWS) {
                            tr { key: "{host.ip}",
                                td { class: "mono", title: t(&host.reason), Address { ip: host.ip, name: host.hostname.clone().unwrap_or_default(), mac: host.mac.clone().unwrap_or_default(), list: devices.clone() } SameDevice { first: report::device_key(host.ip, &same).0, ip: host.ip } }
                                td { class: "wrap", {host.hostname.clone().unwrap_or_default()} }
                                DeviceKind { host: Some((**host).clone()) }
                                if !hide { Mac { mac: host.mac.clone(), reason: host.reason.clone() } }
                                td { Ports { ip: host.ip, open: host.open().cloned().collect::<Vec<_>>(), name: host.hostname.clone().unwrap_or_default(), list: devices.clone() } }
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

/// What was asked about the devices of a scan and kept.
#[component]
fn Checks(checks: Vec<tools::Check>) -> Element {
    let app: App = use_context();
    let store = use_context::<Services>().store;
    let mut deleting = use_signal(|| None::<i64>);
    rsx! {
        section { class: "panel",
            h2 { {t("Kept checks")} }
            for check in checks {
                details { key: "{check.id}", class: "kept",
                    summary {
                        b { {t(check_name(check.kind))} } " "
                        span { class: "mono", "{check.target}" }
                        if let Some(server) = check.server { " " {t(format!("asked at {server}"))} }
                        span { class: "muted", " {local(check.at)}" }
                    }
                    if !check.summary.is_empty() { p { class: "lines", {super::device::each_line(&check.summary)} } }
                    if !check.text.is_empty() { pre { class: "answer", "{check.text}" } }
                    div { class: "row",
                        if deleting() == Some(check.id) {
                            button {
                                class: "danger",
                                onclick: { let store = store.clone(); move |_| {
                                    deleting.set(None);
                                    match store.delete_check(check.id) {
                                        Ok(()) => app.changed(),
                                        Err(error) => app.report(error),
                                    }
                                } },
                                {t("Really delete")}
                            }
                            button { onclick: move |_| deleting.set(None), {t("Keep")} }
                        } else {
                            button { onclick: move |_| deleting.set(Some(check.id)), {t("Delete")} }
                        }
                    }
                }
            }
        }
    }
}

fn check_name(kind: tools::Kind) -> &'static str {
    match kind {
        tools::Kind::Ping => "Ping",
        tools::Kind::Traceroute => "Trace route",
        tools::Kind::Dns => "DNS lookup",
        tools::Kind::Whois => "Whois",
        _ => "",
    }
}

/// Turns the settings of a scan into a profile, such as for a colleague on the same network.
#[component]
fn MakeProfile(settings: ScanSettings, known: String, from_client: bool, onclose: EventHandler) -> Element {
    let app: App = use_context();
    let mut name = use_signal(|| known.clone());
    let mut saved = use_signal(|| None::<String>);
    let mut tab = app.tab;
    let wanted = name.read().trim().to_string();
    let taken = app.config.read().profiles.contains_key(&wanted);
    let targets = settings.targets.clone();
    let adapters = app.adapters.read().clone();
    let suggested = plan::adapter_for(&targets, &adapters).map(|adapter| adapter.name.clone());
    let usual = adapters.iter().find(|adapter| adapter.default).map(|adapter| adapter.name.clone());
    let mut picked = use_signal(|| None::<String>);
    let adapter = picked().or_else(|| suggested.clone()).unwrap_or_default();
    let chosen = adapter.clone();
    let save = move |_| {
        let mut settings = settings.clone();
        if from_client {
            settings.interface.clone_from(&chosen);
        }
        if let Err(error) = plan::describe(&settings) {
            return app.report(error);
        }
        let name = name.peek().trim().to_string();
        if app.update_config(|c| c.set_profile(&name, settings)) {
            saved.set(Some(name));
        }
    };
    rsx! {
        div { class: "ask spaced",
            if let Some(name) = saved() {
                div { class: "row",
                    span { role: "status", {t(format!("Saved \"{name}\"."))} }
                    button { onclick: move |_| tab.set(Tab::Profiles), {t("Profiles and schedules")} }
                    button { onclick: move |_| onclose.call(()), {t("Close")} }
                }
            } else {
                p { class: "wrap", {t(format!("The profile gets all settings of this scan and scans {targets}. Nothing is scanned until you start it."))} }
                if from_client {
                    label { class: "field",
                        span { {t("Send from adapter")} }
                        select { id: "profile-adapter", onchange: move |e| picked.set(Some(e.value())),
                            option { value: "", selected: adapter.is_empty(), {t("Automatic")} }
                            for one in adapters.iter().filter(|one| one.up && !one.loopback) {
                                option { key: "{one.name}", value: "{one.name}", selected: one.name == adapter, {one.with_range()} }
                            }
                        }
                    }
                    p { class: "note info",
                        {t("The adapter of the other computer is not used, because this computer has its own.")} " "
                        if let Some(name) = &suggested {
                            {t(format!("\"{name}\" is suggested, because these addresses are on its network."))}
                        } else if let Some(name) = &usual {
                            {t(format!("No adapter here is on that network now, so the one with the gateway is used: \"{name}\"."))}
                        } else {
                            {t("No adapter here is on that network now.")}
                        }
                    }
                }
                div { class: "row",
                    input { id: "profile-name", aria_label: t("Name for the new profile"), placeholder: t("Name for the new profile"), initial_value: "{known}", oninput: move |e| name.set(e.value()) }
                    button { class: "primary", disabled: wanted.is_empty() || taken, onclick: save, {t("Save")} }
                    button { onclick: move |_| onclose.call(()), {t("Cancel")} }
                }
                if taken {
                    p { class: "muted", {t("You already have a profile with this name. Choose another one.")} }
                }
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
