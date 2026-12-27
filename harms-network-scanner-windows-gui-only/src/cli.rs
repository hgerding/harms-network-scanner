//! The command line. Results go to stdout, everything else to stderr, so output can be piped.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use harms_network_scanner_windows_gui_only::Proto;
use harms_network_scanner_windows_gui_only::backups::Kind;
use harms_network_scanner_windows_gui_only::json::Json;
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::ports::LISTS;
use harms_network_scanner_windows_gui_only::runner::{self, Finished};
use harms_network_scanner_windows_gui_only::settings::{Paths, Settings};
use harms_network_scanner_windows_gui_only::store::Store;
use harms_network_scanner_windows_gui_only::time::Time;
use harms_network_scanner_windows_gui_only::{
    APP_NAME, Cancel, Error, NOTICE, ScanEvent, ScanSettings, ScanStatus, TERMS, backups, compare, ipv6, net, object,
    plan, report, sys,
};

use crate::args::{self, Args};
use crate::{guide, outside};

const USAGE: u8 = 2;
/// What shells use for a program ended by Ctrl-C.
const STOPPED: u8 = 130;

/// Every failure ends up as one line for the person.
struct Failure {
    text: String,
    code: u8,
}

type Result<T> = std::result::Result<T, Failure>;

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self { text: error.to_string(), code: 1 }
    }
}

/// The argument reader reports its problems as plain text.
impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self { text, code: USAGE }
    }
}

pub fn usage(reason: &str) -> ExitCode {
    eprintln!("error: {reason}\nRun \"{APP_NAME} --help\" to see what is possible.");
    ExitCode::from(USAGE)
}

pub fn run(args: &Args) -> ExitCode {
    match dispatch(args) {
        Ok(code) => ExitCode::from(code),
        Err(failure) if failure.code == USAGE => usage(&failure.text),
        Err(failure) => {
            eprintln!("error: {}", failure.text);
            ExitCode::from(failure.code)
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Output {
    Table,
    Json,
    Csv,
}

fn output(args: &Args, csv: bool) -> Result<Output> {
    match args.get("output") {
        None | Some("table") => Ok(Output::Table),
        Some("json") => Ok(Output::Json),
        Some("csv") if csv => Ok(Output::Csv),
        Some("csv") => Err("this command has no CSV form; use table or json".to_string().into()),
        Some(other) => Err(format!("\"{other}\" is not an output form").into()),
    }
}

/// Asks on the terminal. Without one, for example in a scheduled task, the answer is no at once.
fn confirmed(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).map_err(Error::Io)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// The settings, with a word about each mistake in them. A scan must not stop to ask about it.
fn saved(paths: &Paths) -> Result<Settings> {
    let (settings, report) = Settings::read(&paths.settings)?;
    if !report.problems.is_empty() {
        eprintln!("Mistakes in {}:", paths.settings.display());
        for problem in &report.problems {
            eprintln!("  line {}: {}", problem.line, problem.text);
        }
        eprintln!("To go through them, run: settings check\n");
    }
    Ok(settings)
}

fn check_settings(path: &Path, yes: bool) -> Result<u8> {
    let (settings, report) = Settings::read(path)?;
    for line in report.lines() {
        eprintln!("{line}");
    }
    let mut left = report.can_correct();
    if !left && report.problems.is_empty() {
        eprintln!("{}: every setting is in order.", path.display());
    }
    if left {
        let question = "Write the file anew with the defaults for these? A copy of the file is kept.";
        if yes || confirmed(question)? {
            let copy = Settings::correct(path)?;
            eprintln!("Done.{}", copy.map_or(String::new(), |c| format!(" Copy of the old file: {}", c.display())));
            left = false;
        } else {
            eprintln!("Nothing was changed. To write the file anew with the defaults, add --yes.");
        }
    }
    for aside in &settings.aside {
        eprintln!("The {} \"{}\" stays as you typed it. Correct it in {}.", aside.title(), aside.name, path.display());
    }
    Ok(u8::from(left || !settings.aside.is_empty()))
}

/// Every option is optional, so a profile can supply what the command line leaves out.
fn scan_settings(args: &Args, targets: &[String], saved: &Settings) -> Result<ScanSettings> {
    let mut s = match args.get("profile") {
        Some(name) => saved.profile(name)?.clone(),
        None => ScanSettings::default(),
    };
    let mut targets = targets.join("\n");
    if let Some(path) = args.get("targets-file") {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Failure { text: format!("could not read {path}: {e}"), code: 1 })?;
        targets = format!("{targets}\n{text}");
    }
    if !targets.trim().is_empty() {
        s.targets = targets.trim().to_string();
    }
    if let Some(name) = args.get("port-list") {
        let ports = saved.port_list(name)?;
        (s.tcp, s.udp) = (ports.tcp, ports.udp);
    }
    for (name, slot) in [
        ("exclude", &mut s.exclude),
        ("ports", &mut s.tcp),
        ("udp", &mut s.udp),
        ("interface", &mut s.interface),
        ("site", &mut s.site),
        ("notes", &mut s.notes),
    ] {
        if let Some(value) = args.get(name) {
            *slot = match name {
                "ports" => saved.ports_or_list(value, Proto::Tcp),
                "udp" => saved.ports_or_list(value, Proto::Udp),
                _ => value.to_string(),
            };
        }
    }
    // A profile and --exclude already say what to leave out.
    let decided = ["profile", "exclude"].iter().any(|name| args.get(name).is_some());
    if !decided && !args.has("include-gateway") && !saved.include_gateway {
        s.exclude = plan::gateway_among(&s.targets, &s.interface, &net::interfaces()?);
    }
    fn put<T>(slot: &mut T, value: Option<T>) {
        if let Some(value) = value {
            *slot = value;
        }
    }
    put(&mut s.technique, args.get("technique").map(str::parse).transpose()?);
    put(&mut s.discovery, args.get("discovery").map(str::parse).transpose()?);
    put(&mut s.concurrency, args.number("concurrency")?);
    put(&mut s.timeout_ms, args.number("timeout")?);
    put(&mut s.retries, args.number("retries")?);
    put(&mut s.rate, args.number("rate")?);
    s.scan_unknown = (s.scan_unknown || args.has("scan-unknown")) && !args.has("skip-unknown");
    s.banners &= !args.has("no-banners");
    s.resolve_names &= !args.has("no-names");
    Ok(s)
}

fn minutes(text: &str) -> std::result::Result<u32, String> {
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let unit = match &text[split..] {
        "m" => 1,
        "h" => 60,
        "d" => 1440,
        _ => return Err("use a number with m, h or d, such as 30m, 6h or 1d".into()),
    };
    text[..split]
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|m| (1..=525_600).contains(m))
        .ok_or_else(|| "the interval must be between 1m and 365d".into())
}

/// Ends quietly when the reader has gone, as in `history | head`.
fn print(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(Failure { text: format!("could not write the result: {e}"), code: 1 })
        }
        _ => Ok(()),
    }
}

fn id(text: &str) -> Result<i64> {
    text.parse().map_err(|_| format!("\"{text}\" is not a number from the list").into())
}

fn dispatch(args: &Args) -> Result<u8> {
    if args.has("version") {
        print(&format!("{APP_NAME} {}\n{TERMS}\n", env!("CARGO_PKG_VERSION")))?;
        return Ok(0);
    }
    if args.has("help") {
        print(&format!("{}\n{NOTICE}\n", args::help(args.command, APP_NAME)))?;
        return Ok(0);
    }
    let paths = Paths::find(args.get("data-dir").map(Path::new))?;
    let saved = || saved(&paths);
    let store = || Store::open(&paths.database);
    match args.command {
        "" => {
            eprintln!("{}\n{NOTICE}", args::help("", APP_NAME));
            return Ok(USAGE);
        }
        "gui" => {
            return Err(Failure { text: "the window exists on Windows only; see --help for commands".into(), code: 1 });
        }
        "guide" => {
            let topic = args.words.join(" ");
            let text = guide::read(&topic).ok_or_else(|| {
                Error::Invalid(format!("the guide has no topic \"{topic}\"; type \"guide\" to see them"))
            })?;
            print(&text)?;
        }
        "scan" if !args.has("describe") => return scan(args, &paths),
        "scan" | "describe" => {
            let output = output(args, false)?;
            let plan = plan::describe(&scan_settings(args, &args.words, &saved()?)?)?;
            print(&if output == Output::Json { Json::from(&plan).pretty() } else { report::plan_text(&plan) })?;
        }
        "interfaces" => interfaces(output(args, false)?)?,
        "find-ipv6" => find_ipv6(&paths, args.get("interface").unwrap_or_default(), output(args, false)?)?,
        "history" => {
            let output = output(args, false)?;
            let scans = store()?.scans(args.number("limit")?.unwrap_or(20))?;
            if output == Output::Json {
                print(&scans.iter().collect::<Json>().pretty())?;
            } else {
                let rows: Vec<Vec<String>> = scans
                    .iter()
                    .map(|s| {
                        vec![
                            if s.original { format!("{}*", s.id) } else { s.id.to_string() },
                            s.started_at.local(),
                            s.status.to_string(),
                            s.alive.to_string(),
                            s.open.to_string(),
                            s.site.clone(),
                            s.name.clone(),
                        ]
                    })
                    .collect();
                print(&report::table(&["ID", "STARTED", "STATUS", "ALIVE", "OPEN", "SITE", "NAME"], &rows))?;
                if scans.iter().any(|s| s.original) {
                    print("\n* the original of its target\n")?;
                }
            }
        }
        "show" => {
            let output = output(args, true)?;
            let store = store()?;
            print_scan(&paths, &store, wanted(args, &store)?, output)?;
        }
        "diff" => {
            let output = output(args, false)?;
            let store = store()?;
            let after = wanted(args, &store)?;
            let before = match args.get("since") {
                Some(text) => id(text)?,
                None => older(args, &store, after)?.ok_or_else(|| Failure {
                    text: format!("scan {after} has nothing of the same target to compare with"),
                    code: 1,
                })?,
            };
            let diff = compare::compare(&store.scan(before)?, &store.scan(after)?);
            print(&if output == Output::Json { Json::from(&diff).pretty() } else { report::comparison_text(&diff) })?;
        }
        "original" => {
            let id = id(&args.words[0])?;
            store()?.set_original(id, true)?;
            eprintln!("Scan {id} is now the original. Compare with it with \"diff --original\".");
        }
        "delete" => {
            let id = id(&args.words[0])?;
            store()?.delete_scan(id)?;
            eprintln!("Deleted scan {id}.");
        }
        "profile list" => {
            let output = output(args, false)?;
            let profiles = saved()?.profiles;
            if output == Output::Json {
                print(&Json::Object(profiles.iter().map(|(name, s)| (name.clone(), s.to_json())).collect()).pretty())?;
            } else {
                let rows: Vec<Vec<String>> = profiles
                    .iter()
                    .map(|(name, s)| {
                        vec![name.clone(), s.site.clone(), s.tcp.clone(), s.udp.clone(), s.targets.replace('\n', ", ")]
                    })
                    .collect();
                print(&report::table(&["NAME", "SITE", "TCP", "UDP", "TARGETS"], &rows))?;
            }
        }
        "profile save" => {
            let settings = scan_settings(args, &args.words[1..], &saved()?)?;
            plan::describe(&settings)?;
            Settings::update(&paths.settings, |s| s.set_profile(&args.words[0], settings))?;
            eprintln!("Saved profile \"{}\" in {}.", args.words[0].trim(), paths.settings.display());
        }
        "profile remove" => {
            Settings::update(&paths.settings, |s| s.remove_profile(&args.words[0]))?;
            eprintln!("Removed profile \"{}\".", args.words[0]);
        }
        "makers show" => {
            let makers = Makers::load(paths.data_folder());
            if let Some(mac) = args.words.first() {
                print(&format!("{}\n", makers.of(mac)))?;
            } else {
                print(&format!("List of {} from IEEE with {} blocks of addresses\n", makers.date, makers.count()))?;
            }
        }
        "makers update" => new_makers(Makers::update(paths.data_folder(), &today()))?,
        "makers import" => {
            let files: Vec<PathBuf> = args.words.iter().map(PathBuf::from).collect();
            new_makers(Makers::import(paths.data_folder(), &today(), &files))?;
        }
        "settings check" => return check_settings(&paths.settings, args.has("yes")),
        "clear settings" => {
            // A file that cannot be read is one reason to clear it.
            let lost = Settings::load(&paths.settings).map_or_else(|_| "all settings".into(), |s| s.contents());
            if !args.has("yes") {
                return Err(format!("this would remove {lost}. To do it, add --yes").into());
            }
            let copy = Settings::clear(&paths.settings)?;
            eprintln!("Removed {lost}.{}", copy.map_or(String::new(), |c| format!(" Backup: {}", c.display())));
        }
        "clear history" => {
            let store = store()?;
            let lost = report::erased(store.counts()?);
            if !args.has("yes") {
                return Err(format!("this would erase {lost}. To do it, add --yes").into());
            }
            let backup = backups::new_name(&paths.database);
            store.erase_all(&backup)?;
            eprintln!("Erased {lost}. Backup: {}", backup.display());
        }
        "backup list" => {
            let rows: Vec<Vec<String>> = backups::list(&paths)?
                .iter()
                .map(|b| vec![b.name(), b.kind.title().into(), b.size(), b.path.display().to_string()])
                .collect();
            print(&report::table(&["NAME", "HOLDS", "SIZE", "PLACE"], &rows))?;
        }
        "backup restore" | "backup delete" => {
            let backup = backups::find(&paths, &args.words[0])?;
            let restore = args.command == "backup restore";
            if !args.has("yes") {
                let what = backup.kind.title();
                return Err(if restore {
                    format!("this would replace all your {what} with those in the backup. To do it, add --yes")
                } else {
                    format!("this would delete a backup of your {what} for good. To do it, add --yes")
                }
                .into());
            }
            if !restore {
                backup.delete()?;
                eprintln!("Deleted {}.", backup.path.display());
            } else {
                let before = match backup.kind {
                    Kind::Scans => {
                        let current = backups::new_name(&paths.database);
                        store()?.restore(&backup.path, &current)?;
                        Some(current)
                    }
                    Kind::Settings => Settings::restore(&paths.settings, &backup.path)?,
                };
                let before = before.map_or(String::new(), |b| format!(" What was there before: {}", b.display()));
                eprintln!("Restored your {}.{before}", backup.kind.title());
            }
        }
        "ports list" => port_lists(&saved()?, output(args, false)?)?,
        "ports save" => {
            let port = |name| args.get(name).unwrap_or_default();
            if port("ports").is_empty() && port("udp").is_empty() {
                return Err("ports save needs --ports or --udp".to_string().into());
            }
            Settings::update(&paths.settings, |s| s.set_port_list(&args.words[0], port("ports"), port("udp")))?;
            eprintln!("Saved port list \"{}\".", args.words[0].trim());
        }
        "ports remove" => {
            Settings::update(&paths.settings, |s| s.remove_port_list(&args.words[0]))?;
            eprintln!("Removed port list \"{}\".", args.words[0]);
        }
        "ports export" => std::fs::write(&args.words[0], saved()?.exported_lists()).map_err(Error::from)?,
        "ports import" => {
            let text = std::fs::read_to_string(&args.words[0]).map_err(Error::from)?;
            let mut names = Vec::new();
            Settings::update(&paths.settings, |s| s.import_lists(&text).map(|found| names = found))?;
            eprintln!("Added {}.", names.join(", "));
        }
        "schedule list" => schedules(&store()?, output(args, false)?)?,
        "schedule add" => {
            let every =
                args.get("every").ok_or_else(|| "schedule add needs --every, such as --every 6h".to_string())?;
            let every = minutes(every)?;
            saved()?.profile(&args.words[0])?;
            let id = store()?.add_schedule(&args.words[0], every)?;
            eprintln!("Added schedule {id}. It runs while the window or \"schedule run\" is open.");
        }
        "schedule command" => {
            let id = id(&args.words[0])?;
            let found = store()?.schedules()?.into_iter().find(|s| s.id == id);
            let schedule = found.ok_or_else(|| Error::NotFound(format!("schedule {id}")))?;
            if args.has("linux") {
                let command = outside::linux_command(saved()?.profile(&schedule.profile)?, &schedule.profile);
                print(&format!("{command}\n"))?;
                match outside::cron_line(&command, schedule.every_minutes) {
                    Some(line) => {
                        eprintln!("\nThis line in \"crontab -e\" on the Linux computer repeats it:\n\n{line}")
                    }
                    None => eprintln!("\ncron cannot repeat something every {} minutes.", schedule.every_minutes),
                }
                return Ok(0);
            }
            let program = std::env::current_exe().map_err(Error::from)?;
            let command = outside::scan_command(&program, paths.chosen_folder(), &schedule.profile);
            print(&format!("{command}\n"))?;
            if cfg!(windows)
                && let Some(task) = outside::task_command(&command, &schedule.profile, schedule.every_minutes)
            {
                eprintln!("\nThis makes a task in Windows Task Scheduler that repeats it:\n\n{task}");
            }
        }
        "schedule remove" => store()?.remove_schedule(id(&args.words[0])?)?,
        "schedule enable" => store()?.enable_schedule(id(&args.words[0])?, true)?,
        "schedule disable" => store()?.enable_schedule(id(&args.words[0])?, false)?,
        "schedule run" => {
            saved()?;
            return run_schedules(args.has("once"), &paths.settings, &store()?);
        }
        other => unreachable!("{other} is in the table but not here"),
    }
    Ok(0)
}

/// The scan that was named, or the latest.
fn wanted(args: &Args, store: &Store) -> Result<i64> {
    match args.words.first() {
        Some(text) => id(text),
        None => match store.scans(1)?.first() {
            Some(scan) => Ok(scan.id),
            None => Err(Failure { text: "no scans are saved yet".into(), code: 1 }),
        },
    }
}

/// The scan to compare with: the one before, or the original.
fn older(args: &Args, store: &Store, id: i64) -> Result<Option<i64>> {
    Ok(if args.has("original") { store.original_scan(id)? } else { store.previous_scan(id)? })
}

fn scan(args: &Args, paths: &Paths) -> Result<u8> {
    let output = output(args, true)?;
    if args.has("diff") && output != Output::Table {
        return Err("--diff adds text to the table; for json, run the diff command afterwards".to_string().into());
    }
    let settings = scan_settings(args, &args.words, &saved(paths)?)?;
    let name = args.get("name").or_else(|| args.get("profile"));
    let store = Store::open(&paths.database)?;
    let stop = Cancel::default();
    sys::stop_on_ctrl_c(&stop);
    let finished = runner::run(&store, &settings, name, "command line", &stop, progress(args.has("quiet")))?;
    if finished.status == ScanStatus::Cancelled {
        eprintln!("Stopped. What was found so far is kept.");
    }
    print_scan(paths, &store, finished.id, output)?;
    if args.has("diff") {
        match older(args, &store, finished.id)? {
            Some(before) => print_changes(&store, before, finished.id)?,
            None => eprintln!("There is no earlier scan of this target to compare with."),
        }
    }
    if let Some(file) = args.get("save-changes") {
        let before = older(args, &store, finished.id)?;
        add_changes(file, &store, before, finished.id)
            .map_err(|e| Failure { text: format!("could not save the changes in {file}: {}", e.text), code: 1 })?;
    }
    Ok(exit_code(finished))
}

fn exit_code(finished: Finished) -> u8 {
    if finished.status == ScanStatus::Cancelled { STOPPED } else { 0 }
}

fn print_changes(store: &Store, before: i64, after: i64) -> Result<()> {
    print(&report::comparison_text(&compare::compare(&store.scan(before)?, &store.scan(after)?)))
}

/// Adds to the end of a file, so that the changes of earlier scans stay. In a folder, every scan
/// gets a file of its own.
fn add_changes(place: &str, store: &Store, before: Option<i64>, after: i64) -> Result<()> {
    let scan = store.scan(after)?;
    let changes = match before {
        Some(before) => report::comparison_text(&compare::compare(&store.scan(before)?, &scan)),
        None => format!("Scan {after} has nothing to be compared with yet.\n"),
    };
    let started = scan.summary.started_at.local();
    let mut file = PathBuf::from(place);
    if file.is_dir() || place.ends_with(std::path::is_separator) {
        std::fs::create_dir_all(&file).map_err(Error::from)?;
        file.push(format!("changes {} scan {after}.txt", started.replace(':', ".")));
    }
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(file).map_err(Error::from)?;
    let title = format!("==== {started}  {} ====", scan.summary.name);
    file.write_all(format!("{title}\n{changes}\n").as_bytes()).map_err(Error::from)?;
    Ok(())
}

fn print_scan(paths: &Paths, store: &Store, id: i64, output: Output) -> Result<()> {
    let scan = store.scan(id)?;
    let makers = Makers::load(paths.data_folder());
    print(&match output {
        Output::Table => report::scan_text(&scan, &makers),
        Output::Json => Json::from(&scan).pretty(),
        Output::Csv => report::scan_csv(&scan, &makers),
    })
}

/// Shows events on stderr. The moving line only appears on a real terminal.
fn progress(quiet: bool) -> impl FnMut(&ScanEvent) {
    let moving = !quiet && std::io::stderr().is_terminal();
    let mut shown = 0;
    // Overwrites the moving line with spaces, because not every Windows console knows escape codes.
    let mut show = move |line: &str, stays: bool| {
        let length = line.chars().count();
        eprint!("\r{line}{}", " ".repeat(shown.max(length) - length));
        shown = if stays { 0 } else { length };
        eprint!("{}", if stays { "\n" } else { "\r" });
    };
    move |event| match event {
        ScanEvent::Warning(text) if moving => show(&format!("note: {text}"), true),
        ScanEvent::Warning(text) => eprintln!("note: {text}"),
        ScanEvent::Open { ip, port } if !quiet => {
            let line = format!("open  {ip}  {}  {}", port.label(), port.service.as_deref().unwrap_or_default());
            if moving { show(&line, true) } else { eprintln!("{line}") }
        }
        ScanEvent::Progress(p) if moving && p.hosts_done == p.hosts_total => show("", false),
        ScanEvent::Progress(p) if moving => show(
            &format!(
                "{:3.0}%  {} of {} addresses, {} alive, {} open ports",
                p.fraction() * 100.0,
                p.hosts_done,
                p.hosts_total,
                p.alive,
                p.open
            ),
            false,
        ),
        _ => {}
    }
}

fn find_ipv6(paths: &Paths, adapter: &str, output: Output) -> Result<()> {
    let list = net::interfaces()?;
    let named = if adapter.is_empty() { String::new() } else { net::find_interface(adapter, &list)?.name };
    let adapter = ipv6::adapter(&named, &list)?;
    let found = ipv6::find(adapter, &Cancel::default())?;
    if output == Output::Json {
        let list: Json = found.iter().map(|n| object! { "ip" => n.ip.to_string(), "mac" => n.mac.as_str() }).collect();
        return print(&object! { "interface" => adapter.name.as_str(), "devices" => list }.pretty());
    }
    if found.is_empty() {
        return print(&format!("No IPv6 device answered on \"{}\".\n", adapter.name));
    }
    let makers = Makers::load(paths.data_folder());
    let rows: Vec<_> =
        found.iter().map(|n| vec![n.ip.to_string(), n.mac.clone(), makers.of(&n.mac).to_string()]).collect();
    let mut text = report::table(&["ADDRESS", "MAC", "ADAPTER MAKER"], &rows);
    text.push_str(&format!("\nTo scan one that starts with fe80, add -i \"{}\".\n", adapter.name));
    print(&text)
}

fn interfaces(output: Output) -> Result<()> {
    let list = net::interfaces()?;
    let can = net::capabilities();
    if output == Output::Json {
        let value = object! {
            "interfaces" => list.iter().collect::<Json>(),
            "capabilities" => object! {
                "elevated" => can.elevated,
                "ping" => can.ping,
                "notes" => can.notes.iter().map(String::as_str).collect::<Json>(),
            },
        };
        return print(&value.pretty());
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|i| {
            let addresses: Vec<String> = i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect();
            let gateways: Vec<String> = i.gateways.iter().map(ToString::to_string).collect();
            let mut notes = i.notes.clone();
            if i.default {
                notes.insert(0, "default route".into());
            }
            if i.label != i.name {
                notes.push(i.label.clone());
            }
            vec![
                i.name.clone(),
                i.state.clone(),
                if addresses.is_empty() { "-".into() } else { addresses.join(" ") },
                if gateways.is_empty() { "-".into() } else { gateways.join(" ") },
                notes.join(", "),
            ]
        })
        .collect();
    let mut text = report::table(&["NAME", "STATE", "ADDRESSES", "GATEWAY", "NOTES"], &rows);
    text.push_str(&format!("\nelevated: {}\nping: {}\n", yes(can.elevated), yes(can.ping)));
    for note in can.notes {
        text.push_str(&format!("note: {note}\n"));
    }
    print(&text)
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn today() -> String {
    Time::now().local().chars().take(10).collect()
}

fn new_makers(makers: std::result::Result<Makers, Error>) -> Result<()> {
    let makers = makers?;
    eprintln!("The list of adapter makers is now of {} and has {} blocks of addresses.", makers.date, makers.count());
    Ok(())
}

fn port_lists(saved: &Settings, output: Output) -> Result<()> {
    let built_in = LISTS.iter().map(|l| [l.word, l.tcp, l.ports(Proto::Udp), l.title]);
    let own = saved.port_lists.iter().map(|(name, p)| [name, p.of(Proto::Tcp), p.of(Proto::Udp), "your own"]);
    let all = built_in.chain(own);
    if output == Output::Json {
        let item = |[name, tcp, udp, about]: [&str; 4]| object! { "name" => name, "tcp" => tcp, "udp" => udp, "about" => about };
        return print(&all.map(item).collect::<Json>().pretty());
    }
    let rows: Vec<Vec<String>> = all.map(|row| row.map(str::to_string).to_vec()).collect();
    print(&report::table(&["NAME", "TCP", "UDP", "ABOUT"], &rows))
}

fn schedules(store: &Store, output: Output) -> Result<()> {
    let list = store.schedules()?;
    if output == Output::Json {
        return print(&list.iter().collect::<Json>().pretty());
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|s| {
            vec![
                s.id.to_string(),
                s.profile.clone(),
                report::duration(s.every_minutes as f64 * 60.0),
                if s.enabled { s.next_due_at.local() } else { "disabled".into() },
                s.last_scan_id.map(|id| id.to_string()).unwrap_or_default(),
                s.last_error.clone().unwrap_or_default(),
            ]
        })
        .collect();
    print(&report::table(&["ID", "PROFILE", "EVERY", "NEXT", "LAST SCAN", "LAST ERROR"], &rows))
}

fn run_schedules(once: bool, settings: &Path, store: &Store) -> Result<u8> {
    const LOOK_EVERY: Duration = Duration::from_secs(10);
    let stop = Cancel::default();
    sys::stop_on_ctrl_c(&stop);
    let mut failed = false;
    loop {
        while let Some((schedule, outcome)) = runner::run_due(store, settings, &stop, progress(true))? {
            match outcome {
                Ok(finished) => {
                    print(&format!(
                        "{}  profile \"{}\"  scan {}  {}\n",
                        Time::now().local(),
                        schedule.profile,
                        finished.id,
                        finished.status
                    ))?;
                    if finished.status == ScanStatus::Complete
                        && let Some(before) = store.previous_scan(finished.id)?
                    {
                        print_changes(store, before, finished.id)?;
                        print("\n")?;
                    }
                }
                Err(error) => {
                    failed = true;
                    eprintln!("profile \"{}\" failed: {error}", schedule.profile);
                }
            }
            if stop.is_stopped() {
                return Ok(STOPPED);
            }
        }
        if once {
            return Ok(failed.into());
        }
        // Looks at the clock often enough and at the stop button at once.
        let next_look = std::time::Instant::now() + LOOK_EVERY;
        while std::time::Instant::now() < next_look {
            if stop.is_stopped() {
                return Ok(0);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals() {
        assert_eq!((minutes("30m"), minutes("6h"), minutes("1d")), (Ok(30), Ok(360), Ok(1440)));
        for text in ["", "h", "0m", "5", "9999999999h", "400d", "-1h"] {
            assert!(minutes(text).is_err(), "{text}");
        }
    }

    #[test]
    fn options_override_a_profile() {
        let mut saved = Settings::default();
        let lan = ScanSettings { targets: "10.0.0.0/24".into(), retries: 4, ..Default::default() };
        saved.set_profile("lan", lan).unwrap();
        let args = args::parse("scan --profile lan -p 22 --no-banners".split(' ').map(String::from)).unwrap();
        let Ok(settings) = scan_settings(&args, &args.words, &saved) else { panic!() };
        assert_eq!((settings.targets.as_str(), settings.tcp.as_str(), settings.retries), ("10.0.0.0/24", "22", 4));
        assert!(!settings.banners && settings.resolve_names);
    }
}
