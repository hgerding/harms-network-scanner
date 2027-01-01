//! The command line. Results go to stdout, everything else to stderr, so output can be piped.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};
use clap::{Args as ClapArgs, CommandFactory, Parser, Subcommand, ValueEnum};
use harms_network_scanner_core::backups::{self, Kind};
use harms_network_scanner_core::config::{Config, Paths};
use harms_network_scanner_core::connector::Connector;
use harms_network_scanner_core::export::{Format, Netbox, export};
use harms_network_scanner_core::history::{self, History};
use harms_network_scanner_core::makers::{Makers, addresses};
use harms_network_scanner_core::ports::LISTS;
use harms_network_scanner_core::runner::{self, Finished};
use harms_network_scanner_core::store::{Client, Import, Store};
use harms_network_scanner_core::{
    Discovery, NOTICE, ScanEvent, ScanSettings, ScanStatus, ScanSummary, TERMS, Technique, compare, ipv6, net, plan,
    report,
};
use tokio_util::sync::CancellationToken;

use harms_network_scanner_core::Proto;

use crate::words;

pub const GUIDE: &str = include_str!("../GUIDE.md");

#[derive(Parser)]
#[command(version, long_version = LONG_VERSION.as_str(), about = "Finds hosts and open ports, remembers every scan, and shows what changed.", after_help = NOTICE)]
pub struct Args {
    /// Stay in the terminal even without a command
    #[arg(long, global = true)]
    pub cli: bool,
    /// Keep settings and history in this folder
    #[arg(long, global = true, value_name = "FOLDER")]
    pub data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan addresses and save the result
    Scan {
        #[command(flatten)]
        options: Box<ScanOptions>,
        /// Label for this target in the history
        #[arg(long)]
        name: Option<String>,
        /// Also show what changed since the last scan of the same target
        #[arg(long)]
        diff: bool,
        /// Only show what would be scanned; sends nothing
        #[arg(long)]
        describe: bool,
        /// No progress on stderr
        #[arg(short, long)]
        quiet: bool,
        #[command(flatten)]
        result: ResultOptions,
    },
    /// Show what a scan would touch, without sending anything
    Describe {
        #[command(flatten)]
        options: Box<ScanOptions>,
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// List network adapters and what this program may do here
    Interfaces {
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Find the IPv6 devices on the local network
    FindIpv6 {
        /// Look on this adapter instead of the usual one
        #[arg(short, long, value_name = "NAME")]
        interface: Option<String>,
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// List saved scans, newest first
    History {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Show one saved scan (the latest if no number is given)
    Show {
        id: Option<i64>,
        #[command(flatten)]
        result: ResultOptions,
    },
    /// Show what changed between two scans of the same target
    Diff {
        /// Newer scan; the latest if left out
        id: Option<i64>,
        /// Older scan; the previous complete one of the same target if left out
        #[arg(long, value_name = "ID")]
        since: Option<i64>,
        /// Also show where a service only answered with another text
        #[arg(long)]
        texts: bool,
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Delete a saved scan
    Delete { id: i64 },
    /// Write saved scans to one file, for another computer with this program
    ExportHistory {
        file: PathBuf,
        /// Only this scan; can be given more than once. All of your own if left out
        #[arg(long, value_name = "ID", conflicts_with = "client")]
        scan: Vec<i64>,
        /// The scans of this client instead of your own
        #[arg(long, value_name = "NAME")]
        client: Option<String>,
        /// Who sends it; the other side can use it as the name of the client
        #[arg(long, value_name = "NAME", default_value = "", hide_default_value = true)]
        sender: String,
        /// Why you send it
        #[arg(long, value_name = "TEXT", default_value = "", hide_default_value = true)]
        note: String,
        /// Encrypt it with the password in this file, or - to type it. Without the password nobody can read it again
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Scans that somebody else sent you, kept under the name of a client and apart from your own
    #[command(subcommand)]
    Clients(ClientsCommand),
    /// Save and reuse scan settings by name
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Lists of ports by name: those that come with the program, and your own
    #[command(subcommand)]
    Ports(PortsCommand),
    /// Who made a network adapter, and the list that says so
    #[command(subcommand)]
    Makers(MakersCommand),
    /// Look for mistakes in the settings file, for example after changing it by hand
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Lets an AI program use the scanner (MCP). Off until you turn it on, because it can be abused
    #[command(subcommand)]
    Connector(ConnectorCommand),
    /// Files with other languages for the window, which anybody can write
    #[command(subcommand)]
    Languages(LanguagesCommand),
    /// Start over: forget the settings, or erase the saved scans. Both keep a backup
    #[command(subcommand)]
    Clear(ClearCommand),
    /// The backups that were made before clearing or erasing
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Repeat a profile at a fixed interval
    #[command(subcommand)]
    Schedule(ScheduleCommand),
    /// Read the user guide: lists the topics, or prints one of them
    Guide {
        /// A topic or the start of its name, or "all"
        topic: Vec<String>,
    },
    /// Open the window
    Gui,
}

#[derive(Subcommand)]
pub enum ClientsCommand {
    /// List clients
    List {
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Add the scans of a file from "export-history". Scans that are there already are not added again
    Import {
        file: PathBuf,
        /// Whose scans they are: a client or site. Left out: the name that the sender gave
        #[arg(long, value_name = "NAME")]
        client: Option<String>,
        /// Add to a client who is there already; without this, a name that is taken is refused
        #[arg(long)]
        add: bool,
        /// What it is for and why you got it. Left out: the note of the sender
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
        /// The password of an encrypted file is in this file, or - to type it
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// The notes that came with the files of a client
    Notes { client: String },
    /// Change one of those notes, by the number that "clients notes" shows
    SetNote { id: i64, note: String },
    /// List the scans of a client, newest first. Show, diff and delete take their numbers
    History {
        client: String,
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Give a client another name
    Rename { client: String, name: String },
    /// Delete a client with all scans of that client, or only the old ones. Keeps a backup
    Remove {
        client: String,
        /// Only the scans from before this day, such as 2026-01-31; the client stays
        #[arg(long, value_name = "DAY")]
        before: Option<chrono::NaiveDate>,
        /// Really do it; without this, only says what would be lost
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ProfileCommand {
    /// List profiles
    List {
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Create or replace a profile from scan options
    Save {
        profile_name: String,
        #[command(flatten)]
        options: Box<ScanOptions>,
    },
    /// Create or replace a profile from the settings of a saved scan, also one of a client
    FromScan { profile_name: String, id: i64 },
    /// Delete a profile
    Remove { name: String },
}

#[derive(Subcommand)]
pub enum PortsCommand {
    /// Show all lists
    List {
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Make a list or replace one of your own
    Save {
        name: String,
        /// TCP ports, such as 22,80,8000-8100
        #[arg(short, long, required_unless_present = "udp")]
        ports: Option<String>,
        /// UDP ports, such as 53,161
        #[arg(short, long)]
        udp: Option<String>,
    },
    /// Delete one of your own lists
    Remove { name: String },
    /// Write your own lists to a file, for another computer or another version
    Export { file: PathBuf },
    /// Add the lists from such a file; a list with the same name is replaced
    Import { file: PathBuf },
}

#[derive(Subcommand)]
pub enum MakersCommand {
    /// Who made the adapter with this MAC address, or the age of the list
    Show { mac: Option<String> },
    /// Fetch the newest list from IEEE, or from the addresses in the settings
    Update,
    /// Read the list from CSV files that you downloaded from IEEE
    Import {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum SettingsCommand {
    /// Name every mistake and every missing setting, and offer to put in the defaults
    Check {
        /// Put in the defaults without asking; a copy of the file is kept
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ConnectorCommand {
    /// Answer an AI program over standard input and output; the AI program starts this itself
    Run,
    /// Say what is allowed now
    Status,
    /// Turn it on, after a question
    On,
    /// Turn it off, also for a scan that is running
    Off,
    /// Approve a network for scans by the AI, after a question
    Approve { network: String },
    /// Take an approved network away, as "connector status" shows it
    Remove { network: String },
}

#[derive(Subcommand)]
pub enum LanguagesCommand {
    /// Say for each of your language files whether it can be used, in one line
    Check {
        /// Also name the lines that are left out, and why
        #[arg(long)]
        details: bool,
    },
}

#[derive(Subcommand)]
pub enum ClearCommand {
    /// Forget all profiles, port lists and preferences
    Settings {
        /// Really do it; without this, only says what would be lost
        #[arg(long)]
        yes: bool,
    },
    /// Erase all saved scans and schedules, or only the old scans. Those of clients stay
    History {
        /// Only the scans from before this day, such as 2026-01-31; schedules stay
        #[arg(long, value_name = "DAY")]
        before: Option<chrono::NaiveDate>,
        /// Really do it; without this, only says what would be lost
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum BackupCommand {
    /// List them, newest first
    List,
    /// Put a backup back; what is there now becomes a backup
    Restore {
        name: String,
        /// Really do it; without this, only says what would happen
        #[arg(long)]
        yes: bool,
    },
    /// Delete a backup for good
    Delete {
        name: String,
        /// Really do it; without this, only says what would happen
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum ScheduleCommand {
    /// List schedules
    List {
        #[arg(short, long, value_enum, default_value_t)]
        output: Output,
    },
    /// Scan a profile again and again, such as every 30m, 6h or 1d
    Add {
        profile: String,
        #[arg(long, value_parser = minutes)]
        every: u32,
    },
    Remove {
        id: i64,
    },
    Enable {
        id: i64,
    },
    Disable {
        id: i64,
    },
    /// Run schedules as they come due, until stopped
    Run {
        /// Run what is due now and exit; for cron or Windows Task Scheduler
        #[arg(long)]
        once: bool,
    },
}

#[derive(Clone, Copy, Default, PartialEq, ValueEnum)]
pub enum Output {
    #[default]
    Table,
    Json,
}

/// The form of a scan that is shown, and where it goes.
#[derive(ClapArgs)]
pub struct ResultOptions {
    /// Table for reading, or a file for another program
    #[arg(short, long, default_value = "table", value_parser = shape())]
    output: Shape,
    /// Write to this file instead of the screen; needed for xlsx and pdf
    #[arg(long, value_name = "FILE")]
    save: Option<PathBuf>,
    /// netbox-devices: the site, by its name in NetBox (left out: the label of the scan)
    #[arg(long, value_name = "NAME", default_value = "", hide_default_value = true)]
    netbox_site: String,
    /// netbox-devices: the role of all devices, by its name in NetBox
    #[arg(long, value_name = "NAME", default_value = "", hide_default_value = true)]
    netbox_role: String,
    /// netbox-devices: the manufacturer, by its name in NetBox
    #[arg(long, value_name = "NAME", default_value = "", hide_default_value = true)]
    netbox_manufacturer: String,
    /// netbox-devices: the device type, by its model name in NetBox
    #[arg(long, value_name = "NAME", default_value = "", hide_default_value = true)]
    netbox_type: String,
}

/// A table for reading, or one of the formats.
#[derive(Clone, Copy, PartialEq)]
pub enum Shape {
    Table,
    File(Format),
}

fn shape() -> impl TypedValueParser<Value = Shape> {
    let formats = Format::ALL.map(|format| PossibleValue::new(format.word()).help(format.name()));
    let all = std::iter::once(PossibleValue::new("table").help("For reading here")).chain(formats);
    PossibleValuesParser::new(all).map(|word| Format::of(&word).map_or(Shape::Table, Shape::File))
}

impl ResultOptions {
    /// Finds what is missing before a scan starts, not after it.
    fn check(&self, site: &str) -> Result<()> {
        let Shape::File(format) = self.output else {
            if self.save.is_some() {
                bail!("--save needs a format; choose one with --output");
            }
            return Ok(());
        };
        if format.binary() && self.save.is_none() {
            bail!("{} is not for the screen; add --save FILE", format.name());
        }
        if format == Format::NetboxDevices {
            self.netbox(site)
                .complete()
                .context("use --netbox-site, --netbox-role, --netbox-manufacturer and --netbox-type")?;
        }
        Ok(())
    }

    fn netbox(&self, site: &str) -> Netbox {
        let site = if self.netbox_site.is_empty() { site } else { &self.netbox_site };
        Netbox {
            site: site.into(),
            role: self.netbox_role.clone(),
            manufacturer: self.netbox_manufacturer.clone(),
            device_type: self.netbox_type.clone(),
        }
    }

    fn show(&self, store: &Store, folder: &Path, id: i64) -> Result<()> {
        let (scan, makers) = (store.scan(id)?, Makers::load(folder));
        self.check(&scan.summary.site)?;
        let Shape::File(format) = self.output else { return print(&report::scan_text(&scan, &makers)) };
        let content = export(format, &scan, &makers, &self.netbox(&scan.summary.site), &str::to_string)?;
        match &self.save {
            Some(path) => {
                std::fs::write(path, content).with_context(|| format!("could not write {}", path.display()))?;
                eprintln!("Saved to {}", path.display());
                Ok(())
            }
            None => print(&String::from_utf8(content)?),
        }
    }
}

/// Every option is optional, so a profile can supply what the command line leaves out.
#[derive(ClapArgs)]
pub struct ScanOptions {
    /// 192.168.1.0/24, 192.168.1.10-20, 192.168.1.*, a name, or several of these
    targets: Vec<String>,
    /// Start from a saved profile; options given here win
    #[arg(long)]
    profile: Option<String>,
    /// Read more targets from a file; # starts a comment
    #[arg(long, value_name = "FILE")]
    targets_file: Option<PathBuf>,
    /// Addresses to leave out
    #[arg(short = 'x', long)]
    exclude: Option<String>,
    /// Also scan the router or firewall of this network, which is left out otherwise
    #[arg(long)]
    include_gateway: bool,
    /// TCP ports: 22,80,8000-8100, or quick (the default), common, well-known, web, all, none
    #[arg(short, long)]
    ports: Option<String>,
    /// A list of ports by name; "ports list" shows them. --ports and --udp still win
    #[arg(long, value_name = "NAME")]
    port_list: Option<String>,
    /// UDP ports: 53,161, or common, none
    #[arg(short, long)]
    udp: Option<String>,
    /// connect always works; syn needs Npcap on Windows, root elsewhere
    #[arg(long, value_name = "connect|syn")]
    technique: Option<Technique>,
    /// How to find hosts; off scans every address
    #[arg(long, value_name = "auto|arp|tcp|off")]
    discovery: Option<Discovery>,
    /// Do not port-scan addresses that stayed silent during discovery
    #[arg(long, overrides_with = "scan_unknown")]
    skip_unknown: bool,
    /// Port-scan silent addresses too (the default)
    #[arg(long)]
    scan_unknown: bool,
    /// Probes in flight at once
    #[arg(short, long)]
    concurrency: Option<usize>,
    /// Milliseconds to wait for each answer
    #[arg(short, long, value_name = "MS")]
    timeout: Option<u64>,
    /// Extra tries for ports that do not answer
    #[arg(short, long)]
    retries: Option<u32>,
    /// Most probes per second; 0 means no limit
    #[arg(long, value_name = "N")]
    rate: Option<u32>,
    /// Do not read greetings from open ports
    #[arg(long)]
    no_banners: bool,
    /// Do not look up host names
    #[arg(long)]
    no_names: bool,
    /// Send from this adapter (see the interfaces command)
    #[arg(short, long)]
    interface: Option<String>,
    /// Your label for the network; keeps equal private ranges at different sites apart
    #[arg(long)]
    site: Option<String>,
}

impl ScanOptions {
    fn settings(&self, config: &Config) -> Result<ScanSettings> {
        let mut s = match &self.profile {
            Some(name) => config.profile(name)?.clone(),
            None => ScanSettings::default(),
        };
        let mut targets = self.targets.join("\n");
        if let Some(path) = &self.targets_file {
            let text = std::fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))?;
            targets = format!("{targets}\n{text}");
        }
        if !targets.trim().is_empty() {
            s.targets = targets.trim().to_string();
        }
        fn put<T: Clone>(slot: &mut T, value: &Option<T>) {
            if let Some(value) = value {
                *slot = value.clone();
            }
        }
        put(&mut s.exclude, &self.exclude);
        if let Some(name) = &self.port_list {
            let list = config.port_list(name)?;
            (s.tcp, s.udp) = (list.tcp, list.udp);
        }
        put(&mut s.tcp, &self.ports.as_ref().map(|text| config.ports_or_list(text, Proto::Tcp)));
        put(&mut s.udp, &self.udp.as_ref().map(|text| config.ports_or_list(text, Proto::Udp)));
        put(&mut s.technique, &self.technique);
        put(&mut s.discovery, &self.discovery);
        put(&mut s.concurrency, &self.concurrency);
        put(&mut s.timeout_ms, &self.timeout);
        put(&mut s.retries, &self.retries);
        put(&mut s.rate, &self.rate);
        put(&mut s.interface, &self.interface);
        put(&mut s.site, &self.site);
        // A profile and --exclude already say what to leave out.
        let decided = self.profile.is_some() || self.exclude.is_some();
        if !decided && !self.include_gateway && !config.include_gateway {
            s.exclude = plan::gateway_among(&s.targets, &s.interface, &net::interfaces());
        }
        s.scan_unknown = (s.scan_unknown || self.scan_unknown) && !self.skip_unknown;
        s.banners &= !self.no_banners;
        s.resolve_names &= !self.no_names;
        Ok(s)
    }
}

fn minutes(text: &str) -> Result<u32, String> {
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
    // A terminal obeys some characters, and the file with the scans may have come from somebody else.
    let text: String = text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')).collect();
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("could not write the result"),
    }
}

pub fn run(args: Args) -> Result<ExitCode> {
    let Some(command) = args.command else {
        let mut help = Args::command();
        eprintln!("{}\n\n{NOTICE}\nRun with --help to see every command.", help.render_usage());
        return Ok(ExitCode::from(2));
    };
    let paths = Paths::find(args.data_dir.as_deref())?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let code = runtime.block_on(dispatch(command, &paths));
    // A name lookup or ARP request may still be blocked; do not wait for it.
    runtime.shutdown_background();
    code
}

async fn dispatch(command: Command, paths: &Paths) -> Result<ExitCode> {
    let config = || saved(paths);
    let store = || Store::open(&paths.database).with_context(|| format!("could not open {}", paths.database.display()));
    match command {
        Command::Scan { options, describe: true, result, .. } => {
            let json = match result.output {
                Shape::Table => false,
                Shape::File(Format::Json) => true,
                Shape::File(_) => bail!("--describe has only the forms table and json"),
            };
            describe(&options.settings(&config()?)?, json)?;
        }
        Command::Describe { options, output } => describe(&options.settings(&config()?)?, output == Output::Json)?,
        Command::Scan { options, name, diff, quiet, result, .. } => {
            if diff && result.output != Shape::Table {
                bail!("--diff adds text to the table; for other forms, run the diff command afterwards");
            }
            let settings = options.settings(&config()?)?;
            result.check(&settings.site)?;
            let name = name.or_else(|| options.profile.clone());
            let store = store()?;
            let cancel = stop_on_ctrl_c();
            let finished = runner::run(&store, &settings, name, "command line", cancel, progress(quiet)).await?;
            result.show(&store, paths.data_folder(), finished.id)?;
            if diff {
                match store.previous_scan(finished.id)? {
                    Some(before) => {
                        let diff = compare::compare(&store.scan(before)?, &store.scan(finished.id)?);
                        print(&report::comparison_text(&diff, false))?
                    }
                    None => eprintln!("There is no earlier scan of this target to compare with."),
                }
            }
            return Ok(exit_code(finished));
        }
        Command::Interfaces { output } => {
            interfaces(output).await?;
        }
        Command::FindIpv6 { interface, output } => {
            find_ipv6(interface, paths.data_folder(), output).await?;
        }
        Command::History { limit, output } => list_scans(&store()?.scans(limit)?, output)?,
        Command::Show { id, result } => {
            let store = store()?;
            let id = id.map_or_else(|| latest(&store), Ok)?;
            result.show(&store, paths.data_folder(), id)?;
        }
        Command::Diff { id, since, texts, output } => {
            let store = store()?;
            let after = id.map_or_else(|| latest(&store), Ok)?;
            let before = match since {
                Some(id) => id,
                None => store
                    .previous_scan(after)?
                    .with_context(|| format!("scan {after} has no earlier complete scan of the same target"))?,
            };
            let diff = compare::compare(&store.scan(before)?, &store.scan(after)?);
            print(&if output == Output::Json { report::json(&diff)? } else { report::comparison_text(&diff, texts) })?;
        }
        Command::Delete { id } => {
            store()?.delete_scan(id)?;
            eprintln!("Deleted scan {id}.");
        }
        Command::ExportHistory { file, scan, client, sender, note, password_file } => {
            let password = password_file.map(|from| password(&from)).transpose()?;
            export_history(&store()?, &file, scan, client, [&sender, &note], password.as_deref())?
        }
        Command::Clients(command) => clients(command, paths, &store()?)?,
        Command::Profile(command) => profile(command, paths)?,
        Command::Settings(SettingsCommand::Check { yes }) => return check_settings(&paths.config, yes),
        Command::Languages(LanguagesCommand::Check { details }) => return check_languages(paths, details),
        Command::Connector(command) => connector(command, paths).await?,
        Command::Clear(command) => clear(command, paths, store)?,
        Command::Backup(command) => backup(command, paths, store)?,
        Command::Ports(command) => port_lists(command, paths)?,
        Command::Makers(command) => makers(command, paths)?,
        Command::Schedule(command) => return schedule(command, paths, &store()?).await,
        Command::Guide { topic } => print(&guide(&topic.join(" "))?)?,
        Command::Gui => unreachable!("handled before the command line starts"),
    }
    Ok(ExitCode::SUCCESS)
}

fn list_scans(scans: &[ScanSummary], output: Output) -> Result<()> {
    if output == Output::Json {
        print(&report::json(&scans)?)?;
    } else {
        let rows: Vec<Vec<String>> = scans
            .iter()
            .map(|s| {
                vec![
                    s.id.to_string(),
                    local(s.started_at),
                    s.status.to_string(),
                    s.alive.to_string(),
                    s.open.to_string(),
                    s.site.clone(),
                    s.name.clone(),
                ]
            })
            .collect();
        print(&report::table(&["ID", "STARTED", "STATUS", "ALIVE", "OPEN", "SITE", "NAME"], &rows))?;
    }
    Ok(())
}

fn known_client(store: &Store, name: &str) -> Result<Client> {
    store.find_client(name)?.with_context(|| format!("there is no client \"{name}\"; \"clients list\" shows them"))
}

/// Not an argument itself, because other programs can see those and the shell remembers them.
fn password(from: &Path) -> Result<String> {
    let mut text = String::new();
    if from == Path::new("-") {
        eprint!("Password: ");
        std::io::stdin().read_line(&mut text)?;
    } else {
        let file = std::fs::File::open(from).with_context(|| format!("could not read {}", from.display()))?;
        std::io::BufRead::read_line(&mut std::io::BufReader::new(std::io::Read::take(file, 10_000)), &mut text)
            .with_context(|| format!("could not read {}", from.display()))?;
    }
    Ok(text)
}

fn export_history(
    store: &Store,
    file: &Path,
    scans: Vec<i64>,
    client: Option<String>,
    [sender, note]: [&str; 2],
    password: Option<&str>,
) -> Result<()> {
    let client = client.map(|name| known_client(store, &name)).transpose()?;
    let scans = if scans.is_empty() { history::finished(store, client.map(|c| c.id))? } else { scans };
    let content = history::export(store, &scans, sender, note, password)?;
    std::fs::write(file, content).with_context(|| format!("could not write {}", file.display()))?;
    eprintln!("Saved {} to {}", report::scans(scans.len()), file.display());
    eprintln!(
        "{}",
        match password {
            Some(_) => "Nobody can open it without the password. Do not send that in the same email.",
            None => "Anybody who has this file can read everything about these networks.",
        }
    );
    Ok(())
}

/// Midnight here.
fn day_start(day: chrono::NaiveDate) -> Result<chrono::DateTime<chrono::Utc>> {
    let start = day.and_time(chrono::NaiveTime::MIN).and_local_timezone(chrono::Local).earliest();
    Ok(start.context("there was no midnight on that day here; choose the day after it")?.to_utc())
}

fn clients(command: ClientsCommand, paths: &Paths, store: &Store) -> Result<()> {
    match command {
        ClientsCommand::List { output } => {
            let list = store.clients()?;
            if output == Output::Json {
                return print(&report::json(&list)?);
            }
            let row = |c: &Client| vec![c.scans.to_string(), c.newest.map_or(String::new(), local), c.name.clone()];
            print(&report::table(&["SCANS", "LAST SCAN", "NAME"], &list.iter().map(row).collect::<Vec<_>>()))?;
        }
        ClientsCommand::Import { file, client, add, note, password_file } => {
            let size = std::fs::metadata(&file).with_context(|| format!("could not read {}", file.display()))?.len();
            if size > history::MOST_BYTES {
                return Err(history::too_large().into());
            }
            let bytes = std::fs::read(&file).with_context(|| format!("could not read {}", file.display()))?;
            let password = password_file.map(|from| password(&from)).transpose()?;
            let file = match History::read(&bytes, password.as_deref()) {
                Err(harms_network_scanner_core::Error::Locked) => {
                    bail!("this file has a password; give it with --password-file")
                }
                file => file?,
            };
            let client = client.unwrap_or_else(|| file.suggested_name().to_string());
            if client.is_empty() {
                bail!("the sender gave no name; say whose scans these are with --client");
            }
            if let Some(known) = store.find_client(&client)?.filter(|_| !add) {
                bail!(
                    "you already have a client \"{}\"; use --add if this is the same one, or --client with another name",
                    known.name
                );
            }
            let done = store.import(&client, add, note.as_deref().unwrap_or(file.note()), &file)?;
            let known = if done.known == 0 {
                String::new()
            } else {
                format!(" {} in the file were there already.", report::scans(done.known))
            };
            eprintln!("Added {} under {}.{known}", report::scans(done.added), done.client.name);
            if file.skipped() > 0 {
                eprintln!(
                    "Left out because this version does not know them: {}. Update the program and import the file again.",
                    file.skipped()
                );
            }
        }
        ClientsCommand::History { client, limit, output } => {
            list_scans(&store.client_scans(known_client(store, &client)?.id, limit)?, output)?;
        }
        ClientsCommand::Notes { client } => {
            let list = store.imports(known_client(store, &client)?.id)?;
            let row = |i: &Import| {
                vec![
                    i.id.to_string(),
                    local(i.imported_at),
                    i.scans.to_string(),
                    i.sender.clone(),
                    i.note.replace('\n', " / "),
                ]
            };
            print(&report::table(
                &["ID", "RECEIVED", "SCANS", "SENDER", "NOTE"],
                &list.iter().map(row).collect::<Vec<_>>(),
            ))?;
        }
        ClientsCommand::SetNote { id, note } => store.set_note(id, &note)?,
        ClientsCommand::Rename { client, name } => store.rename_client(known_client(store, &client)?.id, &name)?,
        ClientsCommand::Remove { client, before, yes } => {
            let client = known_client(store, &client)?;
            let before = before.map(day_start).transpose()?;
            let lost = match before {
                Some(day) => format!("{} of {}", report::scans(store.count_older(Some(client.id), day)?), client.name),
                None => format!("{} with {}", client.name, report::scans(client.scans as usize)),
            };
            if !yes {
                bail!("this would delete {lost}. To do it, add --yes");
            }
            let backup = backups::new_name(&paths.database);
            match before {
                Some(day) => drop(store.delete_older(Some(client.id), day, &backup)?),
                None => store.delete_client(client.id, &backup)?,
            }
            eprintln!("Deleted {lost}. Backup: {}", backup.display());
        }
    }
    Ok(())
}

fn exit_code(finished: Finished) -> ExitCode {
    // 130 is what shells use for a program ended by Ctrl-C.
    if finished.status == ScanStatus::Cancelled { ExitCode::from(130) } else { ExitCode::SUCCESS }
}

fn describe(settings: &ScanSettings, json: bool) -> Result<()> {
    let plan = plan::describe(settings)?;
    print(&if json { report::json(&plan)? } else { report::plan_text(&plan) })
}

async fn connector(command: ConnectorCommand, paths: &Paths) -> Result<()> {
    match command {
        ConnectorCommand::Run => return answer_ai(paths).await,
        ConnectorCommand::Status => {}
        ConnectorCommand::On => {
            sure(&format!("{AI_WARNING}\nTurn it on?"))?;
            Config::update(&paths.config, |c| {
                c.ai_connector = true;
                Ok(())
            })?;
        }
        ConnectorCommand::Off => {
            Config::update(&paths.config, |c| {
                c.ai_connector = false;
                Ok(())
            })?;
        }
        ConnectorCommand::Approve { network } => {
            sure(&format!("{NOTICE}\nMay an AI program scan {network} from now on?"))?;
            Config::update(&paths.config, |c| c.approve(&network))?;
        }
        ConnectorCommand::Remove { network } => {
            Config::update(&paths.config, |c| c.disapprove(&network))?;
        }
    }
    let now = saved(paths)?;
    let networks = if now.ai_networks.is_empty() { "none" } else { &now.ai_networks };
    print(&format!(
        "AI connector: {}\nApproved networks: {networks}\n{}",
        if now.ai_connector { "on" } else { "off" },
        if now.ai_any_network { "Warning: the AI may scan every network, not only the approved ones.\n" } else { "" }
    ))
}

pub const AI_WARNING: &str = "This can be badly abused if it is used improperly. An AI can make mistakes, or be \
    tricked by what a device says about itself. That is why it is off until you turn it on.";

/// Only a person at a terminal can say yes to this.
fn sure(question: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("only a person can decide this; run it in a terminal, or use the settings in the window");
    }
    eprint!("{question} Type yes: ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("yes") { Ok(()) } else { bail!("nothing was changed") }
}

/// Until the AI program closes the line.
async fn answer_ai(paths: &Paths) -> Result<()> {
    let connector = Connector::new(paths.clone())?;
    let (sender, mut lines) = tokio::sync::mpsc::channel(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if sender.blocking_send(line).is_err() {
                break;
            }
        }
    });
    while let Some(line) = lines.recv().await {
        connector.take(&line, |answer| {
            let mut out = std::io::stdout().lock();
            // When nobody reads any more, the end of the input follows by itself.
            let _ = out.write_all((answer + "\n").as_bytes()).and_then(|()| out.flush());
        });
    }
    connector.close().await;
    Ok(())
}

fn latest(store: &Store) -> Result<i64> {
    Ok(store.scans(1)?.first().context("no scans are saved yet")?.id)
}

fn local(time: chrono::DateTime<chrono::Utc>) -> String {
    time.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()
}

/// The first Ctrl-C stops the scan and keeps its results. The second ends the program at once.
fn stop_on_ctrl_c() -> CancellationToken {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\nStopping. What was found so far is kept.");
            token.cancel();
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    });
    cancel
}

/// Shows events on stderr. The moving line only appears on a real terminal.
fn progress(quiet: bool) -> impl FnMut(&ScanEvent) {
    let moving = !quiet && std::io::stderr().is_terminal();
    let clear = if moving { "\r\x1b[K" } else { "" };
    move |event| match event {
        ScanEvent::Warning(text) => eprintln!("{clear}note: {text}"),
        ScanEvent::Open { ip, port } if !quiet => {
            let service = port.service.as_deref().unwrap_or_default();
            eprintln!("{clear}open  {ip}  {}  {service}", port.label());
        }
        ScanEvent::Progress(p) if moving => {
            eprint!(
                "{clear}{:3.0}%  {} of {} addresses, {} alive, {} open ports",
                p.fraction() * 100.0,
                p.hosts_done,
                p.hosts_total,
                p.alive,
                p.open
            );
            if p.hosts_done == p.hosts_total {
                eprint!("{clear}");
            }
        }
        _ => {}
    }
}

fn makers(command: MakersCommand, paths: &Paths) -> Result<()> {
    let folder = paths.data_folder();
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let new = match command {
        MakersCommand::Show { mac: Some(mac) } => return print(&format!("{}\n", Makers::load(folder).of(&mac))),
        MakersCommand::Show { mac: None } => Makers::load(folder),
        MakersCommand::Update => Makers::update(folder, &today, &addresses(&saved(paths)?.maker_addresses)?)?,
        MakersCommand::Import { files } => Makers::import(folder, &today, &files)?,
    };
    print(&format!("List of {} from IEEE with {} blocks of addresses\n", new.date, new.count()))
}

async fn find_ipv6(wanted: Option<String>, folder: &Path, output: Output) -> Result<()> {
    let (adapter, found) = runner::blocking(move || {
        let list = net::interfaces();
        let named = wanted.map(|name| net::find_interface(&name, &list)).transpose()?.map(|i| i.name);
        let adapter = ipv6::adapter(&named.unwrap_or_default(), &list)?;
        Ok((adapter.name.clone(), ipv6::find(adapter)?))
    })
    .await?;
    if output == Output::Json {
        return print(&report::json(&serde_json::json!({ "interface": adapter, "devices": found }))?);
    }
    if found.is_empty() {
        return print(&format!("No IPv6 device answered on \"{adapter}\".\n"));
    }
    let makers = Makers::load(folder);
    let rows: Vec<Vec<String>> =
        found.iter().map(|n| vec![n.ip.to_string(), n.mac.clone(), makers.of(&n.mac).to_string()]).collect();
    let mut text = report::table(&["ADDRESS", "MAC", "ADAPTER MAKER"], &rows);
    text.push_str(&format!("\nTo scan one that starts with fe80, add -i \"{adapter}\".\n"));
    print(&text)
}

async fn interfaces(output: Output) -> Result<()> {
    let list = net::interfaces();
    let can = net::capabilities().await;
    if output == Output::Json {
        let value = serde_json::json!({ "interfaces": list, "capabilities": can });
        return print(&report::json(&value)?);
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

fn profile(command: ProfileCommand, paths: &Paths) -> Result<()> {
    match command {
        ProfileCommand::List { output } => {
            let config = saved(paths)?;
            if output == Output::Json {
                return print(&report::json(&config.profiles)?);
            }
            let rows: Vec<Vec<String>> = config
                .profiles
                .iter()
                .map(|(name, s)| {
                    vec![name.clone(), s.site.clone(), s.tcp.clone(), s.udp.clone(), s.targets.replace('\n', ", ")]
                })
                .collect();
            print(&report::table(&["NAME", "SITE", "TCP", "UDP", "TARGETS"], &rows))
        }
        ProfileCommand::Save { profile_name, options } => {
            let settings = options.settings(&saved(paths)?)?;
            plan::describe(&settings).context("this profile could not be scanned")?;
            Config::update(&paths.config, |c| c.set_profile(&profile_name, settings))?;
            eprintln!("Saved profile \"{}\" in {}.", profile_name.trim(), paths.config.display());
            Ok(())
        }
        ProfileCommand::FromScan { profile_name, id } => {
            let scan = Store::open(&paths.database)?.scan(id)?;
            let mut settings = history::profile_from(&scan);
            if scan.summary.client.is_some() {
                let adapters = net::interfaces();
                let fits = plan::adapter_for(&settings.targets, &adapters);
                settings.interface = fits.map(|adapter| adapter.name.clone()).unwrap_or_default();
                eprintln!("The adapter of the other computer is not used, because this computer has its own.");
                match fits {
                    Some(a) => eprintln!("\"{}\" is used, because these addresses are on its network.", a.name),
                    None => eprintln!("No adapter here is on that network now, so the one with the gateway is used."),
                }
            }
            plan::describe(&settings).context("this profile could not be scanned")?;
            Config::update(&paths.config, |c| c.set_profile(&profile_name, settings))?;
            eprintln!("Saved profile \"{}\" in {}.", profile_name.trim(), paths.config.display());
            Ok(())
        }
        ProfileCommand::Remove { name } => {
            Config::update(&paths.config, |c| c.remove_profile(&name))?;
            eprintln!("Removed profile \"{name}\".");
            Ok(())
        }
    }
}

fn port_lists(command: PortsCommand, paths: &Paths) -> Result<()> {
    match command {
        PortsCommand::List { output } => {
            let config = saved(paths)?;
            let own = config.port_lists.iter().map(|(name, p)| [name, p.of(Proto::Tcp), p.of(Proto::Udp), "your own"]);
            let rows = own.chain(LISTS.iter().map(|l| [l.word, l.tcp, l.ports(Proto::Udp), l.title]));
            if output == Output::Json {
                let list: Vec<_> = rows
                    .map(|[name, tcp, udp, about]| serde_json::json!({ "name": name, "tcp": tcp, "udp": udp, "about": about }))
                    .collect();
                return print(&report::json(&list)?);
            }
            let rows: Vec<Vec<String>> = rows.map(|row| [row[0], row[3], row[1], row[2]].map(short).to_vec()).collect();
            print(&report::table(&["NAME", "ABOUT", "TCP", "UDP"], &rows))
        }
        PortsCommand::Save { name, ports, udp } => {
            let (tcp, udp) = (ports.unwrap_or_default(), udp.unwrap_or_default());
            Config::update(&paths.config, |c| c.set_port_list(&name, &tcp, &udp))?;
            eprintln!("Saved. Use it with: --port-list \"{}\"", name.trim());
            Ok(())
        }
        PortsCommand::Remove { name } => {
            Config::update(&paths.config, |c| c.remove_port_list(&name))?;
            eprintln!("Removed port list \"{name}\".");
            Ok(())
        }
        PortsCommand::Export { file } => {
            let text = saved(paths)?.exported_lists()?;
            std::fs::write(&file, text).with_context(|| format!("could not write {}", file.display()))
        }
        PortsCommand::Import { file } => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("could not read {}", file.display()))?;
            let mut names = Vec::new();
            Config::update(&paths.config, |c| c.import_lists(&text).map(|found| names = found))?;
            eprintln!("Added: {}", names.join(", "));
            Ok(())
        }
    }
}

/// Asks on the terminal. Without one, for example in a scheduled task, the answer is no at once.
fn confirmed(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    eprint!("{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// The settings, with a word about each mistake in them. A scan must not stop to ask about it.
fn saved(paths: &Paths) -> Result<Config> {
    let (settings, report) = Config::read(&paths.config)?;
    if !report.problems.is_empty() {
        eprintln!("Mistakes in {}:", paths.config.display());
        for problem in &report.problems {
            eprintln!("  line {}: {}", problem.line, problem.text);
        }
        eprintln!("To go through them, run: settings check\n");
    }
    Ok(settings)
}

fn check_settings(path: &Path, yes: bool) -> Result<ExitCode> {
    let (settings, report) = Config::read(path)?;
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
            let copy = Config::correct(path)?;
            eprintln!("Done.{}", copy.map_or(String::new(), |c| format!(" Copy of the old file: {}", c.display())));
            left = false;
        } else {
            eprintln!("Nothing was changed. To write the file anew with the defaults, add --yes.");
        }
    }
    for aside in &settings.aside {
        eprintln!("The {} \"{}\" stays as you typed it. Correct it in {}.", aside.title(), aside.name, path.display());
    }
    Ok(ExitCode::from(u8::from(left || !settings.aside.is_empty())))
}

fn check_languages(paths: &Paths, details: bool) -> Result<ExitCode> {
    let folder = words::folder(paths.data_folder());
    let files = words::examine(&folder);
    if files.is_empty() {
        eprintln!("There are no language files in {}", folder.display());
    }
    for file in &files {
        eprintln!(
            "{}: {}{}",
            file.name,
            file.done.as_ref().map_or(String::new(), |done| format!("{done} ")),
            file.verdict()
        );
        for line in file.wrong.iter().filter(|_| details) {
            eprintln!("  {line}");
        }
    }
    let wrong = files.iter().any(|file| file.count > 0);
    if wrong && !details {
        eprintln!("To see what is wrong, add --details");
    }
    Ok(ExitCode::from(u8::from(wrong)))
}

fn clear(command: ClearCommand, paths: &Paths, store: impl Fn() -> Result<Store>) -> Result<()> {
    match command {
        ClearCommand::Settings { yes } => {
            // A file that cannot be read is one reason to clear it.
            let lost = Config::load(&paths.config).map_or_else(|_| "all settings".into(), |c| c.contents());
            if !yes {
                bail!("this would remove {lost}. To do it, add --yes");
            }
            let copy = Config::clear(&paths.config)?;
            eprintln!("Removed {lost}.{}", copy.map_or(String::new(), |c| format!(" Backup: {}", c.display())));
        }
        ClearCommand::History { before, yes } => {
            let store = store()?;
            let before = before.map(day_start).transpose()?;
            let lost = match before {
                Some(day) => report::scans(store.count_older(None, day)?),
                None => report::erased(store.counts()?),
            };
            if !yes {
                bail!("this would erase {lost}. To do it, add --yes");
            }
            let backup = backups::new_name(&paths.database);
            match before {
                Some(day) => drop(store.delete_older(None, day, &backup)?),
                None => store.erase_all(&backup)?,
            }
            eprintln!("Erased {lost}. Backup: {}", backup.display());
        }
    }
    Ok(())
}

fn backup(command: BackupCommand, paths: &Paths, store: impl Fn() -> Result<Store>) -> Result<()> {
    match command {
        BackupCommand::List => {
            let rows: Vec<Vec<String>> = backups::list(paths)?
                .iter()
                .map(|b| vec![b.name(), b.kind.title().into(), b.size(), b.path.display().to_string()])
                .collect();
            print(&report::table(&["NAME", "HOLDS", "SIZE", "PLACE"], &rows))?;
        }
        BackupCommand::Restore { name, yes } => {
            let backup = backups::find(paths, &name)?;
            let what = backup.kind.title();
            if !yes {
                bail!("this would replace all your {what} with those in the backup. To do it, add --yes");
            }
            let before = match backup.kind {
                Kind::Scans => {
                    let current = backups::new_name(&paths.database);
                    store()?.restore(&backup.path, &current)?;
                    Some(current)
                }
                Kind::Settings => Config::restore(&paths.config, &backup.path)?,
            };
            let before = before.map_or(String::new(), |b| format!(" What was there before: {}", b.display()));
            eprintln!("Restored your {what}.{before}");
        }
        BackupCommand::Delete { name, yes } => {
            let backup = backups::find(paths, &name)?;
            if !yes {
                bail!("this would delete a backup of your {} for good. To do it, add --yes", backup.kind.title());
            }
            backup.delete()?;
            eprintln!("Deleted {}.", backup.path.display());
        }
    }
    Ok(())
}

/// Keeps a table readable. JSON output has everything.
fn short(text: &str) -> String {
    let Some((most, _)) = text.char_indices().nth(57).filter(|_| text.chars().count() > 60) else {
        return text.to_string();
    };
    match text[..most].rfind(',') {
        Some(end) => format!("{},...", &text[..end]),
        None => format!("{}...", &text[..most]),
    }
}

async fn schedule(command: ScheduleCommand, paths: &Paths, store: &Store) -> Result<ExitCode> {
    match command {
        ScheduleCommand::List { output } => {
            let list = store.schedules()?;
            if output == Output::Json {
                print(&report::json(&list)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|s| {
                    vec![
                        s.id.to_string(),
                        s.profile.clone(),
                        report::duration(s.every_minutes as f64 * 60.0),
                        if s.enabled { local(s.next_due_at) } else { "disabled".into() },
                        s.last_scan_id.map(|id| id.to_string()).unwrap_or_default(),
                        s.last_error.clone().unwrap_or_default(),
                    ]
                })
                .collect();
            print(&report::table(&["ID", "PROFILE", "EVERY", "NEXT", "LAST SCAN", "LAST ERROR"], &rows))?;
        }
        ScheduleCommand::Add { profile, every } => {
            saved(paths)?.profile(&profile)?;
            let id = store.add_schedule(&profile, every)?;
            eprintln!("Added schedule {id}. It runs while the window or \"schedule run\" is open.");
        }
        ScheduleCommand::Remove { id } => store.remove_schedule(id)?,
        ScheduleCommand::Enable { id } => store.enable_schedule(id, true)?,
        ScheduleCommand::Disable { id } => store.enable_schedule(id, false)?,
        ScheduleCommand::Run { once } => {
            saved(paths)?;
            return run_schedules(once, &paths.config, store).await;
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_schedules(once: bool, config: &Path, store: &Store) -> Result<ExitCode> {
    const LOOK_EVERY: Duration = Duration::from_secs(10);
    let cancel = stop_on_ctrl_c();
    let mut failed = false;
    loop {
        while let Some((schedule, outcome)) = runner::run_due(store, config, cancel.clone(), progress(true)).await? {
            match outcome {
                Ok(finished) => {
                    print(&format!(
                        "{}  profile \"{}\"  scan {}  {}\n",
                        local(chrono::Utc::now()),
                        schedule.profile,
                        finished.id,
                        finished.status
                    ))?;
                    if finished.status == ScanStatus::Complete
                        && let Some(before) = store.previous_scan(finished.id)?
                    {
                        let diff = compare::compare(&store.scan(before)?, &store.scan(finished.id)?);
                        print(&format!("{}\n", report::comparison_text(&diff, false)))?;
                    }
                }
                Err(error) => {
                    failed = true;
                    eprintln!("profile \"{}\" failed: {error}", schedule.profile);
                }
            }
            if cancel.is_cancelled() {
                return Ok(ExitCode::from(130));
            }
        }
        if once {
            return Ok(if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS });
        }
        tokio::select! {
            _ = tokio::time::sleep(LOOK_EVERY) => {}
            _ = cancel.cancelled() => return Ok(ExitCode::SUCCESS),
        }
    }
}

/// What `--version` prints after the name.
static LONG_VERSION: LazyLock<String> = LazyLock::new(|| format!("{}\n{TERMS}", env!("CARGO_PKG_VERSION")));

/// One topic of the guide.
#[derive(Debug, Default)]
pub struct Topic {
    /// The place in the guide, such as 2.3.
    pub number: &'static str,
    pub section: &'static str,
    pub title: &'static str,
    /// The title in capitals. Links in the program and the files of translations go by it.
    pub key: String,
    pub text: String,
}

/// The topics of the guide in their order. A section starts with "## 2 Name" and a topic with "### 2.3 Name".
pub fn topics() -> &'static [Topic] {
    static TOPICS: LazyLock<Vec<Topic>> = LazyLock::new(|| {
        let mut found: Vec<Topic> = Vec::new();
        let mut section = "";
        for line in GUIDE.lines() {
            if let Some(name) = line.strip_prefix("## ") {
                section = name.split_once(' ').map_or(name, |(_, name)| name);
            } else if let Some((number, title)) = line.strip_prefix("### ").and_then(|line| line.split_once(' ')) {
                found.push(Topic { number, section, title, key: title.to_uppercase(), text: String::new() });
            } else if let Some(topic) = found.last_mut()
                && !(line.starts_with('[') && line.contains("]: #"))
            {
                topic.text.push_str(line.strip_prefix("#### ").unwrap_or(line));
                topic.text.push('\n');
            }
        }
        for topic in &mut found {
            topic.text = without_links(topic.text.trim_matches('\n'));
        }
        found
    });
    &TOPICS
}

/// Makes `"Targets"` of the link `[2.2 Targets]`, which can go on in the next line.
fn without_links(text: &str) -> String {
    let (mut plain, mut rest) = (String::new(), text);
    while let Some((before, after)) = rest.split_once('[') {
        plain.push_str(before);
        let link = after.split_once(']').and_then(|(link, after)| Some((link.split_once(' ')?, after)));
        match link {
            Some(((number, title), after))
                if number.contains('.') && number.chars().all(|c| c.is_ascii_digit() || c == '.') =>
            {
                plain.push_str(&format!("\"{title}\""));
                rest = after;
            }
            _ => {
                plain.push('[');
                rest = after;
            }
        }
    }
    plain + rest
}

/// The official list of all ports, for what the guide does not name.
#[cfg(any(feature = "gui", test))]
pub const PORT_REGISTRY: &str = "https://www.iana.org/assignments/service-names-port-numbers";
#[cfg(any(feature = "gui", test))]
pub const PORT_PAGE: &str = "WELL-KNOWN PORTS";
/// The topic of the guide that is about SYN scans.
#[cfg(feature = "gui")]
pub const SYN_PAGE: &str = "SYN SCAN";
#[cfg(feature = "gui")]
pub const USE_PAGE: &str = "RESPONSIBLE USE";
/// The page of the guide about AI programs.
#[cfg(feature = "gui")]
pub const AI_PAGE: &str = "AI CONNECTOR";
#[cfg(feature = "gui")]
pub const ABOUT_PAGE: &str = "ABOUT THIS PROGRAM";

/// What a port is for in plain words, from the table in the guide.
#[cfg(any(feature = "gui", test))]
pub fn purpose(proto: Proto, port: u16) -> Option<String> {
    topics().iter().find(|topic| topic.key == PORT_PAGE)?.text.lines().find_map(|line| {
        let (number, rest) = line.trim_start().split_once(' ')?;
        let (kind, text) = rest.trim_start().split_once(' ')?;
        let fits = number.parse() == Ok(port) && (kind == "both" || kind == proto.to_string().to_uppercase());
        fits.then(|| text.trim().to_string())
    })
}

fn guide(wanted: &str) -> anyhow::Result<String> {
    // A hyphen is easily forgotten, as in "right click".
    let simple = |text: &str| text.to_uppercase().replace('-', " ");
    let wanted = simple(wanted.trim().trim_end_matches('.'));
    let topics = topics();
    let page = |topic: &Topic| format!("{} {}\n\n{}\n", topic.number, topic.key, topic.text);
    let pages = |some: &[&Topic]| some.iter().map(|topic| page(topic)).collect::<Vec<_>>().join("\n\n");
    if wanted == "ALL" {
        return Ok(format!("{}\n\n{}", contents(), pages(&topics.iter().collect::<Vec<_>>())));
    }
    if wanted.is_empty() {
        let example = "Read one with its number, its name or the start of it, such as:  guide 2.2  or  guide targets\n\
                       A whole section:  guide 2\nEverything:  guide all\n";
        return Ok(format!("{}\n{example}", contents()));
    }
    let section: Vec<&Topic> =
        topics.iter().filter(|topic| topic.number.split('.').next() == Some(wanted.as_str())).collect();
    if !section.is_empty() {
        return Ok(pages(&section));
    }
    let found = topics
        .iter()
        .find(|topic| topic.number == wanted)
        .or_else(|| topics.iter().find(|topic| simple(&topic.key).starts_with(&wanted)))
        .or_else(|| topics.iter().find(|topic| simple(&topic.key).contains(&wanted)));
    let topic = found.ok_or_else(|| {
        anyhow::anyhow!("the guide has no topic \"{}\"; type \"guide\" to see them", wanted.to_lowercase())
    })?;
    Ok(page(topic))
}

/// The sections of the guide with their topics below them.
fn contents() -> String {
    let mut list = String::from("The guide has these topics:\n");
    let mut section = "";
    for topic in topics() {
        if topic.section != section {
            section = topic.section;
            let number = topic.number.split('.').next().unwrap_or_default();
            list.push_str(&format!("\n{number} {section}\n"));
        }
        list.push_str(&format!("    {} {}\n", topic.number, topic.title));
    }
    list
}

#[cfg(test)]
mod tests {
    use harms_network_scanner_core::ports::PortSet;
    use harms_network_scanner_core::services;

    use super::*;

    #[test]
    fn a_saved_scan_names_the_version_of_the_program() {
        assert_eq!(harms_network_scanner_core::VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn the_guide_is_found_by_topic() {
        assert!(guide("arp").unwrap().contains("--discovery arp"));
        assert!(guide("").unwrap().lines().count() > 8);
        assert!(topics().iter().all(|topic| guide("all").unwrap().contains(&topic.text)));
        assert!(guide("cooking").is_err() && guide("2.99").is_err());
        assert_eq!(guide("2.2").unwrap(), guide("targets").unwrap());
        for (wanted, button) in [
            ("import", "Clients"),
            ("send", "Send scans…"),
            ("right click", "More…"),
            ("whois", "Whois"),
            ("recursive", "Recursive query"),
            ("iterative", "Iterative query"),
            ("wake", "Wake on LAN"),
            ("certificate", "Certificate"),
            ("trace route", "Trace route"),
            ("password", "Encrypt the file with a password"),
            ("keep", "Keep with the scan"),
            ("clean up", "Clean up…"),
            ("make a profile", "Make profile…"),
        ] {
            assert!(
                guide(wanted).unwrap().contains(&format!("\"{button}\""))
                    || guide(wanted).unwrap().contains(&format!("    {button}")),
                "{wanted}"
            );
        }
        assert!(guide("2").unwrap().contains(&guide("2.2").unwrap()));
    }

    /// The links only work when the list at the start, the headings and the places at the end agree.
    #[test]
    fn the_guide_is_numbered_and_linked() {
        let mut headings = Vec::new();
        let (mut section, mut topic) = (0, 0);
        for line in GUIDE.lines() {
            if let Some(name) = line.strip_prefix("### ") {
                topic += 1;
                assert!(name.starts_with(&format!("{section}.{topic} ")), "{name}");
                headings.push(name);
            } else if let Some(name) = line.strip_prefix("## ").filter(|name| *name != "Contents") {
                (section, topic) = (section + 1, 0);
                assert!(name.starts_with(&format!("{section} ")), "{name}");
                headings.push(name);
            }
        }
        let start = GUIDE.split("\n## 1 ").next().unwrap();
        let listed: Vec<&str> = start
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("- [")?.strip_suffix(']'))
            .filter(|name| name.starts_with(|c: char| c.is_ascii_digit()))
            .collect();
        assert_eq!(listed, headings);
        let places: Vec<String> = headings
            .iter()
            .map(|name| {
                let place = name.to_lowercase().replace(' ', "-");
                format!("[{name}]: #{}", place.replace(|c: char| !c.is_alphanumeric() && c != '-', ""))
            })
            .collect();
        assert_eq!(GUIDE.lines().filter(|line| line.contains("]: #")).collect::<Vec<_>>(), places);
        // Every link in the text goes to one of them.
        for link in GUIDE.split('[').skip(1).filter_map(|rest| rest.split_once(']')).map(|(link, _)| link) {
            let link = link.split_whitespace().collect::<Vec<_>>().join(" ");
            if link.split(' ').next().is_some_and(|number| number.parse::<f32>().is_ok()) {
                assert!(headings.contains(&link.as_str()), "{link}");
            }
        }
        assert!(topics().iter().all(|topic| !topic.text.contains("]: #") && !topic.text.contains("####")));
    }

    #[test]
    fn every_port_that_can_be_picked_is_explained() {
        assert!(purpose(Proto::Tcp, 22).unwrap().starts_with("SSH"));
        assert!(purpose(Proto::Udp, 22).is_none() && GUIDE.contains(PORT_REGISTRY));
        for proto in [Proto::Tcp, Proto::Udp] {
            let lists = LISTS.iter().filter(|l| !["well-known", "all"].contains(&l.word));
            let listed = lists.flat_map(|l| {
                // Lists without UDP ports of their own use the TCP numbers, which UDP has no names for.
                let text = if proto == Proto::Tcp || l.ports(proto) != l.tcp { l.ports(proto) } else { "none" };
                PortSet::parse(text, proto).unwrap().iter().collect::<Vec<_>>()
            });
            let all = listed.chain(services::common(proto));
            let missing: Vec<u16> = all.filter(|port| purpose(proto, *port).is_none()).collect();
            assert!(missing.is_empty(), "{proto}: {missing:?}");
        }
    }

    #[test]
    fn long_text_is_cut_between_characters() {
        let name = "é".repeat(40);
        assert_eq!(short(&name), name);
        assert_eq!(short(&"é".repeat(61)), format!("{}...", "é".repeat(57)));
        assert_eq!(short(&format!("x{}", "端".repeat(70))), format!("x{}...", "端".repeat(56)));
        assert_eq!(short(&format!("büro,{}", "é".repeat(80))), "büro,...");
        assert_eq!(short(&"8080,".repeat(20)), format!("{}...", "8080,".repeat(11)));
    }

    #[test]
    fn arguments_are_consistent() {
        Args::command().debug_assert();
    }

    #[test]
    fn intervals() {
        assert_eq!((minutes("30m"), minutes("6h"), minutes("1d")), (Ok(30), Ok(360), Ok(1440)));
        for text in ["", "h", "0m", "5", "9999999999h", "400d", "-1h"] {
            assert!(minutes(text).is_err(), "{text}");
        }
    }

    #[test]
    fn options_override_a_profile() {
        let mut config = Config::default();
        let saved = ScanSettings { targets: "10.0.0.0/24".into(), retries: 4, ..Default::default() };
        config.set_profile("lan", saved).unwrap();
        let args = Args::parse_from(["x", "scan", "--profile", "lan", "-p", "22", "--no-banners"]);
        let Some(Command::Scan { options, .. }) = args.command else { panic!() };
        let settings = options.settings(&config).unwrap();
        assert_eq!((settings.targets.as_str(), settings.tcp.as_str(), settings.retries), ("10.0.0.0/24", "22", 4));
        assert!(!settings.banners && settings.resolve_names);
    }
}
