//! Reads the command line. One table describes every command, and both the reading and the help text
//! come from it, so they cannot disagree.

pub struct Opt {
    short: Option<char>,
    long: &'static str,
    /// What its value is called; empty for a switch.
    value: &'static str,
    help: &'static str,
}

pub struct Command {
    pub name: &'static str,
    words: &'static str,
    least: usize,
    most: usize,
    options: &'static [&'static [Opt]],
    help: &'static str,
}

const fn opt(short: char, long: &'static str, value: &'static str, help: &'static str) -> Opt {
    Opt { short: Some(short), long, value, help }
}

const fn long(long: &'static str, value: &'static str, help: &'static str) -> Opt {
    Opt { short: None, long, value, help }
}

const GLOBAL: &[Opt] = &[
    long("cli", "", "Stay in the terminal even without a command"),
    long("data-dir", "FOLDER", "Keep settings and history in this folder"),
    opt('h', "help", "", "Show help"),
    opt('V', "version", "", "Show the version"),
];

const SCAN: &[Opt] = &[
    long("profile", "NAME", "Start from a saved profile; options given here win"),
    long("targets-file", "FILE", "Read more targets from a file; # starts a comment"),
    opt('x', "exclude", "ADDRESSES", "Addresses to leave out"),
    long("include-gateway", "", "Also scan the router or firewall of this network, which is left out otherwise"),
    long("port-list", "NAME", "A named list of ports, such as web, rdp or dns (see the ports list command)"),
    opt('p', "ports", "PORTS", "TCP ports: 22,80,8000-8100, or quick, common, well-known, web, all, none"),
    opt('u', "udp", "PORTS", "UDP ports: 53,161, or none, common, dns, vpn and more (see the guide)"),
    long("technique", "connect|syn", "connect always works; syn needs Npcap on Windows, root on Linux"),
    long("discovery", "auto|arp|tcp|off", "How to find hosts; off scans every address"),
    long("skip-unknown", "", "Do not port-scan addresses that stayed silent during discovery"),
    long("scan-unknown", "", "Port-scan silent addresses too (the default)"),
    opt('c', "concurrency", "N", "Probes in flight at once"),
    opt('t', "timeout", "MS", "Milliseconds to wait for each answer"),
    opt('r', "retries", "N", "Extra tries for ports that do not answer"),
    long("rate", "N", "Most probes per second; 0 means no limit"),
    long("no-banners", "", "Do not read greetings from open ports"),
    long("no-names", "", "Do not look up host names"),
    opt('i', "interface", "NAME", "Send from this adapter (see the interfaces command)"),
    long("notes", "TEXT", "Notes about the site, such as its address and contact"),
    long("site", "LABEL", "Your label for the network; keeps equal private ranges at different sites apart"),
];

const TEXT_OR_JSON: &[Opt] = &[opt('o', "output", "table|json", "Form of the result")];
const ANY_OUTPUT: &[Opt] = &[opt('o', "output", "table|json|csv", "Form of the result")];

const YES: &[Opt] = &[long("yes", "", "Really do it; without this, only says what would be lost")];

const RUN: &[Opt] = &[
    long("name", "LABEL", "Label for this target in the history"),
    long("diff", "", "Also show what changed since the last scan of the same target"),
    long(
        "original",
        "",
        "With --diff or --save-changes: compare with the scan marked as original instead of the last one",
    ),
    long("save-changes", "PLACE", "Add what changed to the end of this file, or to a new file if this is a folder"),
    long("describe", "", "Only show what would be scanned; sends nothing"),
    opt('q', "quiet", "", "No progress on stderr"),
];

const fn command(
    name: &'static str,
    words: &'static str,
    (least, most): (usize, usize),
    options: &'static [&'static [Opt]],
    help: &'static str,
) -> Command {
    Command { name, words, least, most, options, help }
}

const MANY: usize = usize::MAX;

const COMMANDS: &[Command] = &[
    command("scan", "[TARGETS]...", (0, MANY), &[SCAN, RUN, ANY_OUTPUT], "Scan addresses and save the result"),
    command(
        "describe",
        "[TARGETS]...",
        (0, MANY),
        &[SCAN, TEXT_OR_JSON],
        "Show what a scan would touch, without sending anything",
    ),
    command("interfaces", "", (0, 0), &[TEXT_OR_JSON], "List network adapters and what this program may do here"),
    command(
        "find-ipv6",
        "",
        (0, 0),
        &[&[opt('i', "interface", "NAME", "Look on this adapter instead of the usual one")], TEXT_OR_JSON],
        "Find the IPv6 devices on the local network",
    ),
    command(
        "history",
        "",
        (0, 0),
        &[&[opt('n', "limit", "N", "How many scans to list (20)")], TEXT_OR_JSON],
        "List saved scans, newest first",
    ),
    command("show", "[ID]", (0, 1), &[ANY_OUTPUT], "Show one saved scan (the latest if no number is given)"),
    command(
        "diff",
        "[ID]",
        (0, 1),
        &[
            &[
                long("since", "ID", "Older scan; the previous complete one of the same target if left out"),
                long("original", "", "Compare with the scan marked as original instead"),
            ],
            TEXT_OR_JSON,
        ],
        "Show what changed between two scans",
    ),
    command("original", "ID", (1, 1), &[], "Mark a scan as the original that later ones are compared with"),
    command("delete", "ID", (1, 1), &[], "Delete a saved scan"),
    command("profile list", "", (0, 0), &[TEXT_OR_JSON], "List profiles"),
    command("profile save", "NAME [TARGETS]...", (1, MANY), &[SCAN], "Create or replace a profile from scan options"),
    command("profile remove", "NAME", (1, 1), &[], "Delete a profile"),
    command("makers show", "[MAC]", (0, 1), &[], "Who made the adapter with this MAC address, or the age of the list"),
    command("makers update", "", (0, 0), &[], "Fetch the newest list of adapter makers from IEEE"),
    command("makers import", "FILE...", (1, MANY), &[], "Read the list from CSV files that you downloaded from IEEE"),
    command("ports list", "", (0, 0), &[TEXT_OR_JSON], "List the port lists that --port-list knows"),
    command(
        "ports save",
        "NAME",
        (1, 1),
        &[&[opt('p', "ports", "PORTS", "TCP ports of the list"), opt('u', "udp", "PORTS", "UDP ports of the list")]],
        "Create or replace a port list of your own",
    ),
    command("ports remove", "NAME", (1, 1), &[], "Delete a port list of your own"),
    command("ports export", "FILE", (1, 1), &[], "Write your own port lists to a file for another computer or version"),
    command("ports import", "FILE", (1, 1), &[], "Add the port lists from such a file"),
    command("schedule list", "", (0, 0), &[TEXT_OR_JSON], "List schedules"),
    command(
        "schedule add",
        "PROFILE",
        (1, 1),
        &[&[long("every", "TIME", "Time between scans, such as 30m, 6h or 1d")]],
        "Scan a profile again and again",
    ),
    command(
        "schedule command",
        "ID",
        (1, 1),
        &[&[long("linux", "", "For a Linux computer: the settings written out, and the line for cron")]],
        "Show the command line for another scheduler, such as cron",
    ),
    command("schedule remove", "ID", (1, 1), &[], "Delete a schedule"),
    command("schedule enable", "ID", (1, 1), &[], "Resume a schedule"),
    command("schedule disable", "ID", (1, 1), &[], "Pause a schedule"),
    command(
        "schedule run",
        "",
        (0, 0),
        &[&[long("once", "", "Run what is due now and exit; for cron or Windows Task Scheduler")]],
        "Run schedules as they come due, until stopped",
    ),
    command(
        "settings check",
        "",
        (0, 0),
        &[&[long("yes", "", "Put in the defaults without asking; a copy of the file is kept")]],
        "Find mistakes in the settings file; offers to put in the defaults",
    ),
    command("clear settings", "", (0, 0), &[YES], "Forget all profiles, port lists and preferences; keeps a backup"),
    command("clear history", "", (0, 0), &[YES], "Erase all saved scans and schedules; keeps a backup"),
    command("backup list", "", (0, 0), &[], "List the backups that were made before clearing or erasing"),
    command("backup restore", "NAME", (1, 1), &[YES], "Put a backup back; what is there now becomes a backup"),
    command("backup delete", "NAME", (1, 1), &[YES], "Delete a backup for good"),
    command(
        "guide",
        "[TOPIC]",
        (0, MANY),
        &[],
        "List the topics of the user guide, or read one; all prints everything",
    ),
    command("gui", "", (0, 0), &[], "Open the window (also what happens without a command)"),
];

#[derive(Debug, Default, PartialEq)]
pub struct Args {
    /// Empty without a command.
    pub command: &'static str,
    pub words: Vec<String>,
    options: Vec<(&'static str, String)>,
}

impl Args {
    /// The last one wins, as people expect after editing a long command.
    pub fn get(&self, long: &str) -> Option<&str> {
        self.options.iter().rev().find(|(name, _)| *name == long).map(|(_, value)| value.as_str())
    }

    pub fn has(&self, long: &str) -> bool {
        self.get(long).is_some()
    }

    pub fn number<T: std::str::FromStr>(&self, long: &str) -> Result<Option<T>, String> {
        let wrong = |text| format!("--{long} needs a whole number, not \"{text}\"");
        self.get(long).map(|text| text.parse().map_err(|_| wrong(text))).transpose()
    }
}

pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut arguments = arguments.into_iter();
    let mut args = Args::default();
    let mut command: Option<&Command> = None;
    // "profile" or "schedule", until the word after it is read.
    let mut group = String::new();
    let mut only_words = false;
    while let Some(argument) = arguments.next() {
        if !only_words && argument == "--" {
            only_words = true;
        } else if !only_words && argument.starts_with('-') && argument.len() > 1 {
            read_option(&argument, command, &mut arguments, &mut args)?;
        } else if command.is_some() {
            args.words.push(argument);
        } else {
            let name = if group.is_empty() { argument } else { format!("{group} {argument}") };
            command = COMMANDS.iter().find(|c| c.name == name);
            if let Some(command) = command {
                args.command = command.name;
            } else if group.is_empty() && COMMANDS.iter().any(|c| c.name.split_once(' ').is_some_and(|g| g.0 == name)) {
                group = name;
            } else {
                return Err(format!("there is no command \"{name}\""));
            }
        }
    }
    if args.has("help") || args.has("version") {
        return Ok(args);
    }
    match command {
        Some(c) if args.words.len() < c.least => Err(format!("{} needs {}", c.name, c.words)),
        Some(c) if args.words.len() > c.most => {
            Err(format!("{} does not know what to do with \"{}\"", c.name, args.words[c.most]))
        }
        None if !group.is_empty() => {
            let prefix = format!("{group} ");
            let known: Vec<_> = COMMANDS.iter().filter_map(|c| c.name.strip_prefix(&prefix)).collect();
            Err(format!("{group} needs one of: {}", known.join(", ")))
        }
        _ => Ok(args),
    }
}

/// `--long value`, `--long=value`, `-s value`, `-svalue`, or switches joined as in `-qh`.
fn read_option(
    argument: &str,
    command: Option<&Command>,
    rest: &mut impl Iterator<Item = String>,
    args: &mut Args,
) -> Result<(), String> {
    let known = || command.into_iter().flat_map(|c| c.options).copied().chain([GLOBAL]).flatten();
    let unknown = |name: &str| match command {
        Some(c) => format!("{} has no option {name}", c.name),
        None => format!("there is no option {name} before a command"),
    };
    let mut next = |shown: &str| rest.next().ok_or_else(|| format!("{shown} needs a value"));
    if let Some(text) = argument.strip_prefix("--") {
        let (name, attached) = text.split_once('=').map_or((text, None), |(name, value)| (name, Some(value)));
        let shown = format!("--{name}");
        let option = known().find(|o| o.long == name).ok_or_else(|| unknown(&shown))?;
        let value = match (option.value.is_empty(), attached) {
            (true, Some(_)) => return Err(format!("{shown} takes no value")),
            (true, None) => String::new(),
            (false, Some(value)) => value.to_string(),
            (false, None) => next(&shown)?,
        };
        args.options.push((option.long, value));
        return Ok(());
    }
    let mut letters = argument[1..].chars();
    while let Some(letter) = letters.next() {
        let shown = format!("-{letter}");
        let option = known().find(|o| o.short == Some(letter)).ok_or_else(|| unknown(&shown))?;
        if option.value.is_empty() {
            args.options.push((option.long, String::new()));
            continue;
        }
        let attached = letters.as_str().trim_start_matches('=');
        let value = if attached.is_empty() { next(&shown)? } else { attached.to_string() };
        args.options.push((option.long, value));
        break;
    }
    Ok(())
}

/// Lines up two columns and wraps the second one for an 80-column terminal at word ends.
fn columns(rows: &[(String, &str)], out: &mut String) {
    const WIDTH: usize = 80;
    let left = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0) + 4;
    for (name, help) in rows {
        let mut line = format!("{:<left$}", format!("  {name}"));
        for word in help.split(' ') {
            if line.len() + word.len() > WIDTH {
                out.push_str(line.trim_end());
                out.push('\n');
                line = " ".repeat(left);
            }
            line.push_str(word);
            line.push(' ');
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
}

pub fn help(command: &str, program: &str) -> String {
    let show = |o: &Opt| {
        let short = o.short.map_or("    ".to_string(), |c| format!("-{c}, "));
        (format!("{short}--{} {}", o.long, o.value).trim_end().to_string(), o.help)
    };
    let global: Vec<_> = GLOBAL.iter().map(show).collect();
    let mut text;
    if let Some(command) = COMMANDS.iter().find(|c| c.name == command) {
        text = format!("{}\n\nUsage: {program} {} [OPTIONS] {}", command.help, command.name, command.words);
        text = format!("{}\n\nOptions:\n", text.trim_end());
        let mut rows: Vec<_> = command.options.iter().copied().flatten().map(show).collect();
        rows.extend(global);
        columns(&rows, &mut text);
    } else {
        text = format!(
            "Finds hosts and open ports, remembers every scan, and shows what changed.\n\n\
             Usage: {program} [OPTIONS] [COMMAND]\n\n\
             Without a command it opens the window.\n\nCommands:\n"
        );
        let rows: Vec<_> = COMMANDS.iter().map(|c| (c.name.to_string(), c.help)).collect();
        columns(&rows, &mut text);
        text.push_str("\nOptions:\n");
        columns(&global, &mut text);
        text.push_str(&format!("\n\"{program} scan --help\" shows the options of one command.\n"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str) -> Result<Args, String> {
        parse(line.split(' ').filter(|w| !w.is_empty()).map(String::from))
    }

    #[test]
    fn values_can_be_written_in_every_usual_way() {
        let args = read("--data-dir d scan 10.0.0.1 -p 22 -t500 --rate=5 -qojson --udp 53 -- -x").unwrap();
        assert_eq!((args.command, args.words), ("scan", vec!["10.0.0.1".to_string(), "-x".into()]));
        let args = read("--data-dir d scan 10.0.0.1 -p 22 -t500 --rate=5 -qojson --udp 53 -p 80").unwrap();
        for (name, value) in
            [("data-dir", "d"), ("ports", "80"), ("timeout", "500"), ("rate", "5"), ("output", "json"), ("quiet", "")]
        {
            assert_eq!(args.get(name), Some(value), "{name}");
        }
        assert_eq!(args.number("timeout"), Ok(Some(500)));
        assert!(args.number::<u32>("ports").is_ok() && args.number::<u32>("output").is_err());
        assert_eq!(read("profile save lan 10.0.0.0/24").unwrap().command, "profile save");
        assert_eq!(read("").unwrap(), Args::default());
    }

    #[test]
    fn every_example_in_the_guide_is_understood() {
        let name = env!("CARGO_PKG_NAME");
        let examples = crate::guide::GUIDE.lines().filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix(' '));
        let mut count = 0;
        for example in examples {
            // A file or program after > or | is the terminal's business.
            let example = example.split(['>', '|']).next().unwrap_or_default();
            read(example).unwrap_or_else(|error| panic!("{example}: {error}"));
            count += 1;
        }
        assert!(count > 30, "{count}");
    }

    #[test]
    fn mistakes_are_refused() {
        for line in [
            "scna",
            "profile",
            "profile sav",
            "scan --prots 22",
            "scan -p",
            "scan --quiet=1",
            "-p 22",
            "delete",
            "delete 1 2",
            "history -p 22",
            "schedule run --one",
        ] {
            assert!(read(line).is_err(), "{line}");
        }
        assert!(read("scan --help -p").is_err() && read("delete --help").is_ok());
    }

    #[test]
    fn the_table_is_consistent_and_help_fits_a_terminal() {
        for command in COMMANDS {
            let options: Vec<_> = command.options.iter().copied().flatten().chain(GLOBAL).collect();
            for (at, option) in options.iter().enumerate() {
                let same = |o: &&&Opt| o.long == option.long || (o.short.is_some() && o.short == option.short);
                assert_eq!(options[at..].iter().filter(same).count(), 1, "{} --{}", command.name, option.long);
            }
            let text = help(command.name, "x");
            assert!(text.lines().all(|line| line.len() <= 80), "{text}");
        }
        assert!(help("", "x").contains("schedule run"));
    }
}
