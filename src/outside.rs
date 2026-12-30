//! Command lines that do what a profile does, for a terminal or for a scheduler outside this program.
//!
//! The name of a profile may come from somebody else's file, so nothing in it may mean anything to the
//! terminal. A name that cannot be written safely gets no command line.

use std::path::Path;

use harms_network_scanner_core::Proto;
use harms_network_scanner_core::config::Config;
use harms_network_scanner_core::target::TargetSpec;
use harms_network_scanner_core::types::ScanSettings;

/// The program on another computer. Packages put it in /usr/bin, people and BSD in /usr/local/bin.
const PROGRAM: &str = "harms-network-scanner";
/// cron looks in /usr/bin by itself, but not in the other one.
const FIND: &str = "PATH=$PATH:/usr/local/bin ";

/// The words after the program that scan the profile. `None` if a terminal here could misread them.
fn words(folder: Option<&str>, profile: &str, quiet: bool) -> Option<Vec<String>> {
    let mut words = start(folder);
    if quiet {
        words.push("--quiet".into());
    }
    words.push(format!("--profile={profile}"));
    readable(words, cfg!(windows))
}

fn start(folder: Option<&str>) -> Vec<String> {
    let folder = folder.map(|folder| ["--data-dir".to_string(), folder.to_string()]);
    folder.into_iter().flatten().chain(["scan".to_string()]).collect()
}

fn readable(words: Vec<String>, windows: bool) -> Option<Vec<String>> {
    // Windows PowerShell passes these on in a way that ends the word too early.
    let misread = |word: &String| {
        word.contains(char::is_control) || windows && !plain(word, SAFE) && (word.contains('"') || word.ends_with('\\'))
    };
    (!words.iter().any(misread)).then_some(words)
}

/// Scans the profile once, from any folder: for PowerShell on Windows, for any shell elsewhere.
pub fn scan_command(program: &Path, folder: Option<&str>, profile: &str) -> Option<String> {
    let program = program.display().to_string();
    let words = words(folder, profile, false)?;
    Some(if cfg!(windows) { powershell(&program, &words) } else { shell(&program, &words) })
}

/// The same scan as the profile, with every setting written out, for this computer.
pub fn full_command(program: &Path, folder: Option<&str>, config: &Config, settings: &ScanSettings) -> Option<String> {
    let program = program.display().to_string();
    let mut words = start(folder);
    words.extend(options(config, settings)?);
    if !settings.interface.is_empty() {
        words.push(format!("--interface={}", settings.interface));
    }
    let words = readable(words, cfg!(windows))?;
    Some(if cfg!(windows) { powershell(&program, &words) } else { shell(&program, &words) })
}

/// Repeats the profile without this window: a PowerShell line for Task Scheduler, or a line for cron.
/// `Err` says why there is none.
pub fn repeat_command(
    program: &Path,
    folder: Option<&str>,
    profile: &str,
    minutes: u32,
) -> Result<String, &'static str> {
    let program = program.display().to_string();
    let words = words(folder, profile, true).ok_or(NAME_MISREAD)?;
    if cfg!(windows) { Ok(task(&program, &words, profile, minutes)) } else { cron(&shell(&program, &words), minutes) }
}

pub const NAME_MISREAD: &str =
    "A terminal would misread this profile. Use only letters, digits and spaces in its name and site.";
const PACE: &str = "cron cannot keep this pace. Use one such as 6, 12 or 24 hours.";

/// The same scan on a computer that has neither the profile nor the adapter nor the person's port lists.
pub fn elsewhere(config: &Config, settings: &ScanSettings, quiet: bool) -> Option<String> {
    let mut words = start(None);
    if quiet {
        words.push("--quiet".into());
    }
    words.extend(options(config, settings)?);
    let command = shell(PROGRAM, &readable(words, false)?);
    Some(if quiet { format!("{FIND}{command}") } else { command })
}

/// The targets and every setting, also the usual ones, so that all of them can be seen and changed.
fn options(config: &Config, settings: &ScanSettings) -> Option<Vec<String>> {
    // cron takes no more than one line.
    let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let addresses = |text: &str| text.parse::<TargetSpec>().map_or_else(|_| one_line(text), |spec| spec.canonical());
    let targets = addresses(&settings.targets);
    if targets.is_empty() || targets.starts_with('-') {
        return None;
    }
    let mut words = vec![targets];
    let exclude = addresses(&settings.exclude);
    // Without this the program would leave out the gateway by itself.
    words.push(if exclude.is_empty() { "--include-gateway".into() } else { format!("--exclude={exclude}") });
    words.extend([
        format!("--ports={}", one_line(&config.ports_or_list(&settings.tcp, Proto::Tcp))),
        format!("--udp={}", one_line(&config.ports_or_list(&settings.udp, Proto::Udp))),
        format!("--technique={}", settings.technique),
        format!("--discovery={}", settings.discovery),
        format!("--concurrency={}", settings.concurrency),
        format!("--timeout={}", settings.timeout_ms),
        format!("--retries={}", settings.retries),
        format!("--rate={}", settings.rate),
    ]);
    words.push(if settings.scan_unknown { "--scan-unknown" } else { "--skip-unknown" }.into());
    if !settings.banners {
        words.push("--no-banners".into());
    }
    if !settings.resolve_names {
        words.push("--no-names".into());
    }
    let site = one_line(&settings.site);
    if !site.is_empty() {
        words.push(format!("--site={site}"));
    }
    Some(words)
}

/// The line for cron. Not every pace fits in its hours and minutes.
pub fn cron(command: &str, every_minutes: u32) -> Result<String, &'static str> {
    let when = match every_minutes {
        1440 => "0 0 * * *".to_string(),
        10080 => "0 0 * * 0".to_string(),
        m if m < 60 && 60 % m == 0 => format!("*/{m} * * * *"),
        m if m % 60 == 0 && m < 1440 && 1440 % m == 0 => format!("0 */{} * * *", m / 60),
        _ => return Err(PACE),
    };
    // A bare percent sign means a new line to cron.
    Ok(format!("{when} {}", command.replace('%', "\\%")))
}

/// Makes a task that also runs on a laptop without its charger, and catches up after sleep.
fn task(program: &str, words: &[String], profile: &str, every_minutes: u32) -> String {
    // Task names cannot hold these.
    let name: String = profile.chars().map(|c| if "\\/:*?\"<>|".contains(c) { '-' } else { c }).collect();
    // Windows itself takes these apart, and it knows double quotes only.
    let whole = |word: &String| if plain(word, SAFE) { word.clone() } else { format!("\"{word}\"") };
    let arguments = words.iter().map(whole).collect::<Vec<_>>().join(" ");
    format!(
        "Register-ScheduledTask -Force -TaskName {} \
         -Action (New-ScheduledTaskAction -Execute {} -Argument {}) \
         -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes {every_minutes})) \
         -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable)",
        single(&format!("Harms Network Scanner {name}")),
        single(program),
        single(&arguments),
    )
}

/// What PowerShell and Command Prompt leave alone. A comma is not among them: PowerShell makes a list of it.
const SAFE: &str = "\\/._-=:";

fn plain(word: &str, also: &str) -> bool {
    !word.is_empty() && word.chars().all(|c| c.is_alphanumeric() || also.contains(c))
}

/// Without quotes, where none are needed, the line works in Command Prompt too.
fn powershell(program: &str, words: &[String]) -> String {
    let quoted = |word: &str| if plain(word, SAFE) { word.to_string() } else { single(word) };
    let start = quoted(program);
    let start = if start == program { start } else { format!("& {start}") };
    std::iter::once(start).chain(words.iter().map(|word| quoted(word))).collect::<Vec<_>>().join(" ")
}

/// PowerShell reads nothing inside single quotes, but takes curly ones for the same thing.
fn single(word: &str) -> String {
    let mut text = String::from("'");
    for c in word.chars() {
        text.push(c);
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            text.push(c);
        }
    }
    text + "'"
}

fn shell(program: &str, words: &[String]) -> String {
    let quoted = |word: &str| match plain(word, "/._-=:,+@") {
        true => word.to_string(),
        false => format!("'{}'", word.replace('\'', "'\\''")),
    };
    std::iter::once(program).chain(words.iter().map(String::as_str)).map(quoted).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_means_nothing_to_powershell() {
        let scan = |program: &str, name: &str| powershell(program, &words(None, name, false).unwrap());
        assert_eq!(scan("C:\\Tools\\s.exe", "home"), "C:\\Tools\\s.exe scan --profile=home");
        assert_eq!(scan("C:\\My Tools\\s.exe", "home lan"), "& 'C:\\My Tools\\s.exe' scan '--profile=home lan'");
        assert_eq!(scan("s.exe", "a'; calc; $(calc)`"), "s.exe scan '--profile=a''; calc; $(calc)`'");
        assert_eq!(scan("s.exe", "a’; calc"), "s.exe scan '--profile=a’’; calc'");
        assert_eq!(words(None, "a\nb", false), None);
        assert_eq!(words(None, "a\"b", false).is_none(), cfg!(windows));
    }

    #[test]
    fn a_name_means_nothing_to_a_shell() {
        let words = words(Some("/my data"), "a'; ls $(ls)", true).unwrap();
        assert_eq!(shell("/opt/s", &words), "/opt/s --data-dir '/my data' scan --quiet '--profile=a'\\''; ls $(ls)'");
    }

    #[test]
    fn task_scheduler_gets_the_name_in_one_piece() {
        let task = task("C:\\My Tools\\s.exe", &words(None, "Joe's lan", true).unwrap(), "Joe's lan", 90);
        assert!(task.contains("-TaskName 'Harms Network Scanner Joe''s lan' "), "{task}");
        assert!(
            task.contains("-Execute 'C:\\My Tools\\s.exe' -Argument 'scan --quiet \"--profile=Joe''s lan\"')"),
            "{task}"
        );
        assert!(task.contains("-Minutes 90)"), "{task}");
    }

    #[test]
    fn another_computer_needs_no_profile() {
        let mut config = Config::default();
        config.set_port_list("mine", "22,8443", "none").unwrap();
        let settings = ScanSettings {
            targets: "192.168.1.0/24 # office\n192.168.2.7".into(),
            tcp: "mine".into(),
            interface: "Ethernet 3".into(),
            site: "Joe's 50% shop".into(),
            banners: false,
            ..Default::default()
        };
        let command = elsewhere(&config, &settings, true).unwrap();
        assert_eq!(
            command.strip_prefix(FIND).unwrap(),
            "harms-network-scanner scan --quiet 192.168.1.0/24,192.168.2.7 --include-gateway --ports=22,8443 --udp=none --technique=connect \
             --discovery=auto --concurrency=256 --timeout=1000 --retries=1 --rate=0 --scan-unknown --no-banners \
             '--site=Joe'\\''s 50% shop'"
        );
        assert!(elsewhere(&config, &settings, false).unwrap().starts_with("harms-network-scanner scan 192."));
        let here = full_command(Path::new("s"), None, &config, &settings).unwrap();
        assert!(here.contains("Ethernet 3") && here.contains("22,8443") && !here.contains("--quiet"), "{here}");
        let words = options(&config, &settings).unwrap();
        assert!(
            powershell("s", &words).starts_with("s '192.168.1.0/24,192.168.2.7' --include-gateway '--ports=22,8443' ")
        );
        assert_eq!(options(&config, &ScanSettings { targets: "-x".into(), ..settings.clone() }), None);
        assert_eq!(readable(vec!["--site=a\"b".into()], true), None);
        let line = cron(&command, 360).unwrap();
        assert!(
            line.starts_with("0 */6 * * * PATH=$PATH:/usr/local/bin harms-") && line.contains("50\\% shop"),
            "{line}"
        );
        assert_eq!(cron("x", 30).unwrap(), "*/30 * * * * x");
        assert!(cron("x", 45).is_err() && cron("x", 5 * 60).is_err());
    }

    /// Needs the finished program, in `SCANNER`. It makes a real task and removes it again.
    #[cfg(windows)]
    #[test]
    #[ignore = "changes Task Scheduler"]
    fn windows_takes_the_lines() {
        use std::process::Command;
        let program = std::path::PathBuf::from(std::env::var_os("SCANNER").unwrap());
        let folder = std::env::temp_dir().join("scanner of Joe's");
        let folder = folder.to_str().unwrap();
        let name = "Joe's $(calc) & 50% lan";
        let own = |words: &[&str]| {
            let done = Command::new(&program).args(["--data-dir", folder]).args(words).output().unwrap();
            String::from_utf8_lossy(&done.stdout).into_owned()
        };
        let paste = |line: &str| {
            let mut shell = Command::new("powershell");
            let mut done =
                shell.args(["-NoProfile", "-Command", "-"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
            std::io::Write::write_all(
                &mut done.stdin.take().unwrap(),
                format!("{line}\nexit $LASTEXITCODE\n").as_bytes(),
            )
            .unwrap();
            assert!(done.wait().unwrap().success(), "{line}");
        };
        let scans = || own(&["history", "-o", "json"]).matches("\"started_at\"").count();
        own(&["profile", "save", name, "127.0.0.1", "-p", "445"]);
        paste(&scan_command(&program, Some(folder), name).unwrap());
        assert_eq!(scans(), 1, "{}", own(&["history", "-o", "json"]));
        let settings = ScanSettings {
            targets: "127.0.0.1, 127.0.0.2, 127.0.0.3".into(),
            exclude: "127.0.0.3".into(),
            tcp: "445, 135".into(),
            site: "Joe's & $(calc) shop".into(),
            ..Default::default()
        };
        paste(&full_command(&program, Some(folder), &Config::default(), &settings).unwrap());
        let list = own(&["history", "-o", "json"]);
        assert!(scans() == 2 && list.contains(&settings.site) && list.contains("\"hosts\": 2,"), "{list}");
        paste(&repeat_command(&program, Some(folder), name, 90).unwrap());
        let task = "'Harms Network Scanner Joe''s $(calc) & 50% lan'";
        paste(&format!("(Get-ScheduledTask {task}).Triggers.Repetition.Interval; Start-ScheduledTask {task}"));
        let done = (0..60).any(|_| {
            std::thread::sleep(std::time::Duration::from_secs(1));
            scans() >= 3
        });
        paste(&format!("Get-ScheduledTaskInfo {task}; Unregister-ScheduledTask {task} -Confirm:$false"));
        assert!(done, "the task did not scan");
    }
}
