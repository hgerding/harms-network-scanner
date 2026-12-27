//! Command lines for schedulers outside this program, such as Windows Task Scheduler.

use std::path::Path;

use harms_network_scanner_windows_gui_only::ScanSettings;
use harms_network_scanner_windows_gui_only::target::TargetSpec;

/// Where the guide says to put the program on Linux. cron needs the full path.
const LINUX_PROGRAM: &str = "/usr/local/bin/harms-network-scanner-windows-gui-only";

/// Scans the profile once, from any folder.
pub fn scan_command(program: &Path, folder: Option<&Path>, profile: &str) -> String {
    let mut words = vec![program.display().to_string()];
    if let Some(folder) = folder {
        let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
        words.extend(["--data-dir".into(), folder.display().to_string()]);
    }
    words.extend(["scan".into(), "--quiet".into(), format!("--profile={profile}")]);
    words.iter().map(|word| quoted(word)).collect::<Vec<_>>().join(" ")
}

/// Makes a task in Windows Task Scheduler that runs the command again and again, if it can.
pub fn task_command(command: &str, profile: &str, every_minutes: u32) -> Option<String> {
    const DAY: u32 = 24 * 60;
    let (unit, count) = match every_minutes {
        m if m % DAY == 0 && m / DAY <= 365 => ("DAILY", m / DAY),
        m if m % 60 == 0 && m < DAY => ("HOURLY", m / 60),
        m if m < DAY => ("MINUTE", m),
        _ => return None,
    };
    // Task names cannot hold these, and schtasks takes at most 261 characters to run.
    let name: String = profile.chars().map(|c| if "\\/:*?\"<>|%".contains(c) { '-' } else { c }).collect();
    let name = format!("Harms Network Scanner {name}");
    (command.chars().count() <= 261)
        .then(|| format!("schtasks /Create /TN {} /SC {unit} /MO {count} /TR {}", quoted(&name), quoted(command)))
}

/// Scans with the same settings on a Linux computer, which knows neither the profile nor the adapter.
pub fn linux_command(settings: &ScanSettings, name: &str) -> String {
    let usual = ScanSettings::default();
    // One line, because cron takes no more, and without comments.
    let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let addresses = |text: &str| text.parse::<TargetSpec>().map_or_else(|_| one_line(text), |spec| spec.canonical());
    let mut words = vec![LINUX_PROGRAM.to_string(), "scan".into(), addresses(&settings.targets)];
    let mut option = |name: &str, value: String, usual: String| {
        if value != usual {
            words.push(format!("--{name}={value}"));
        }
    };
    if !settings.exclude.trim().is_empty() {
        option("exclude", addresses(&settings.exclude), String::new());
    }
    option("ports", one_line(&settings.tcp), usual.tcp);
    option("udp", one_line(&settings.udp), usual.udp);
    option("technique", settings.technique.to_string(), usual.technique.to_string());
    option("discovery", settings.discovery.to_string(), usual.discovery.to_string());
    option("concurrency", settings.concurrency.to_string(), usual.concurrency.to_string());
    option("timeout", settings.timeout_ms.to_string(), usual.timeout_ms.to_string());
    option("retries", settings.retries.to_string(), usual.retries.to_string());
    option("rate", settings.rate.to_string(), usual.rate.to_string());
    option("site", one_line(&settings.site), usual.site);
    option("notes", one_line(&settings.notes), usual.notes);
    option("name", one_line(name), String::new());
    for (wanted, switch) in [
        // Without this the program would leave out the gateway by itself.
        (settings.exclude.trim().is_empty(), "--include-gateway"),
        (!settings.scan_unknown, "--skip-unknown"),
        (!settings.banners, "--no-banners"),
        (!settings.resolve_names, "--no-names"),
        (true, "--quiet"),
    ] {
        if wanted {
            words.push(switch.into());
        }
    }
    words.iter().map(|word| unix_quoted(word)).collect::<Vec<_>>().join(" ")
}

/// The line for cron, the scheduler of Linux. `None` for a pace that it cannot keep.
pub fn cron_line(command: &str, every_minutes: u32) -> Option<String> {
    let when = match every_minutes {
        1440 => "0 0 * * *".to_string(),
        10080 => "0 0 * * 0".to_string(),
        m if m < 60 && 60 % m == 0 => format!("*/{m} * * * *"),
        m if m % 60 == 0 && m < 1440 && 1440 % m == 0 => format!("0 */{} * * *", m / 60),
        _ => return None,
    };
    // A bare percent sign means a new line to cron.
    Some(format!("{when} {}", command.replace('%', "\\%")))
}

/// Quotes a word the way this system's programs read it, and only when it needs that: without quotes
/// the line works in PowerShell as well as in Command Prompt.
fn quoted(word: &str) -> String {
    #[cfg(windows)]
    return windows_quoted(word);
    #[cfg(not(windows))]
    unix_quoted(word)
}

fn unix_quoted(word: &str) -> String {
    if !word.is_empty() && word.chars().all(|c| c.is_alphanumeric() || "/._-=:,+@".contains(c)) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[cfg(any(windows, test))]
fn windows_quoted(word: &str) -> String {
    if !word.is_empty() && word.chars().all(|c| c.is_alphanumeric() || "\\/._-=:+~".contains(c)) {
        return word.to_string();
    }
    let mut text = String::from("\"");
    let mut slashes = 0;
    for c in word.chars() {
        if c == '"' {
            // Backslashes only count as escapes in front of a quote, so these double.
            text.push_str(&"\\".repeat(slashes + 1));
        }
        slashes = if c == '\\' { slashes + 1 } else { 0 };
        text.push(c);
    }
    text.push_str(&"\\".repeat(slashes));
    text.push('"');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_quoted_only_when_needed() {
        assert_eq!(windows_quoted("C:\\Projects\\scanner.exe"), "C:\\Projects\\scanner.exe");
        assert_eq!(windows_quoted("C:\\My Files\\"), "\"C:\\My Files\\\\\"");
        assert_eq!(windows_quoted("\"C:\\a b\\s.exe\" scan"), "\"\\\"C:\\a b\\s.exe\\\" scan\"");
        assert_eq!(windows_quoted("a & b"), "\"a & b\"");
    }

    #[test]
    fn a_scan_command_names_everything_it_needs() {
        let program = Path::new("/opt/scanner");
        assert_eq!(scan_command(program, None, "home"), "/opt/scanner scan --quiet --profile=home");
        let command = scan_command(program, Some(Path::new("/data")), "home lan");
        // Windows puts the drive in front of "/data".
        assert!(command.starts_with("/opt/scanner --data-dir ") && command.contains("data scan --quiet "), "{command}");
        assert!(command.contains("home lan"));
    }

    #[test]
    fn a_command_for_linux_needs_no_profile() {
        let settings = ScanSettings {
            targets: "192.168.1.0/24 # office\n192.168.2.7".into(),
            tcp: "22, 80".into(),
            interface: "Ethernet 3".into(),
            site: "Joe's 50% shop".into(),
            banners: false,
            ..Default::default()
        };
        let command = linux_command(&settings, "shop");
        let rest = command.strip_prefix(LINUX_PROGRAM).unwrap();
        assert_eq!(
            rest,
            " scan 192.168.1.0/24,192.168.2.7 '--ports=22, 80' '--site=Joe'\\''s 50% shop' --name=shop --include-gateway --no-banners --quiet"
        );
        let line = cron_line(&command, 360).unwrap();
        assert!(line.starts_with("0 */6 * * * /usr/") && line.contains("50\\% shop"), "{line}");
        assert_eq!(cron_line("x", 30).unwrap(), "*/30 * * * * x");
        assert_eq!(cron_line("x", 45), None);
        assert_eq!(cron_line("x", 5 * 60), None);
    }

    #[test]
    fn task_scheduler_gets_a_pace_it_knows() {
        let pace = |minutes| {
            let task = task_command("s.exe", "a/b", minutes)?;
            assert!(task.contains("Harms Network Scanner a-b"), "{task}");
            Some(task[task.find("/SC")?..task.find(" /TR")?].to_string())
        };
        assert_eq!(pace(30).as_deref(), Some("/SC MINUTE /MO 30"));
        assert_eq!(pace(360).as_deref(), Some("/SC HOURLY /MO 6"));
        assert_eq!(pace(2880).as_deref(), Some("/SC DAILY /MO 2"));
        assert_eq!(pace(36 * 60), None);
        assert_eq!(task_command(&"x".repeat(300), "a", 60), None);
    }
}
