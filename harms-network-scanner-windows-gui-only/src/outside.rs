//! Command lines for schedulers outside this program, such as Windows Task Scheduler.

use std::path::Path;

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

/// Quotes a word the way Windows programs read it, and only when it needs that: without quotes the
/// line works in PowerShell as well as in Command Prompt.
#[cfg(windows)]
fn quoted(word: &str) -> String {
    windows_quoted(word)
}

#[cfg(not(windows))]
fn quoted(word: &str) -> String {
    if word.chars().all(|c| c.is_alphanumeric() || "/._-=:,+@".contains(c)) {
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
