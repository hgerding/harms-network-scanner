//! Says why when the window does not open. It stays invisible until its page has loaded, so a program that waits
//! or fails before that would leave a person with nothing at all. In plain English, because the language is only
//! known once the window is there.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use harms_network_scanner_core::DISPLAY_NAME;

const LONGEST: Duration = Duration::from_secs(20);

/// How far it got.
static STEP: AtomicU8 = AtomicU8::new(HISTORY);
const HISTORY: u8 = 0;
const WINDOW: u8 = 1;
const OPEN: u8 = 2;

pub fn watch() {
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        usual(panic);
        if step() != OPEN {
            say(&failed(step(), &panic.to_string()), false);
        }
    }));
    std::thread::spawn(|| {
        std::thread::sleep(LONGEST);
        if step() != OPEN && !say(&waiting(step()), true) && step() != OPEN {
            std::process::exit(1);
        }
    });
}

/// The history could be read, and now it is up to the system.
pub fn read() {
    STEP.store(WINDOW, Ordering::Relaxed);
}

pub fn opened() {
    STEP.store(OPEN, Ordering::Relaxed);
}

fn step() -> u8 {
    STEP.load(Ordering::Relaxed)
}

fn waiting(step: u8) -> String {
    let what = if step == HISTORY { "the file with the scan history" } else { SHOWS_PAGES };
    format!(
        "The window of {DISPLAY_NAME} is not open yet. The program is still waiting for {what}.\n\n{}",
        advice(step)
    )
}

fn failed(step: u8, reason: &str) -> String {
    format!("The window of {DISPLAY_NAME} could not be opened.\n\n{}\n\n{reason}", advice(step))
}

/// For an error that `launch` returns.
pub fn report(reason: &str) {
    say(&failed(step(), reason), false);
}

const SHOWS_PAGES: &str = if cfg!(windows) {
    "Microsoft Edge WebView2, the part of Windows that shows the window"
} else {
    "the part of the system that shows the window"
};

fn advice(step: u8) -> &'static str {
    if step == HISTORY {
        "Close other windows of this program, and try again. Your scans are not changed."
    } else if cfg!(windows) {
        "End the program and start it again: it then begins with an empty folder for the window, and your scans stay. \
         If that does not help, restart the computer, or repair \"Microsoft Edge WebView2 Runtime\" from Microsoft."
    } else {
        "End the program and start it again. The command line of this program works without a window."
    }
}

/// With `choice` a person can wait longer (true) or end the program (false).
fn say(text: &str, choice: bool) -> bool {
    eprintln!("{text}");
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IDCANCEL, MB_ICONWARNING, MB_OK, MB_OKCANCEL, MB_SETFOREGROUND, MessageBoxW,
        };
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let more = if choice { "\n\nOK waits longer. Cancel ends the program." } else { "" };
        let (text, title) = (wide(&format!("{text}{more}")), wide(DISPLAY_NAME));
        let style = MB_ICONWARNING | MB_SETFOREGROUND | if choice { MB_OKCANCEL } else { MB_OK };
        // In a thread of its own, because the one that failed may be in the middle of something.
        let answer = std::thread::spawn(move || {
            // SAFETY: both texts end with a zero and live until the box is closed.
            unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), style) }
        });
        answer.join().is_ok_and(|answer| answer != IDCANCEL)
    }
    #[cfg(not(windows))]
    {
        let _ = choice;
        true
    }
}
