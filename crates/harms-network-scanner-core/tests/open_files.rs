//! Repeating things must not leave files, connections or other Windows handles open.
#![cfg(any(windows, target_os = "linux"))]

use harms_network_scanner_core::history::{self, History};
use harms_network_scanner_core::store::Store;
use harms_network_scanner_core::tools::Question;
use harms_network_scanner_core::{ScanSettings, runner};
use tokio_util::sync::CancellationToken;

/// Windows counts everything a program holds: files, connections, threads, events and programs it started.
#[cfg(windows)]
fn open() -> usize {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
    let mut count = 0;
    // SAFETY: the count is a valid place to write to, and the handle of this process itself needs no closing.
    assert_ne!(unsafe { GetProcessHandleCount(GetCurrentProcess(), &raw mut count) }, 0);
    assert_ne!(count, 0, "Wine does not count handles");
    count as usize
}

#[cfg(target_os = "linux")]
fn open() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// How many more are open after many rounds than after the first few, which fill what stays open on purpose.
async fn grows(name: &str, rounds: usize, mut round: impl AsyncFnMut()) {
    for _ in 0..rounds / 4 {
        round().await;
    }
    let before = open();
    for _ in 0..rounds {
        round().await;
    }
    // What is closed in the background gets a moment.
    let mut after = open();
    for _ in 0..30 {
        if after <= before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        after = open();
    }
    println!("{name}: {before} open, {after} after {rounds} more rounds");
    assert!(after < before + rounds / 4, "{name}: {before} open, {after} after {rounds} more rounds");
}

#[tokio::test]
async fn repeating_leaves_nothing_open() {
    let folder = std::env::temp_dir().join(format!("harms-open-files-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("scans.db");
    let store = Store::open(&path).unwrap();
    let settings =
        ScanSettings { targets: "127.0.0.1".into(), tcp: "1-40".into(), udp: "9".into(), ..Default::default() };
    let scan = async || {
        runner::run(&store, &settings, None, "test", CancellationToken::new(), |_| {}).await.unwrap();
    };
    grows("scanning", 40, scan).await;

    grows("opening the history", 100, async || drop(Store::open(&path).unwrap())).await;

    let file = folder.join("sent.zip");
    grows("sending and importing", 40, async || {
        let scans = history::finished(&store, None).unwrap();
        std::fs::write(&file, history::export(&store, &scans, "Client", "note", None).unwrap()).unwrap();
        let history = History::read(&std::fs::read(&file).unwrap(), None).unwrap();
        store.import("Client", true, "", &history).unwrap();
    })
    .await;

    let client = store.find_client("Client").unwrap().unwrap();
    let backup = folder.join("backup.db");
    store.delete_client(client.id, &backup).unwrap();
    let current = folder.join("current.db");
    grows("taking back", 20, async || {
        store.restore(&backup, &current).unwrap();
        // Windows refuses this when the file is still open.
        std::fs::remove_file(&current).unwrap();
    })
    .await;

    // The program may be missing on a small system, and that must not leave anything open either.
    grows("ping", 12, async || drop(Question::Ping("127.0.0.1".parse().unwrap()).ask(|_| {}).await)).await;
    grows("a ping that is stopped", 20, async || {
        let ping = Question::Ping("127.0.0.1".parse().unwrap());
        let _ = tokio::time::timeout(std::time::Duration::from_millis(50), ping.ask(|_| {})).await;
    })
    .await;

    grows("a name", 12, async || drop(Question::Name("127.0.0.1".parse().unwrap()).ask(|_| {}).await)).await;

    drop(store);
    std::fs::remove_dir_all(&folder).unwrap();
}
