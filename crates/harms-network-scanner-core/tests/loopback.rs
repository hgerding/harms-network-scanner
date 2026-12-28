//! Real scans against sockets this test opens on 127.0.0.1.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use harms_network_scanner_core::store::Store;
use harms_network_scanner_core::{
    HostReport, Liveness, PortState, ScanEvent, ScanSettings, ScanStatus, compare, runner,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

fn settings(tcp: String, udp: String) -> ScanSettings {
    ScanSettings { targets: "127.0.0.1".into(), tcp, udp, resolve_names: false, ..Default::default() }
}

async fn scan(store: &Store, settings: &ScanSettings) -> (HostReport, runner::Finished) {
    let finished =
        runner::run(store, settings, None, "test", CancellationToken::new(), |_| {}).await.expect("scan failed");
    (store.scan(finished.id).unwrap().results.remove(0), finished)
}

fn state(host: &HostReport, port: u16) -> Option<PortState> {
    host.ports.iter().find(|r| r.start <= port && port <= r.end).map(|r| r.state)
}

/// A port nothing listens on: it was free a moment ago.
async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread")]
async fn tells_open_from_closed_and_reads_the_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap().port();
    let closed = free_port().await;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"220 hello\x07 there\r\n").await;
            let _ = stream.read(&mut [0; 8]).await;
        }
    });
    let store = Store::in_memory().unwrap();
    let (host, finished) = scan(&store, &settings(format!("{open},{closed}"), "none".into())).await;
    assert_eq!(finished.status, ScanStatus::Complete);
    assert_eq!(host.liveness, Liveness::Alive);
    assert_eq!(state(&host, open), Some(PortState::Open));
    // On Windows this fails if refused connections are retried until the timeout.
    assert_eq!(state(&host, closed), Some(PortState::Closed));
    assert_eq!(host.open().next().unwrap().banner.as_deref(), Some("220 hello there"));
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_reply_is_open_and_refusal_is_closed() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let open = server.local_addr().unwrap().port();
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let quiet = silent.local_addr().unwrap().port();
    let closed = {
        let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        gone.local_addr().unwrap().port()
    };
    tokio::spawn(async move {
        let mut buffer = [0; 64];
        while let Ok((_, from)) = server.recv_from(&mut buffer).await {
            let _ = server.send_to(b"yes", from).await;
        }
    });
    let store = Store::in_memory().unwrap();
    let mut wanted = settings("none".into(), format!("{open},{quiet},{closed}"));
    wanted.timeout_ms = 300;
    let (host, _) = scan(&store, &wanted).await;
    assert_eq!(state(&host, open), Some(PortState::Open));
    assert_eq!(state(&host, quiet), Some(PortState::Timeout));
    assert_eq!(state(&host, closed), Some(PortState::Closed));
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_is_quick_and_keeps_what_was_found() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap().port();
    let store = Store::in_memory().unwrap();
    // The open port goes first, then the rate limit keeps the rest busy for minutes.
    let mut wanted = settings(format!("{open}-65535"), "none".into());
    wanted.rate = 20;
    wanted.banners = false;
    let cancel = CancellationToken::new();
    let stopped_at = Arc::new(Mutex::new(None));
    let (token, when) = (cancel.clone(), stopped_at.clone());
    let finished = runner::run(&store, &wanted, None, "test", cancel, move |event| {
        // Another test's port can be open too, right next to this one, and be found first.
        if matches!(event, ScanEvent::Open { port, .. } if port.start == open) {
            when.lock().unwrap().get_or_insert_with(Instant::now);
            token.cancel();
        }
    })
    .await
    .unwrap();
    assert!(stopped_at.lock().unwrap().unwrap().elapsed() < Duration::from_secs(2));
    assert_eq!(finished.status, ScanStatus::Cancelled);
    let record = store.scan(finished.id).unwrap();
    assert!(!record.results[0].complete);
    assert_eq!(state(&record.results[0], open), Some(PortState::Open));
    assert_eq!(state(&record.results[0], 65535), None, "a port that was never probed has no state");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_port_that_closes_shows_up_as_a_change() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = Store::in_memory().unwrap();
    let wanted = ScanSettings { banners: false, ..settings(port.to_string(), "none".into()) };
    let (_, first) = scan(&store, &wanted).await;
    drop(listener);
    let (_, second) = scan(&store, &wanted).await;
    assert_eq!(store.previous_scan(second.id).unwrap(), Some(first.id));
    let diff = compare::compare(&store.scan(first.id).unwrap(), &store.scan(second.id).unwrap());
    assert_eq!(diff.ports.len(), 1);
    assert_eq!((diff.ports[0].before, diff.ports[0].after), (PortState::Open, PortState::Closed));
    assert!(diff.cautions.is_empty(), "{:?}", diff.cautions);
}
