use super::*;
use crate::{PortRun, PortState, ScanSettings, ScanStatus, ScanSummary, Snapshot};

const EVIL: &str = "=1+1{{ lookup('pipe','x') }}<script>\"'&|]](x)\u{202e}\u{1}_x0041_";

fn host(ip: &str, name: Option<&str>, mac: Option<&str>, ports: &[(Proto, u16, &str, &str)]) -> HostReport {
    let mut ports: Vec<_> = ports
        .iter()
        .map(|(proto, port, service, banner)| PortRun {
            proto: *proto,
            start: *port,
            end: *port,
            state: PortState::Open,
            service: Some(service.to_string()),
            banner: Some(banner.to_string()).filter(|b| !b.is_empty()),
        })
        .collect();
    ports.push(PortRun {
        proto: Proto::Tcp,
        start: 1000,
        end: 1009,
        state: PortState::Closed,
        service: None,
        banner: None,
    });
    HostReport {
        ip: ip.parse().unwrap(),
        hostname: name.map(String::from),
        liveness: Liveness::Alive,
        reason: "answered ping".into(),
        latency_ms: Some(1.5),
        mac: mac.map(String::from),
        complete: true,
        ports,
    }
}

/// Also written to a folder by `EXPORT_SAMPLES=folder cargo test samples`, to open in other programs.
fn sample() -> ScanRecord {
    let at = chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap();
    let (tcp, udp) = (Proto::Tcp, Proto::Udp);
    let mut results = vec![
        host("192.0.2.1", Some("router.example"), Some("00:00:5e:00:53:01"), &[(tcp, 80, "http", "nginx")]),
        host(
            "192.0.2.5",
            Some("srv-1.example"),
            Some("00:00:5e:00:53:05"),
            &[(tcp, 22, "ssh", "SSH-2.0-OpenSSH_9.9"), (tcp, 443, "https", EVIL), (udp, 161, "snmp", "")],
        ),
        host("2001:db8::5", None, Some("00:00:5e:00:53:05"), &[(tcp, 22, "ssh", "")]),
        host("192.0.2.6", Some("SRV-1.example"), None, &[(tcp, 5985, "winrm", "")]),
        host("192.0.2.7", Some(EVIL), None, &[(tcp, 8080, EVIL, "")]),
        host("192.0.2.8", Some("办公室打印机 é ß Ж"), None, &[(tcp, 9100, "printer", "你好，世界 Привет Ελλάδα")]),
        host("192.0.2.9", Some("all"), None, &[]),
        host("fe80::1", None, None, &[(tcp, 22, "ssh", "")]),
    ];
    results.push(HostReport { liveness: Liveness::Down, ports: vec![], ..host("192.0.2.20", None, None, &[]) });
    results.push(HostReport { liveness: Liveness::Unknown, ports: vec![], ..host("192.0.2.21", None, None, &[]) });
    ScanRecord {
        checks: Vec::new(),
        summary: ScanSummary {
            id: 7,
            name: format!("Office {EVIL}"),
            client: None,
            site: "Main".into(),
            targets: "192.0.2.0/24, 2001:db8::5".into(),
            started_at: at,
            finished_at: Some(at + chrono::Duration::seconds(42)),
            status: ScanStatus::Complete,
            trigger: "window".into(),
            hosts: 9,
            alive: 7,
            open: 8,
        },
        snapshot: Snapshot {
            settings: ScanSettings::default(),
            tcp_ports: "22,80,443,1000-1009,5985,8080,9100".into(),
            udp_ports: "161".into(),
            outbound: None,
            elevated: false,
            version: "0".into(),
        },
        results,
    }
}

fn netbox() -> Netbox {
    let text = |text: &str| text.to_string();
    Netbox { site: text("Main"), role: text("Server"), manufacturer: text("Generic"), device_type: text("Unknown") }
}

fn made(format: Format) -> String {
    let bytes = export(format, &sample(), &Makers::load(std::path::Path::new("")), &netbox(), &str::to_string).unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn samples() {
    let folder = std::env::var_os("EXPORT_SAMPLES").map(std::path::PathBuf::from);
    let mut words = std::collections::BTreeSet::new();
    for format in Format::ALL {
        let bytes = export(format, &sample(), &Makers::load("".as_ref()), &netbox(), &str::to_string).unwrap();
        assert!(!bytes.is_empty(), "{format:?}");
        assert!(words.insert(format.word()) && Format::of(format.word()) == Some(format));
        if let Some(folder) = &folder {
            std::fs::write(folder.join(format.file_name(7)), bytes).unwrap();
        }
    }
}

#[test]
fn a_scan_without_devices_works_too() {
    let mut scan = sample();
    scan.results.clear();
    for format in Format::ALL {
        export(format, &scan, &Makers::load("".as_ref()), &netbox(), &str::to_string).unwrap();
    }
}

#[test]
fn nothing_from_a_device_runs() {
    let ansible = made(Format::Ansible);
    assert!(!ansible.contains("{{") && !ansible.contains("\"all\"") && ansible.contains("\"192.0.2.7\":"));
    for format in [Format::Html, Format::Nmap, Format::Markdown] {
        assert!(!made(format).contains("<script>"), "{format:?}");
    }
    for format in [Format::NetboxAddresses, Format::NetboxDevices, Format::NetboxServices] {
        let text = made(format);
        assert!(!text.contains("\n=") && !text.contains(",=") && !text.contains("\"="), "{text}");
    }
    let text = made(Format::Excel);
    assert!(text.contains("_x005F_x0041_") && !text.contains("<f>"));
}

#[test]
fn a_device_with_two_addresses_is_one() {
    let scan = sample();
    let names: Vec<_> = devices(&scan).into_iter().map(|d| (d.name, d.hosts.len())).collect();
    assert!(names.contains(&("srv-1.example".into(), 2)));
    // The same name again, in capitals, would replace the first one.
    assert!(names.contains(&("192.0.2.6".into(), 1)));
    assert!(made(Format::NetboxServices).contains("dcim.device,srv-1.example,ssh,tcp/22\n"));
    assert!(made(Format::NetboxAddresses).contains("192.0.2.1/24,active,router.example,"));
    assert!(made(Format::NetboxAddresses).contains("2001:db8::5/128,"));
}

#[test]
fn netbox_devices_need_more_than_a_scan_knows() {
    let netbox = Netbox { site: "Main".into(), ..Netbox::default() };
    let error = export(Format::NetboxDevices, &sample(), &Makers::load("".as_ref()), &netbox, &str::to_string);
    let error = error.unwrap_err().to_string();
    assert!(error.ends_with("device role, manufacturer, device type"), "{error}");
}
