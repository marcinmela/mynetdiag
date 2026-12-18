use std::collections::HashMap;
use std::net::IpAddr;

use super::*;

/// `NAME=value` assignments in `lab/lab.sh`.
fn lab_sh_variables() -> HashMap<String, String> {
    let script = std::fs::read_to_string(LAB_SCRIPT).expect("lab/lab.sh");
    script
        .split_whitespace()
        .filter_map(|word| word.split_once('='))
        .filter(|(name, _)| {
            name.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

#[test]
fn addresses_match_lab_sh() {
    let vars = lab_sh_variables();
    let expected: [(&str, IpAddr); 18] = [
        ("HOST4", addr::HOST4.into()),
        ("HOST6", addr::HOST6.into()),
        ("ROUTER_LAN4", addr::ROUTER_LAN4.into()),
        ("ROUTER_LAN6", addr::ROUTER_LAN6.into()),
        ("ROUTER_WAN4", addr::ROUTER_WAN4.into()),
        ("ROUTER_WAN6", addr::ROUTER_WAN6.into()),
        ("ISP_CPE4", addr::ISP_CPE4.into()),
        ("ISP_CPE6", addr::ISP_CPE6.into()),
        ("ISP_UP4", addr::ISP_UP4.into()),
        ("ISP_UP6", addr::ISP_UP6.into()),
        ("INET4", addr::INET4.into()),
        ("INET6", addr::INET6.into()),
        ("WEB4", addr::WEB4.into()),
        ("WEB6", addr::WEB6.into()),
        ("RESOLVER4", addr::RESOLVER4.into()),
        ("RESOLVER6", addr::RESOLVER6.into()),
        ("ROUTER_LAN4", addr::ROUTER_LAN4.into()),
        ("HOST4", addr::HOST4.into()),
    ];
    for (name, ip) in expected {
        let value = vars
            .get(name)
            .unwrap_or_else(|| panic!("{name} not in lab.sh"));
        assert_eq!(value.parse::<IpAddr>().ok(), Some(ip), "{name}");
    }
}

#[test]
fn every_scenario_has_a_script() {
    let scenarios = [
        Scenario::Netem {
            delay_ms: 1,
            jitter_ms: 0,
            loss_percent: 0,
            direction: Direction::Both,
        },
        Scenario::DeadFlows {
            percent: 50,
            seed: 1,
            direction: Direction::Up,
        },
        Scenario::IcmpBlock,
        Scenario::IcmpRateLimit {
            per_second: 1,
            burst: 2,
        },
        Scenario::MtuBlackhole {
            mtu: 1280,
            allow_icmp: false,
        },
        Scenario::DnsIntercept,
        Scenario::CaptivePortal,
        Scenario::DnsBlock {
            transports: vec![Transport::Udp],
        },
        Scenario::DnsSlow {
            delay_ms: 1,
            uncached_delay_ms: 0,
        },
        Scenario::NxdomainHijack,
        Scenario::DnssecOff,
        Scenario::DnsFragments,
        Scenario::RouterIgd {
            wan: addr::ROUTER_WAN4,
        },
        Scenario::RouterDns { delay_ms: 1 },
        Scenario::TlsIntercept,
        Scenario::PortBlock {
            tcp: vec![853],
            udp: vec![443],
        },
        Scenario::Ipv6Broken,
    ];
    let dir = Path::new(LAB_SCRIPT).parent().unwrap().join("scenarios");
    let mut names: Vec<String> = scenarios
        .iter()
        .map(|s| s.apply_args().unwrap()[0].clone())
        .collect();
    for name in &names {
        assert!(dir.join(format!("{name}.sh")).is_file(), "{name}");
    }
    let mut scripts: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|f| f.strip_suffix(".sh").map(str::to_string))
        .collect();
    names.sort();
    scripts.sort();
    assert_eq!(names, scripts, "every script has a Scenario variant");
}

#[test]
fn scenario_arguments() {
    assert_eq!(Scenario::Baseline.apply_args(), None);
    assert_eq!(
        Scenario::DnsBlock {
            transports: vec![Transport::Dot, Transport::Doh, Transport::Doq]
        }
        .apply_args()
        .unwrap(),
        ["dns-block", "--protocols", "dot,doh,doq"]
    );
    assert_eq!(
        Scenario::DnsSlow {
            delay_ms: 1500,
            uncached_delay_ms: 300
        }
        .apply_args()
        .unwrap(),
        ["dns-slow", "--delay", "1500", "--uncached-delay", "300"]
    );
    assert_eq!(
        Scenario::PortBlock {
            tcp: vec![853, 7],
            udp: vec![]
        }
        .apply_args()
        .unwrap(),
        ["port-block", "--tcp", "853,7", "--udp", ""]
    );
    assert_eq!(
        Scenario::NxdomainHijack.apply_args().unwrap(),
        ["nxdomain-hijack", "--address", "203.0.113.80"]
    );
    assert_eq!(
        Scenario::Netem {
            delay_ms: 40,
            jitter_ms: 10,
            loss_percent: 5,
            direction: Direction::Down,
        }
        .apply_args()
        .unwrap(),
        [
            "netem",
            "--delay",
            "40",
            "--jitter",
            "10",
            "--loss",
            "5",
            "--direction",
            "down"
        ]
    );
    assert_eq!(
        Scenario::DeadFlows {
            percent: 30,
            seed: 7,
            direction: Direction::Up,
        }
        .apply_args()
        .unwrap(),
        [
            "dead-flows",
            "--percent",
            "30",
            "--seed",
            "7",
            "--direction",
            "up"
        ]
    );
    assert_eq!(
        Scenario::MtuBlackhole {
            mtu: 1400,
            allow_icmp: true,
        }
        .apply_args()
        .unwrap(),
        ["mtu-blackhole", "--mtu", "1400", "--allow-icmp"]
    );
    assert_eq!(
        Scenario::IcmpRateLimit {
            per_second: 2,
            burst: 3,
        }
        .apply_args()
        .unwrap(),
        ["icmp-ratelimit", "--rate", "2", "--burst", "3"]
    );
}

#[test]
fn batch_time_limit_covers_every_round() {
    let target = IpAddr::V4(addr::WEB4);
    let spec =
        |ms| ProbeSpec::udp(target, 7, b"x".to_vec()).with_timeout(Duration::from_millis(ms));
    let batch = ProbeBatch::new()
        .budget(10, 1)
        .round([spec(1000), spec(200)])
        .round((0..20).map(|_| spec(500)));
    // 10 s start-up + (1 s + 0.5 s + 0.2 s) + (0.5 s + 0.5 s + 2 s)
    assert_eq!(batch.time_limit(), Duration::from_millis(14_700));
    let json = serde_json::to_string(&batch).unwrap();
    assert_eq!(serde_json::from_str::<ProbeBatch>(&json).unwrap(), batch);
}

#[test]
fn run_enforces_the_time_limit() {
    if cfg!(windows) {
        return;
    }
    let started = Instant::now();
    let err = run(Command::new("sleep").arg("5"), Duration::from_millis(200)).unwrap_err();
    assert!(err.to_string().contains("did not finish"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(4));
    let out = run(
        Command::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"out\n");
    assert_eq!(out.stderr, b"err\n");
}
