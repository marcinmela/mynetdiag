# Fixtures

Hand-written results for rule tests. Only addresses from the documentation ranges (RFC 5737:
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), the synthetic LAN `192.168.50.0/24`, MAC
addresses from RFC 7042 and AS numbers 64496–64511. Never a capture from a real network.

| File                    | What                                                                                                                                                                                                        |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `original-session.json` | The Quick scan report of the session Lagtrail grew out of (DESIGN §2), as a `ScanReport`. The diagnosis must find "flow-dependent loss, certain, router or ISP" in it (ADR 014). S13 loads it in demo mode. |

| `weak-wifi-session.json` | A Quick scan over a weak Wi-Fi signal (S20, ADR 025): the home network without the fault, four of ten pings to the router lost, RSSI −80 dBm at a noise floor of −90 dBm. The diagnosis must find loss to the router, placed on the radio (strong). |

| `original-experiment.json` | The five runs of that session's experiment (S18, ADR 021): cable, Wi-Fi, an unintended different network (gateway `10.44.0.1`, AS64501), the router restart, cable. Each run is a `ScanReport` with the change made before it. Its second run is `original-session.json`. |

| `speed-tests.json` | Four speed tests (S22, ADR 027) as `SpeedReport`s: a clean line (grade A), a bloated uplink (D), loss only under load (C) and unanswered latency probes. The load rules' findings are tested on them. |

The files are generated, not edited by hand: their description is
`crates/lagtrail-diagnosis/src/fixture.rs`, and unit tests fail when a file and the builder
differ.

```sh
cargo run -p lagtrail-diagnosis --example original_session > fixtures/original-session.json
cargo run -p lagtrail-diagnosis --example original_experiment > fixtures/original-experiment.json
cargo run -p lagtrail-diagnosis --example weak_wifi_session > fixtures/weak-wifi-session.json
cargo run -p lagtrail-diagnosis --example speed_tests > fixtures/speed-tests.json
```

Wi-Fi runs (S20) carry the synthetic network names `ExampleNet-5G` and `Neighbour-1` and access
points from RFC 7042 (`00:00:5e:00:53:xx`).
