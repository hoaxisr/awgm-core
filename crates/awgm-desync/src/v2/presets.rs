use super::options::{Profile, Stage};

pub const PRESETS: &[&str] = &[
    "auto",
    "none",
    "split",
    "tlsrec",
    "flowseal-general",
    "flowseal-youtube",
    "flowseal-simple",
    "flowseal-fake-tls-auto",
    "fake-md5",
    "fake-autottl",
    "fake-tlsrec",
    "seven-disorder",
    "hostfake-md5",
    "sni-delete",
    "oob",
    "disoob",
    "ipfrag",
    "ipv6-hbh",
    "ipv6-destopt",
    "fake-md5-badack",
    "fake-badack",
    "fake-badsum",
    "fake-noack",
    "fake-finrst",
    "split-overlap",
    "stun-padding",
];

fn v(items: &[&str]) -> Option<Vec<String>> {
    Some(items.iter().map(|s| s.to_string()).collect())
}

fn stage(kind: &str) -> Stage {
    Stage {
        kind: kind.into(),
        ..Stage::default()
    }
}

fn at(kind: &str, pos: &str) -> Stage {
    Stage {
        pos: pos.into(),
        ..stage(kind)
    }
}

fn fake(blob: &str, repeats: i64) -> Stage {
    Stage {
        blob: blob.into(),
        repeats,
        ..stage("fake")
    }
}

fn tcp(stages: Vec<Stage>) -> Profile {
    Profile {
        network: "tcp".into(),
        payload: v(&["tls_client_hello", "http_req"]),
        stages: Some(stages),
        ..Profile::default()
    }
}

fn named(
    name: &str,
    network: &str,
    ports: &[&str],
    payload: &[&str],
    stages: Vec<Stage>,
) -> Profile {
    Profile {
        name: name.into(),
        network: network.into(),
        ports: if ports.is_empty() { None } else { v(ports) },
        payload: v(payload),
        stages: Some(stages),
        ..Profile::default()
    }
}

fn quic(stages: Vec<Stage>) -> Profile {
    named("QUIC", "udp", &["443"], &["quic_initial"], stages)
}

fn discord(stages: Vec<Stage>) -> Profile {
    named(
        "Discord Voice",
        "udp",
        &["19294-19344", "50000-50100"],
        &["discord_ip_discovery", "stun"],
        stages,
    )
}

fn seqovl(len: i64, pattern: &str) -> Stage {
    Stage {
        seqovl: len,
        seqovl_pattern: pattern.into(),
        ..at("multisplit", "1")
    }
}

pub fn preset(name: &str) -> Option<Vec<Profile>> {
    let fakes = [
        "fake-md5",
        "fake-autottl",
        "fake-tlsrec",
        "sni-delete",
        "ipfrag",
        "ipv6-hbh",
        "ipv6-destopt",
        "fake-md5-badack",
        "fake-badack",
        "fake-badsum",
        "fake-noack",
        "fake-finrst",
    ];
    if fakes.contains(&name) {
        let mut f = Stage {
            blob: "reasm_data".into(),
            tls_mod: "rnd,sni=www.google.com".into(),
            tcp_md5: true,
            ..stage("fake")
        };
        match name {
            "fake-md5-badack" => f.tcp_ack = -66000,
            "fake-badack" => (f.tcp_md5, f.tcp_ack) = (false, -66000),
            "fake-badsum" => (f.tcp_md5, f.badsum) = (false, true),
            "fake-noack" => f.tcp_flags_unset = "ACK".into(),
            "fake-finrst" => (f.tcp_flags_set, f.tcp_ack) = ("FIN,RST".into(), -66000),
            "fake-autottl" => {
                (f.tcp_md5, f.ip_ttl, f.ip_autottl) = (false, 3, "-1,2-10".into());
            }
            "sni-delete" => f.tls_mod = "rnd,sni_del".into(),
            "ipfrag" => f.ip_fragment = 48,
            "ipv6-hbh" => f.ipv6_ext = "hopbyhop2".into(),
            "ipv6-destopt" => f.ipv6_ext = "destopt2".into(),
            _ => {}
        }
        let mut stages = vec![f, at("multidisorder", "1,midsld")];
        if name == "fake-tlsrec" {
            stages.insert(0, at("tlsrec", "midsld"));
        }
        return Some(vec![Profile {
            network: "tcp".into(),
            payload: v(&["tls_client_hello"]),
            stages: Some(stages),
            ..Profile::default()
        }]);
    }
    Some(match name {
        "split-overlap" => vec![tcp(vec![Stage {
            seqovl: 8,
            seqovl_pattern: "tls_google".into(),
            ..at("multisplit", "1,midsld")
        }])],
        "stun-padding" => vec![Profile {
            network: "udp".into(),
            payload: v(&["stun"]),
            stages: Some(vec![Stage {
                increment: 32,
                ..stage("stunpad")
            }]),
            ..Profile::default()
        }],
        "seven-disorder" => vec![tcp(vec![at(
            "multidisorder",
            "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
        )])],
        "hostfake-md5" => vec![tcp(vec![Stage {
            host: "www.google.com".into(),
            tcp_md5: true,
            tcp_ack: -66000,
            ..stage("hostfakesplit")
        }])],
        "oob" | "disoob" => vec![tcp(vec![at(name, "midsld")])],
        "none" => vec![],
        "auto" | "split" => vec![tcp(vec![at("split", "1,midsld")])],
        "tlsrec" => vec![Profile {
            network: "tcp".into(),
            payload: v(&["tls_client_hello"]),
            stages: Some(vec![at("tlsrec", "midsld")]),
            ..Profile::default()
        }],
        "flowseal-general" | "flowseal-youtube" => {
            let tls = if name == "flowseal-general" {
                named(
                    "TLS",
                    "tcp",
                    &[],
                    &["tls_client_hello"],
                    vec![seqovl(568, "tls_4pda")],
                )
            } else {
                named(
                    "YouTube TLS",
                    "tcp",
                    &[],
                    &["tls_client_hello"],
                    vec![Stage {
                        ip_id: "zero".into(),
                        ..seqovl(681, "tls_google")
                    }],
                )
            };
            vec![
                quic(vec![fake("quic_google", 6)]),
                discord(vec![fake("discord", 6)]),
                tls,
                named(
                    "HTTP",
                    "tcp",
                    &[],
                    &["http_req"],
                    vec![seqovl(568, "tls_4pda")],
                ),
            ]
        }
        "flowseal-simple" => vec![
            quic(vec![fake("quic_google", 6)]),
            discord(vec![fake("discord", 6)]),
            tcp(vec![
                Stage {
                    payload: v(&["tls_client_hello"]),
                    tcp_ts: -600000,
                    ..fake("tls_google", 6)
                },
                Stage {
                    payload: v(&["http_req"]),
                    tcp_ts: -600000,
                    ..fake("tls_sferum", 6)
                },
            ]),
        ],
        "flowseal-fake-tls-auto" => {
            let bad = |s: Stage| Stage {
                tcp_seq: -10000,
                tcp_ack: -66000,
                ..s
            };
            vec![
                quic(vec![
                    fake("quic_google2", 2),
                    fake("quic_google3", 0),
                    Stage {
                        increment: 32,
                        min: 1200,
                        max: 1300,
                        pattern: "zero4".into(),
                        ..stage("udplen")
                    },
                ]),
                discord(vec![fake("discord", 6), fake("quic_google2", 3)]),
                tcp(vec![
                    bad(Stage {
                        payload: v(&["tls_client_hello"]),
                        ..fake("zero4", 11)
                    }),
                    bad(Stage {
                        payload: v(&["tls_client_hello"]),
                        tls_mod: "rnd,dupsid,sni=www.google.com".into(),
                        ..fake("fake_default_tls", 11)
                    }),
                    bad(Stage {
                        payload: v(&["http_req"]),
                        ..fake("tls_sferum", 11)
                    }),
                    at("multidisorder", "1,midsld"),
                ]),
            ]
        }
        _ => return None,
    })
}
