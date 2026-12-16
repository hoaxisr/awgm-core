#![cfg(unix)]

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use awgm_api::{ClashApiServer, ClashApiState};
use awgm_outbound::OutboundRegistry;
use awgm_proto::config::{ClashApiConfig, Config};
use awgm_proto::{LogBroadcaster, StatsRegistry};
use awgm_router::Router;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_keeps_serving_after_running_out_of_descriptors() {
    let lim = libc::rlimit {
        rlim_cur: 256,
        rlim_max: 256,
    };
    // SAFETY: setrlimit reads a valid rlimit struct; this test binary holds a single test.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg: Config =
        serde_json::from_str(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#).unwrap();
    let state = Arc::new(ClashApiState::new(
        "t".to_string(),
        None,
        OutboundRegistry::from_config(&cfg).unwrap(),
        Arc::new(Router::from_config(&cfg, None).unwrap()),
        StatsRegistry::new(),
        LogBroadcaster::new(8),
    ));
    let api = ClashApiConfig {
        external_controller: Some(format!("127.0.0.1:{port}")),
        secret: None,
        default_mode: None,
    };
    let server = ClashApiServer::from_config(&api, state).unwrap().unwrap();
    let serving = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let mut fillers = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        fillers.push(f);
    }
    let dest: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    sock.connect(&dest.into()).unwrap();
    let mut client: std::net::TcpStream = sock.into();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(fillers);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!serving.is_finished(), "{:?}", serving.await);

    client
        .write_all(b"GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    serving.abort();
}
