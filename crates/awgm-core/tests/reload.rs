use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Core {
    child: Child,
    dir: PathBuf,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(port: u16) -> String {
    format!(
        r#"{{"log":{{"level":"info"}},"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":{port}}}],"outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    )
}

fn start(name: &str, port: u16) -> Core {
    let dir = std::env::temp_dir().join(format!("awgm-reload-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.json"), config(port)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_awgm-core"))
        .args(["run", "-c"])
        .arg(dir.join("config.json"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let core = Core { child, dir };
    assert!(
        wait_until(|| listening(port)),
        "core never listened on {port}"
    );
    core
}

fn write_config(core: &Core, body: &str) {
    std::fs::write(core.dir.join("config.json"), body).unwrap();
}

fn signal(core: &Core, sig: &str) {
    let ok = Command::new("kill")
        .args([sig, &core.child.id().to_string()])
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

fn listening(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn alive(core: &mut Core) -> bool {
    core.child.try_wait().unwrap().is_none()
}

fn stderr_of(mut core: Core) -> String {
    let _ = core.child.kill();
    let _ = core.child.wait();
    let mut s = String::new();
    core.child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    s
}

#[test]
fn sighup_with_valid_config_moves_listener_and_keeps_process() {
    let (a, b) = (free_port(), free_port());
    let mut core = start("valid", a);
    write_config(&core, &config(b));
    signal(&core, "-HUP");
    assert!(wait_until(|| listening(b)), "new port never opened");
    assert!(wait_until(|| !listening(a)), "old port still open");
    assert!(alive(&mut core));
}

#[test]
fn sighup_with_invalid_config_keeps_old_instance_and_logs_reload_error() {
    let a = free_port();
    let mut core = start("invalid", a);
    write_config(&core, "{ not json");
    signal(&core, "-HUP");
    std::thread::sleep(Duration::from_millis(500));
    assert!(alive(&mut core));
    assert!(listening(a));
    let err = stderr_of(core);
    assert!(err.contains("reload service"), "stderr: {err}");
}

#[test]
fn sighup_closes_connections_of_the_old_instance() {
    let a = free_port();
    let mut core = start("conns", a);
    let mut held = TcpStream::connect(("127.0.0.1", a)).unwrap();
    held.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    held.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);
    signal(&core, "-HUP");
    held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    let closed = match held.read(&mut buf) {
        Ok(0) => true,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        Ok(_) => false,
    };
    assert!(closed, "old connection survived the reload");
    assert!(alive(&mut core));
    assert!(wait_until(|| listening(a)));
}

#[test]
fn sigterm_exits_cleanly() {
    let a = free_port();
    let mut core = start("term", a);
    signal(&core, "-TERM");
    assert!(wait_until(|| !alive(&mut core)));
    assert!(core.child.wait().unwrap().success());
}
