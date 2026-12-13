use std::io::Read;

use anyhow::{Context, Result, anyhow, bail};

/// Entrypoint for `awgm-core desync <profiles|check|probe>` (and `tunvless desync ...` symlink).
/// Prints `Error: <reason>` to stderr and returns exit code `1` on invalid CLI/options input.
pub fn cmd_desync_sync(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let res = match sub {
        "profiles" | "check" | "import" | "export" | "describe" => {
            desync_v1_run(sub, rest).map(|out| print!("{out}"))
        }
        "probe" => crate::desync_probe::probe(rest),
        "" | "-h" | "--help" | "help" => {
            println!(
                "USAGE:\n  awgm-core desync profiles [number]\n  awgm-core desync check|import|export [strategy-or-json]\n  awgm-core desync describe\n  awgm-core desync probe --target <host:port|http(s) URL> [--options <file>|--strategy <s>] [--protocol tls|http] [--timeout 1s..15s] [--max-bytes <n>] [--dns-server <uri>]... [--interface <dev>] [--routing-mark <n>] [--sni <name>] [--http-host <host>]"
            );
            Ok(())
        }
        other => Err(anyhow!("unknown desync subcommand '{other}'")),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:#}");
            1
        }
    }
}

fn desync2_input(rest: &[String]) -> Result<String> {
    if let Some(arg) = rest.first() {
        return Ok(arg.clone());
    }
    let mut data = Vec::new();
    std::io::stdin()
        .take(131_073)
        .read_to_end(&mut data)
        .context("read stdin")?;
    if data.len() > 131_072 {
        bail!("input exceeds 128 KiB");
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn desync_v1_run(sub: &str, rest: &[String]) -> Result<String> {
    use awgm_desync::v1;
    let plain = |r: std::result::Result<String, String>| r.map_err(|e| anyhow!(e));
    match sub {
        "check" => plain(v1::check(&desync2_input(rest)?)),
        "import" => plain(v1::import(&desync2_input(rest)?)),
        "export" => plain(v1::export(&desync2_input(rest)?)),
        "profiles" => plain(v1::profiles(rest.first().map(String::as_str))),
        _ => plain(v1::describe()),
    }
}

fn desync2_run(sub: &str, rest: &[String]) -> Result<String> {
    use awgm_desync::v2;
    let plain = |r: std::result::Result<String, String>| r.map_err(|e| anyhow!(e));
    match sub {
        "check" => plain(v2::check(&desync2_input(rest)?)),
        "import" => plain(v2::import(&desync2_input(rest)?)),
        "export" => plain(v2::export(&desync2_input(rest)?)),
        "profiles" => plain(v2::profiles(rest.first().map(String::as_str))),
        "describe" => plain(v2::describe()),
        _ => Ok("Usage:\n  awgm-core desync2 [check|import|export|profiles|describe]\n".into()),
    }
}

pub fn cmd_desync2_sync(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match desync2_run(sub, rest) {
        Ok(out) => {
            print!("{out}");
            0
        }
        Err(e) => {
            eprintln!("Error: {e:#}");
            1
        }
    }
}
