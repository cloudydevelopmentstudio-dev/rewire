// Command line: rewire <capture> [summary|flows|follow <n>].

use rewire::{analyze, capture, protocols};
use std::process::ExitCode;

const MAX_FILE: u64 = 1024 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rewire: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("usage: rewire <capture.pcap> [summary|flows|follow <flow>]")?;
    if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > MAX_FILE {
        return Err("capture larger than 1 GiB".into());
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let frames = capture::read(&data).map_err(|e| e.0)?;
    let r = analyze::analyze(frames);
    match args.get(1).map_or("summary", String::as_str) {
        "summary" => {
            println!("{} frames ({} not decoded), {} conversations", r.frames, r.ignored, r.flows.len());
            for (title, lines) in [("DNS", &r.dns), ("HTTP", &r.http), ("TLS", &r.tls)] {
                if !lines.is_empty() {
                    println!("\n{title}");
                    lines.iter().take(50).for_each(|l| println!("  {l}"));
                }
            }
            if !r.warnings.is_empty() {
                println!("\nWARNINGS");
                r.warnings.iter().for_each(|w| println!("  {w}"));
            }
        }
        "flows" => {
            for (i, f) in r.flows.iter().enumerate() {
                let state = if f.reset { "reset" } else if f.closed { "closed" } else { "open" };
                println!(
                    "{i:>4}  {}  {}:{} -> {}:{}  {} packets  {} bytes  {:.3}s  {state}{}",
                    if f.tcp { "tcp" } else { "udp" },
                    f.client.0, f.client.1, f.server.0, f.server.1, f.packets, f.bytes,
                    (f.last - f.first) as f64 / 1e6,
                    if f.from_client.gaps() || f.from_server.gaps() { "  (missing data)" } else { "" }
                );
            }
        }
        "follow" => {
            let n: usize = args.get(2).and_then(|n| n.parse().ok()).ok_or("follow needs a flow number")?;
            let f = r.flows.get(n).ok_or("no such flow")?;
            for (who, stream) in [("client", &f.from_client), ("server", &f.from_server)] {
                println!("--- {who}: {} bytes", stream.data.len());
                for line in stream.data.split(|&b| b == b'\n').take(200) {
                    println!("{}", protocols::text(line));
                }
            }
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}
