//! IP Finder - scan a CIDR range for a Minecraft: Java Edition server whose
//! MOTD matches a reference server.

mod address;
pub mod cli;
mod resolve;

use std::{
  fs::File,
  io::{BufRead, BufReader, Write},
  sync::Arc,
  time::Duration,
};

use anyhow::Context;
use clap::{CommandFactory, Parser};
use craftping::tokio::ping;
use futures::stream::{self, StreamExt};
use ipnet::Ipv4Net;
use iprange::IpRange;
use log::LevelFilter;
use tokio::{net::TcpStream, time::timeout};

use crate::resolve::resolve_address;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
  let args = cli::Args::parse();

  if let Some(cli::Command::Completion { shell }) = args.command {
    let mut cmd = cli::Args::command();
    let name = cmd.get_name().to_string();
    clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
    return Ok(());
  }

  let log_level = args.verbosity.log_level_filter();
  let mut builder = env_logger::Builder::new();
  builder.filter_level(log_level);
  builder.format(move |buf, record| {
    if log_level > LevelFilter::Error {
      writeln!(
        buf,
        "[{timestamp} {level} {target}] {message}",
        timestamp = buf.timestamp(),
        level = record.level(),
        target = record.target(),
        message = record.args()
      )
    } else {
      writeln!(
        buf,
        "{level}: {message}",
        level = record.level().to_string().to_lowercase(),
        message = record.args()
      )
    }
  });
  builder.init();

  let str_address = Arc::new(args.address.unwrap());
  let address = resolve_address(&str_address.as_str().try_into()?).await?;

  let mut stream = timeout(Duration::from_millis( args.timeout), TcpStream::connect(&address))
    .await
    .context("Connection timed out before establishing")? // Unwraps the timeout Result
    ?;

  let target_motd = Arc::new(
    ping(&mut stream, &str_address, address.port())
      .await?
      .description,
  );
  println!("Target MOTD: {target_motd:#?}");

  let mut ranges = args.ranges;
  if let Some(path) = &args.ranges_file {
    let more = if path.as_os_str() == "-" {
      parse_cidr_lines(std::io::stdin().lock(), "<stdin>")?
    } else {
      let f = File::open(path)
        .with_context(|| format!("opening {}", path.display()))?;
      parse_cidr_lines(BufReader::new(f), &path.display().to_string())?
    };
    ranges.extend(more);
  }
  anyhow::ensure!(
    !ranges.is_empty(),
    "no ranges given — use --range and/or --ranges-file"
  );

  let mut set: IpRange<Ipv4Net> = ranges.into_iter().collect();
  set.simplify();
  let prefixes: Vec<Ipv4Net> = set.iter().collect();
  let total_hosts: u64 = prefixes.iter().map(host_count).sum();
  eprintln!(
    "Scanning {} prefix(es), {total_hosts} host(s)…",
    prefixes.len()
  );

  let port = args.port;
  let scan = stream::iter(prefixes.into_iter().flat_map(|net| net.hosts()))
    .map(|ip| {
      let str_address = Arc::clone(&str_address);
      let target_motd = Arc::clone(&target_motd);
      async move {
        let mut stream = timeout(
          Duration::from_millis(args.timeout),
          TcpStream::connect((ip, port)),
        )
        .await
        .context("Connection timed out before establishing")
        .ok()?
        .ok()?;

        let motd = ping(&mut stream, &str_address, port)
          .await
          .ok()?
          .description;
        (motd == *target_motd).then_some(ip)
      }
    })
    .buffer_unordered(args.concurrency)
    .filter_map(|hit| async move { hit });
  let mut scan = std::pin::pin!(scan);

  let mut found = 0usize;
  while let Some(ip) = scan.next().await {
    found += 1;
    println!("{ip}");
  }

  if found == 0 {
    eprintln!("No server matched the target MOTD.");
  } else {
    eprintln!("Done — {found} match(es).");
  }

  Ok(())
}

/// Parse CIDRs from a reader, skipping blank lines and `#` comments.
fn parse_cidr_lines<R: BufRead>(
  reader: R,
  source: &str,
) -> anyhow::Result<Vec<Ipv4Net>> {
  let mut out = Vec::new();
  for (i, line) in reader.lines().enumerate() {
    let line = line?;
    let trimmed = line.split('#').next().unwrap_or("").trim();
    if trimmed.is_empty() {
      continue;
    }
    let net: Ipv4Net = trimmed.parse().with_context(|| {
      format!("{source}:{}: invalid CIDR `{trimmed}`", i + 1)
    })?;
    out.push(net);
  }
  Ok(out)
}

/// Host count of a prefix, matching `Ipv4Net::hosts()` semantics.
fn host_count(net: &Ipv4Net) -> u64 {
  match 32 - net.prefix_len() as u32 {
    0 => 1,               // /32
    1 => 2,               // /31
    n => (1u64 << n) - 2, // network + broadcast excluded
  }
}
