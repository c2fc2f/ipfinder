//! Command-line interface definition

/// IP Finder - scan a CIDR range for a Minecraft: Java Edition server whose
/// MOTD matches a reference server.
#[derive(clap::Parser, Debug)]
#[command(author, version, about, subcommand_negates_reqs = true)]
pub struct Args {
  /// The specific operation to perform with the binary
  #[command(subcommand)]
  pub command: Option<Command>,

  /// CIDR range to scan; repeatable, e.g. `-r 51.75.0.0/16 -r 145.239.0.0/16`
  #[arg(short, long = "range", value_name = "CIDR")]
  pub ranges: Vec<ipnet::Ipv4Net>,

  /// File with one CIDR per line (`#` comments allowed); `-` reads stdin
  #[arg(short = 'f', long, value_name = "FILE")]
  pub ranges_file: Option<std::path::PathBuf>,

  /// Reference server whose MOTD we want to match
  #[arg(required = true)]
  pub address: Option<String>,

  /// TCP port to probe on each host (Minecraft: Java default)
  #[arg(short, long, default_value_t = 25565)]
  pub port: u16,

  /// Per-host ping timeout, in milliseconds
  #[arg(short, long, default_value_t = 2000)]
  pub timeout: u64,

  /// Maximum number of hosts pinged concurrently
  #[arg(short, long, default_value_t = 512)]
  pub concurrency: usize,

  /// Control the output verbosity (-v, -q)
  #[command(flatten)]
  pub verbosity: clap_verbosity_flag::Verbosity,
}

/// List of available subcommands in the toolkit
#[derive(clap::Subcommand, Debug)]
#[non_exhaustive]
pub enum Command {
  /// Print shell completions and exit
  #[command(hide = true)]
  Completion {
    /// Type of shell completion to generate
    #[arg(value_enum)]
    shell: clap_complete::Shell,
  },
}
