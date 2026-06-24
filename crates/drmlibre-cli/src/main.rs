//! `drmlibre` — standalone CLI for removing DRM from Kindle and Adobe Digital
//! Editions ebooks. Thin front-end over `drmlibre-core`: it owns argument
//! parsing, file I/O policy (output paths, atomic writes, overwrite rules) and
//! process exit codes; all DRM logic lives in the engine.

mod remove;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "drmlibre",
    version,
    about = "Remove DRM from Amazon Kindle and Adobe Digital Editions ebooks",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Remove DRM from one or more books.
    Remove(RemoveArgs),
    /// Generate, extract, or import Adobe/B&N PassHashes.
    Passhash(PasshashArgs),
    /// Show a summary of the keys in the config file.
    Config(ConfigArgs),
}

#[derive(Args)]
struct RemoveArgs {
    /// Input book file(s).
    #[arg(required = true)]
    files: Vec<PathBuf>,

    /// Output file name (only valid with a single input).
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Folder to write the DRM-free file(s) to.
    #[arg(long)]
    outputdir: Option<PathBuf>,

    /// Overwrite the output file if it already exists.
    #[arg(short, long)]
    force: bool,

    /// Replace the original DRMed file in place (implies --force).
    #[arg(long)]
    overwrite: bool,

    /// Kindle eInk device serial number (repeatable).
    #[arg(long)]
    serial: Vec<String>,

    /// Mobipocket / Kindle PID (repeatable).
    #[arg(long)]
    pid: Vec<String>,

    /// Adobe `.der` or Kindle `.k4i` key file (repeatable).
    #[arg(long)]
    key: Vec<PathBuf>,

    /// Adobe PassHash / B&N passphrase (repeatable).
    #[arg(long)]
    passphrase: Vec<String>,

    /// Android backup.ab / AmazonSecureStorage.xml / map_data_storage.db (repeatable).
    #[arg(long)]
    android_backup: Vec<PathBuf>,

    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct PasshashArgs {
    /// Generate a PassHash for this account name.
    #[arg(short, long)]
    username: Option<String>,
    /// Generate a PassHash with this password/credit-card number.
    #[arg(short, long)]
    password: Option<String>,
    /// Display PassHashes found on this machine.
    #[arg(short, long)]
    extract: bool,
    /// Import discovered hashes into the config.
    #[arg(short, long)]
    import: bool,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct ConfigArgs {
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args, Clone)]
struct CommonArgs {
    /// Config file to use.
    #[arg(long, default_value = drmlibre_core::config::DEFAULT_CONFIG_NAME)]
    config: PathBuf,
    /// Increase verbosity (repeatable).
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    /// Suppress non-essential output.
    #[arg(short, long, global = true)]
    quiet: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let common = match &cli.command {
        Command::Remove(a) => &a.common,
        Command::Passhash(a) => &a.common,
        Command::Config(a) => &a.common,
    };
    init_tracing(common.verbose, common.quiet);

    let code = match &cli.command {
        Command::Remove(args) => remove::run(args),
        Command::Passhash(args) => run_passhash(args),
        Command::Config(args) => run_config(args),
    };

    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_passhash(args: &PasshashArgs) -> i32 {
    if args.extract || args.import {
        eprintln!(
            "passhash --extract/--import needs local key extraction, which is \
             planned for a later release."
        );
        return 1;
    }
    match (&args.username, &args.password) {
        (Some(name), Some(ccn)) => match drmlibre_core::generate_passhash(name, ccn) {
            Ok(key) => {
                println!("{key}");
                0
            }
            Err(e) => {
                eprintln!("Could not generate PassHash: {e}");
                1
            }
        },
        _ => {
            eprintln!("passhash: provide both --username and --password to generate a key.");
            1
        }
    }
}

fn run_config(args: &ConfigArgs) -> i32 {
    match drmlibre_core::Config::load(&args.common.config) {
        Ok(cfg) => {
            let s = cfg.summary();
            println!("Config: {}", args.common.config.display());
            println!("  Adobe ADEPT keys : {}", s.adept_keys);
            println!("  PassHash keys    : {}", s.passhash_keys);
            println!("  Kindle key DBs   : {}", s.kindle_databases);
            println!("  Kindle serials   : {}", s.serials);
            println!("  Mobipocket PIDs  : {}", s.pids);
            0
        }
        Err(e) => {
            eprintln!("Could not read config: {e}");
            1
        }
    }
}

fn init_tracing(verbose: u8, quiet: bool) {
    use tracing::level_filters::LevelFilter;
    let level = if quiet {
        LevelFilter::ERROR
    } else {
        match verbose {
            0 => LevelFilter::INFO,
            1 => LevelFilter::DEBUG,
            _ => LevelFilter::TRACE,
        }
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .without_time()
        .with_writer(std::io::stderr)
        .init();
}
