//! Gantry: a HomeKit bridge with a terminal interface.
//!
//! `gantry daemon` runs the bridge. `gantry` (or `gantry
//! tui`) attaches a terminal interface to a running daemon.

mod account_lines;
mod client;
mod clock;
mod config;
mod control;
mod daemon;
mod demo;
mod fmp4;
mod keychain;
mod launchd;
mod logbuf;
mod logfile;
#[cfg(feature = "onvif")]
mod onvif_check;
mod overrides;
mod password;
mod protect_bridge;
mod protect_check;
mod qr;
mod recording;
mod say;
mod secrets;
mod service;
mod setup;
mod status;
#[cfg(test)]
mod test_random;
mod tty;
mod tui;
mod unlock;
mod video;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

const HELP: &str = "\
Usage: gantry [COMMAND] [OPTIONS]

Commands:
  setup    first run: find the UniFi Protect console, sign in, write the
           configuration and install the service, asking as it goes
  tui      attach the terminal interface to a running daemon (default)
  daemon   run the HomeKit bridge
  unlock   give the running daemon the UniFi Protect password. It is read
           from the Keychain (unlocking it if need be) or asked for here
  service install | uninstall | status | restart | stop | start
           run the daemon as a service that starts at boot and is restarted
           if it stops, remove that service, say what is running, restart
           it, or stop it until it is started again
  logs     print the end of the daemon's log; --follow keeps printing
  protect-check
           test the UniFi Protect connection and list its cameras
  protect-capture
           record Protect's inventory and live updates to files for development
  protect-feed
           record a few seconds of a camera's native live feed for development

Options:
  --state-dir DIR   where config.toml, pairing state and the control socket live
  --listen ADDR     daemon: address and port to serve HomeKit on
                    (default 0.0.0.0:51826, which serves IPv4 and IPv6)
  --demo            daemon: publish simulated devices, to try the dashboard
                    without a UniFi Protect console
  --verbose         daemon: also log each event sent to a controller
  --detached        daemon: log to the file in the state directory only, not
                    to the terminal as well (the installed service uses this)
  --version         print the version
  --user-agent      service, setup: a per-user agent, which needs no sudo but only
                    runs while you are logged in at the screen. The default
                    is a system service that runs as you from boot
  --stdin           unlock: read the password from standard input instead
  --follow, -f      logs: keep printing new lines until interrupted
  --lines N, -n N   logs: how many lines to print first (default 40)
  --seconds N       protect-capture, protect-feed: how long to record (default 120)
  --camera NAME     protect-feed: which camera (default: the first in `devices`)
  --channel N       protect-feed: which quality, 0 being the best (default 0)
  --lens N          protect-feed: which lens of a multi-lens camera (default 0)";

/// What a build with ONVIF switched on adds to the help.
#[cfg(feature = "onvif")]
const ONVIF_HELP: &str = "

In this beta build only:
  onvif-check
           look for ONVIF cameras on the network; with --address and --user,
           ask one camera what it offers, over TLS to a certificate you
           have confirmed. Nothing on the camera is changed
  --address HOST    the camera to ask, as an address or address:port
  --user NAME       a user on the camera; its password is asked for
                    (--stdin reads it from standard input instead)
  --fingerprint F   the camera's certificate, as the first run shows it
  --plain-http      use plain HTTP with a camera that has no TLS. The
                    password is still not sent, but a digest of it is
  --save DIR        also keep the camera's answers, unmasked, in DIR
  --unmasked        print addresses and the serial number in full";
#[cfg(not(feature = "onvif"))]
const ONVIF_HELP: &str = "";

enum Command {
    Setup,
    Tui,
    Daemon,
    Unlock,
    ServiceInstall,
    ServiceUninstall,
    ServiceStatus,
    ServiceRestart,
    ServiceStop,
    ServiceStart,
    Logs,
    ProtectCheck,
    ProtectCapture,
    ProtectFeed,
    #[cfg(feature = "onvif")]
    OnvifCheck,
}

struct Args {
    command: Command,
    state_dir: PathBuf,
    listen: SocketAddr,
    demo: bool,
    verbose: bool,
    detached: bool,
    user_agent: bool,
    /// Whether --listen was given, rather than left at its default.
    listen_given: bool,
    stdin: bool,
    follow: bool,
    lines: usize,
    seconds: u64,
    camera: Option<String>,
    channel: u8,
    lens: u8,
    #[cfg(feature = "onvif")]
    onvif: OnvifArgs,
}

/// What `onvif-check` was asked, in builds that have it.
#[cfg(feature = "onvif")]
#[derive(Default)]
struct OnvifArgs {
    address: Option<String>,
    user: Option<String>,
    save: Option<PathBuf>,
    unmasked: bool,
    fingerprint: Option<String>,
    plain_http: bool,
}

fn default_state_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set; pass --state-dir")?;
    Ok(PathBuf::from(home).join("Library/Application Support/gantry"))
}

fn parse_args(input: impl IntoIterator<Item = String>) -> Result<Args> {
    let mut args = Args {
        command: Command::Tui,
        state_dir: PathBuf::new(),
        listen: "0.0.0.0:51826".parse()?,
        demo: false,
        verbose: false,
        detached: false,
        user_agent: false,
        listen_given: false,
        stdin: false,
        follow: false,
        lines: 40,
        seconds: 120,
        camera: None,
        channel: 0,
        lens: 0,
        #[cfg(feature = "onvif")]
        onvif: OnvifArgs::default(),
    };
    let mut input = input.into_iter();
    while let Some(arg) = input.next() {
        let mut value = || input.next().with_context(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "setup" => args.command = Command::Setup,
            "tui" => args.command = Command::Tui,
            "daemon" => args.command = Command::Daemon,
            "unlock" => args.command = Command::Unlock,
            "service" => {
                args.command = match input.next().as_deref() {
                    Some("install") => Command::ServiceInstall,
                    Some("uninstall") => Command::ServiceUninstall,
                    Some("status") => Command::ServiceStatus,
                    Some("restart") => Command::ServiceRestart,
                    Some("stop") => Command::ServiceStop,
                    Some("start") => Command::ServiceStart,
                    _ => bail!("service needs one of: install, uninstall, status, restart, stop, start"),
                }
            }
            "logs" => args.command = Command::Logs,
            "--follow" | "-f" => args.follow = true,
            "--lines" | "-n" => args.lines = value()?.parse().context("--lines expects a number")?,
            "--user-agent" => args.user_agent = true,
            "protect-check" => args.command = Command::ProtectCheck,
            "protect-capture" => args.command = Command::ProtectCapture,
            "protect-feed" => args.command = Command::ProtectFeed,
            #[cfg(feature = "onvif")]
            "onvif-check" => args.command = Command::OnvifCheck,
            #[cfg(feature = "onvif")]
            "--address" => args.onvif.address = Some(value()?),
            #[cfg(feature = "onvif")]
            "--user" => args.onvif.user = Some(value()?),
            #[cfg(feature = "onvif")]
            "--save" => args.onvif.save = Some(value()?.into()),
            #[cfg(feature = "onvif")]
            "--unmasked" => args.onvif.unmasked = true,
            #[cfg(feature = "onvif")]
            "--fingerprint" => args.onvif.fingerprint = Some(value()?),
            #[cfg(feature = "onvif")]
            "--plain-http" => args.onvif.plain_http = true,
            // Said plainly, since issues and notes for testers name the command.
            #[cfg(not(feature = "onvif"))]
            "onvif-check" => bail!(
                "this build of Gantry does not include onvif-check. ONVIF support is unfinished and is left out of releases for now"
            ),
            "--camera" => args.camera = Some(value()?),
            "--lens" => args.lens = value()?.parse().context("--lens expects a small number")?,
            "--channel" => args.channel = value()?.parse().context("--channel expects a small number")?,
            "--seconds" => args.seconds = value()?.parse().context("--seconds expects a number")?,
            "--state-dir" => args.state_dir = value()?.into(),
            "--listen" => {
                args.listen = value()?.parse().context("--listen expects ADDRESS:PORT")?;
                args.listen_given = true;
            }
            "--demo" => args.demo = true,
            "--verbose" => args.verbose = true,
            "--stdin" => args.stdin = true,
            "--detached" => args.detached = true,
            "--version" | "-V" => {
                println!("gantry {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!("gantry {}\n\n{HELP}{ONVIF_HELP}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}; try --help"),
        }
    }
    if args.state_dir.as_os_str().is_empty() {
        args.state_dir = default_state_dir()?;
    }
    Ok(args)
}

/// Commands that look at an installation say so plainly when there is
/// none, rather than failing on whichever file they reach for first.
fn require_setup(args: &Args) -> Result<()> {
    let looks = matches!(
        args.command,
        Command::Tui
            | Command::Unlock
            | Command::Logs
            | Command::ServiceStatus
            | Command::ServiceRestart
            | Command::ServiceStop
            | Command::ServiceStart
            | Command::ServiceUninstall
    );
    if looks && !args.state_dir.exists() {
        bail!(
            "Gantry is not set up yet (there is no {}). Start with:\n\n    gantry setup\n",
            args.state_dir.display()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = parse_args(std::env::args().skip(1))?;
    require_setup(&args)?;
    match args.command {
        Command::Setup => setup::run(&args.state_dir, args.user_agent),
        Command::Tui => tui::run(&args.state_dir),
        Command::Unlock => unlock::run(&args.state_dir, args.stdin),
        Command::Logs => logfile::show(&args.state_dir, args.lines, args.follow),
        Command::ServiceRestart => service::restart(&args.state_dir),
        Command::ServiceStop => service::stop(&args.state_dir),
        Command::ServiceStart => service::start(&args.state_dir),
        Command::ServiceInstall | Command::ServiceUninstall | Command::ServiceStatus => {
            let options = service::Options {
                scope: if args.user_agent { service::Scope::User } else { service::Scope::System },
                listen: args.listen_given.then_some(args.listen),
                demo: args.demo,
            };
            match args.command {
                Command::ServiceInstall => service::install(&args.state_dir, &options),
                Command::ServiceUninstall => service::uninstall(&args.state_dir, &options),
                _ => service::status(&args.state_dir),
            }
        }
        Command::ProtectCheck => {
            tokio::runtime::Runtime::new()?.block_on(protect_check::run(&args.state_dir))
        }
        Command::ProtectCapture => {
            tokio::runtime::Runtime::new()?.block_on(protect_check::capture(&args.state_dir, args.seconds))
        }
        Command::ProtectFeed => tokio::runtime::Runtime::new()?.block_on(protect_check::feed(
            &args.state_dir,
            args.camera.as_deref(),
            args.channel,
            args.lens,
            args.seconds,
        )),
        #[cfg(feature = "onvif")]
        Command::OnvifCheck => tokio::runtime::Runtime::new()?.block_on(onvif_check::run(onvif_check::Options {
            address: args.onvif.address.as_deref(),
            user: args.onvif.user.as_deref(),
            stdin: args.stdin,
            fingerprint: args.onvif.fingerprint.as_deref(),
            plain_http: args.onvif.plain_http,
            save: args.onvif.save.as_deref(),
            unmasked: args.onvif.unmasked,
        })),
        Command::Daemon => {
            let logs = logbuf::LogBuffer::new();
            // The log file lives in the state directory, which holds
            // pairing keys and is the owner's alone.
            daemon::create_private_dir(&args.state_dir)?;
            if args.detached {
                service::trim_output(&args.state_dir);
            }
            // In the foreground the terminal gets every line as well. A
            // detached daemon's stderr is a file nothing rotates, so only
            // what cannot go through the log (a panic, a failed start)
            // ends up there.
            let stderr = (!args.detached).then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr));
            tracing_subscriber::registry()
                .with(stderr)
                .with(logfile::LogFile::open(&args.state_dir)?)
                .with(if args.verbose {
                    tracing_subscriber::filter::LevelFilter::DEBUG
                } else {
                    tracing_subscriber::filter::LevelFilter::INFO
                })
                .with(logs.clone())
                .init();
            let options =
                daemon::Options { state_dir: args.state_dir, listen: args.listen, demo: args.demo };
            tokio::runtime::Runtime::new()?.block_on(daemon::run(options, logs))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn parses_commands_and_options() {
        let args = parse(&["daemon", "--demo", "--state-dir", "/x", "--listen", "127.0.0.1:1"]).unwrap();
        assert!(matches!(args.command, Command::Daemon) && args.demo);
        assert_eq!((args.state_dir, args.listen.port()), (PathBuf::from("/x"), 1));
        assert!(matches!(parse(&["--state-dir", "/x"]).unwrap().command, Command::Tui));
        let feed = parse(&["protect-feed", "--camera", "Front Door", "--channel", "1", "--seconds", "5"]).unwrap();
        assert!(matches!(feed.command, Command::ProtectFeed));
        assert_eq!((feed.camera.as_deref(), feed.channel, feed.seconds), (Some("Front Door"), 1, 5));
        let install = parse(&["service", "install", "--user-agent", "--demo"]).unwrap();
        assert!(matches!(install.command, Command::ServiceInstall) && install.user_agent && !install.listen_given);
        assert!(matches!(parse(&["service", "status"]).unwrap().command, Command::ServiceStatus));
        assert!(matches!(parse(&["service", "restart"]).unwrap().command, Command::ServiceRestart));
        assert!(matches!(parse(&["service", "stop"]).unwrap().command, Command::ServiceStop));
        assert!(matches!(parse(&["service", "start"]).unwrap().command, Command::ServiceStart));
        assert!(parse(&["service"]).is_err() && parse(&["service", "bounce"]).is_err());
        let logs = parse(&["logs", "-f", "-n", "5"]).unwrap();
        assert!(matches!(logs.command, Command::Logs) && logs.follow && logs.lines == 5);
        assert!(!parse(&["logs"]).unwrap().follow && parse(&["logs", "--lines", "x"]).is_err());
        let detached = parse(&["daemon", "--detached", "--listen", "127.0.0.1:1"]).unwrap();
        assert!(detached.detached && detached.listen_given);
        assert!(matches!(parse(&["unlock", "--stdin"]).unwrap(), Args { command: Command::Unlock, stdin: true, .. }));
        assert!(parse(&["bogus"]).is_err());
        // Looking at an installation that is not there is one plain message.
        for looking in [&["service", "status"][..], &["logs"], &["unlock"], &["tui"], &[]] {
            let mut words = looking.to_vec();
            words.extend(["--state-dir", "/nonexistent/gantry"]);
            let said = require_setup(&parse(&words).unwrap()).unwrap_err().to_string();
            assert!(said.contains("not set up yet") && said.contains("gantry setup"), "{said}");
        }
        for making in [&["setup"][..], &["daemon"], &["service", "install"]] {
            let mut words = making.to_vec();
            words.extend(["--state-dir", "/nonexistent/gantry"]);
            assert!(require_setup(&parse(&words).unwrap()).is_ok());
        }
        assert!(parse(&["--listen"]).is_err());
    }

    #[cfg(feature = "onvif")]
    #[test]
    fn a_beta_build_parses_the_onvif_check() {
        let check = parse(&["onvif-check", "--address", "192.0.2.10:8000", "--user", "viewer", "--save", "/x", "--unmasked"]).unwrap();
        assert!(matches!(check.command, Command::OnvifCheck) && check.onvif.unmasked);
        let asked = &check.onvif;
        assert_eq!((asked.address.as_deref(), asked.user.as_deref()), (Some("192.0.2.10:8000"), Some("viewer")));
        assert_eq!(asked.save, Some(PathBuf::from("/x")));
        let find = parse(&["onvif-check"]).unwrap();
        assert!(find.onvif.address.is_none() && !find.onvif.unmasked && parse(&["onvif-check", "--address"]).is_err());
        // Plain HTTP is never the default: it has to be asked for.
        assert!(!find.onvif.plain_http && find.onvif.fingerprint.is_none() && !asked.plain_http);
        let plain = parse(&["onvif-check", "--address", "192.0.2.10", "--user", "viewer", "--plain-http"]).unwrap();
        let pinned = parse(&["onvif-check", "--fingerprint", "x"]).unwrap();
        assert!(plain.onvif.plain_http && pinned.onvif.fingerprint.as_deref() == Some("x"));
        assert!(ONVIF_HELP.contains("onvif-check") && !HELP.contains("onvif"));
    }

    #[cfg(not(feature = "onvif"))]
    #[test]
    fn a_release_build_has_no_onvif_check_and_says_so() {
        let said = parse(&["onvif-check"]).err().unwrap().to_string();
        assert!(said.contains("does not include onvif-check") && said.contains("left out of releases"), "{said}");
        // Its options are not quietly accepted either.
        for option in ["--address", "--user", "--fingerprint", "--plain-http", "--save", "--unmasked"] {
            assert!(parse(&[option, "x"]).err().unwrap().to_string().contains("unknown argument"), "{option}");
        }
        assert!(ONVIF_HELP.is_empty() && !HELP.contains("onvif"));
    }
}
