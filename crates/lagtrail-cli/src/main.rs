//! Command-line version of Lagtrail.
//!
//! - `lagtrail local [--json] [--watch] [--no-lan-check]` (S06): the local connection.
//! - `lagtrail scan [--json] [--no-lan-check]` (S08): the "Quick scan" suite.
//!
//! All text comes from the same Fluent files as the UI (`locales/<code>/cli.ftl`).

mod local;
mod scan;

use std::process::ExitCode;

use fluent_bundle::FluentArgs;
use lagtrail_i18n::{Catalog, Localizer, negotiate};

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Local(local::Args),
    Scan(scan::Args),
}

/// A command-line error, reported with its Fluent message.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UsageError {
    UnknownCommand(String),
    UnknownOption(String),
}

fn parse(args: &[String]) -> Result<Command, UsageError> {
    let Some((command, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match command.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "local" => {
            let mut parsed = local::Args::default();
            for arg in rest {
                match arg.as_str() {
                    "--json" => parsed.json = true,
                    "--watch" => parsed.watch = true,
                    "--no-lan-check" => parsed.lan_check = false,
                    other => return Err(UsageError::UnknownOption(other.to_owned())),
                }
            }
            Ok(Command::Local(parsed))
        }
        "scan" => {
            let mut parsed = scan::Args::default();
            for arg in rest {
                match arg.as_str() {
                    "--json" => parsed.json = true,
                    "--no-lan-check" => parsed.lan_check = false,
                    "--no-public-lookup" => parsed.public_lookup = false,
                    "--full" => parsed.full = true,
                    other => return Err(UsageError::UnknownOption(other.to_owned())),
                }
            }
            Ok(Command::Scan(parsed))
        }
        other => Err(UsageError::UnknownCommand(other.to_owned())),
    }
}

fn localizer() -> Localizer {
    let catalog = Catalog::builtin().expect("embedded languages.toml is valid");
    // LAGTRAIL_LANG overrides the system language (e.g. LAGTRAIL_LANG=pl).
    let requested: Vec<String> = std::env::var("LAGTRAIL_LANG")
        .ok()
        .into_iter()
        .chain(sys_locale::get_locales())
        .collect();
    let mut available = catalog.codes();
    available.extend(
        catalog
            .languages
            .iter()
            .filter(|l| l.pseudo_of.is_some())
            .map(|l| l.code.as_str()),
    );
    let language = negotiate(&requested, &available, &catalog.default_language);
    Localizer::new(&catalog, &language)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let l10n = localizer();
    match parse(&args) {
        Ok(Command::Help) => {
            println!("{}", l10n.format("cli-usage", None));
            ExitCode::SUCCESS
        }
        Ok(Command::Local(args)) => local::run(&l10n, args),
        Ok(Command::Scan(args)) => scan::run(&l10n, args),
        Err(error) => {
            let mut fargs = FluentArgs::new();
            let id = match &error {
                UsageError::UnknownCommand(c) => {
                    fargs.set("command", c.clone());
                    "cli-error-unknown-command"
                }
                UsageError::UnknownOption(o) => {
                    fargs.set("option", o.clone());
                    "cli-error-unknown-option"
                }
            };
            eprintln!("{}\n", l10n.format(id, Some(&fargs)));
            eprintln!("{}", l10n.format("cli-usage", None));
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_commands_and_options() {
        assert_eq!(parse(&args(&[])), Ok(Command::Help));
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(
            parse(&args(&["local"])),
            Ok(Command::Local(local::Args::default()))
        );
        assert_eq!(
            parse(&args(&["local", "--json", "--watch", "--no-lan-check"])),
            Ok(Command::Local(local::Args {
                json: true,
                watch: true,
                lan_check: false
            }))
        );
        assert_eq!(
            parse(&args(&["scan"])),
            Ok(Command::Scan(scan::Args::default()))
        );
        assert_eq!(
            parse(&args(&[
                "scan",
                "--json",
                "--no-lan-check",
                "--no-public-lookup",
                "--full"
            ])),
            Ok(Command::Scan(scan::Args {
                json: true,
                lan_check: false,
                public_lookup: false,
                full: true
            }))
        );
        assert_eq!(
            parse(&args(&["scan", "--watch"])),
            Err(UsageError::UnknownOption("--watch".into()))
        );
        assert_eq!(
            parse(&args(&["sacn"])),
            Err(UsageError::UnknownCommand("sacn".into()))
        );
        assert_eq!(
            parse(&args(&["local", "--jsn"])),
            Err(UsageError::UnknownOption("--jsn".into()))
        );
    }

    #[test]
    fn usage_is_translated() {
        let catalog = Catalog::builtin().unwrap();
        for code in ["en", "pl"] {
            let l10n = Localizer::new(&catalog, code);
            let usage = l10n.format("cli-usage", None);
            assert!(usage.contains("local"), "{code}: {usage}");
            assert!(usage.contains("scan"), "{code}: {usage}");
            assert!(usage.contains("--no-public-lookup"), "{code}: {usage}");
            assert!(usage.contains("--full"), "{code}: {usage}");
            assert!(usage.contains("--json"), "{code}");
        }
    }

    /// Every third-party address the Full diagnostics' network tests contact is named in
    /// `scan --help` (DESIGN §15), in every language, so the list cannot drift from the code.
    #[test]
    fn usage_discloses_every_network_test_endpoint() {
        let net = lagtrail_core::suite::NetCheckTargets::public();
        let mut named: Vec<String> = net.https.clone();
        if let Some(large) = &net.large {
            named.push(large.small.clone());
            named.push(large.large.clone());
        }
        if let Some(captive) = &net.captive {
            named.push(captive.url.clone());
        }
        named.extend(net.quic.iter().map(|q| q.address.to_string()));
        named.extend(net.ports.iter().map(|p| p.address.to_string()));
        named.extend(net.ports.iter().map(|p| p.port.to_string()));
        if let Some(pair) = &net.ipv6 {
            named.push(pair.v4.ip().to_string());
            named.push(pair.v6.ip().to_string());
        }
        assert!(named.iter().any(|n| n.contains("generate_204")));
        let catalog = Catalog::builtin().unwrap();
        for code in ["en", "pl"] {
            let usage = Localizer::new(&catalog, code).format("cli-usage", None);
            for name in &named {
                assert!(usage.contains(name.as_str()), "{code}: {name} is not named");
            }
        }
    }
}
