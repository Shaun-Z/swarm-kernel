//! Argument parsing (SPEC §12.3): `swarm-kernel [--home <abs path>] <command>
//! [<subcommand>] [options]`. Each option takes its value as the next argument. An
//! unknown option, a repeated option or a missing value is an error.

use std::collections::BTreeMap;
use std::path::PathBuf;

use swarm_kernel_proto::handshake::PrincipalKind;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    Create {
        kind: PrincipalKind,
        /// The parent operator of a driver or observer.
        operator: Option<String>,
        token_file: Option<PathBuf>,
    },
    Rotate {
        id: String,
        token_file: Option<PathBuf>,
    },
    Revoke {
        id: String,
    },
    List,
    Status,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    pub home: Option<String>,
    pub command: Command,
}

/// Parses `args` (without the program name).
pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let mut rest = args.iter().map(String::as_str).peekable();
    let mut home = None;
    if rest.peek() == Some(&"--home") {
        rest.next();
        home = Some(rest.next().ok_or("--home needs a value")?.to_owned());
    }
    let command = rest.next().ok_or("missing command")?;
    let words: Vec<&str> = rest.collect();
    let (sub, opts) = match command {
        "principal" => {
            let (sub, opts) = words.split_first().ok_or("missing principal subcommand")?;
            (Some(*sub), opts)
        }
        _ => (None, words.as_slice()),
    };
    let options = options(opts)?;
    let allow = |names: &[&str]| -> Result<(), String> {
        match options.keys().find(|k| !names.contains(k)) {
            Some(k) => Err(format!("unknown option {k}")),
            None => Ok(()),
        }
    };
    let get = |name: &str| options.get(name).map(|v| (*v).to_owned());
    let command = match (command, sub) {
        ("serve", None) => {
            allow(&[])?;
            Command::Serve
        }
        ("status", None) => {
            allow(&[])?;
            Command::Status
        }
        ("version", None) => {
            allow(&[])?;
            Command::Version
        }
        ("principal", Some("create")) => {
            allow(&["--kind", "--operator", "--token-file"])?;
            let kind = get("--kind").ok_or("--kind is required")?;
            let operator = get("--operator");
            let kind = match (kind.as_str(), &operator) {
                ("operator", None) => PrincipalKind::Operator,
                ("driver", Some(_)) => PrincipalKind::Driver,
                ("observer", Some(_)) => PrincipalKind::Observer,
                ("operator", Some(_)) => {
                    return Err("--operator is only for drivers and observers".into());
                }
                ("driver" | "observer", None) => {
                    return Err(format!("a {kind} needs --operator"));
                }
                _ => return Err("--kind is operator, driver or observer".into()),
            };
            Command::Create {
                kind,
                operator,
                token_file: get("--token-file").map(PathBuf::from),
            }
        }
        ("principal", Some("rotate")) => {
            allow(&["--id", "--token-file"])?;
            Command::Rotate {
                id: get("--id").ok_or("--id is required")?,
                token_file: get("--token-file").map(PathBuf::from),
            }
        }
        ("principal", Some("revoke")) => {
            allow(&["--id"])?;
            Command::Revoke {
                id: get("--id").ok_or("--id is required")?,
            }
        }
        ("principal", Some("list")) => {
            allow(&[])?;
            Command::List
        }
        ("principal", Some(other)) => return Err(format!("unknown principal subcommand {other}")),
        (other, _) => return Err(format!("unknown command {other}")),
    };
    Ok(Invocation { home, command })
}

fn options<'a>(words: &[&'a str]) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut out = BTreeMap::new();
    let mut it = words.iter();
    while let Some(name) = it.next() {
        if !name.starts_with("--") || name.contains('=') {
            return Err(format!("unexpected argument {name}"));
        }
        let value = it.next().ok_or(format!("{name} needs a value"))?;
        if out.insert(*name, *value).is_some() {
            return Err(format!("{name} is repeated"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Invocation, String> {
        parse(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn parses_the_spec_forms() {
        assert_eq!(p(&["serve"]).unwrap().command, Command::Serve);
        let i = p(&[
            "--home",
            "/h",
            "principal",
            "create",
            "--kind",
            "driver",
            "--operator",
            "op_x",
        ])
        .unwrap();
        assert_eq!(i.home.as_deref(), Some("/h"));
        assert!(matches!(
            i.command,
            Command::Create {
                kind: PrincipalKind::Driver,
                ..
            }
        ));
        assert!(matches!(
            p(&["principal", "list"]).unwrap().command,
            Command::List
        ));
    }

    #[test]
    fn rejects_malformed_arguments() {
        for bad in [
            &["serve", "--home", "/h"][..],
            &["--home"],
            &["--home=/h", "serve"],
            &[
                "principal",
                "create",
                "--kind",
                "operator",
                "--kind",
                "operator",
            ],
            &["principal", "create", "--kind"],
            &["principal", "create", "--kind", "driver"],
            &["principal", "create", "--kind", "observer"],
            &["principal", "revoke"],
            &["principal", "list", "--x", "1"],
            &["status", "extra"],
            &[],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
