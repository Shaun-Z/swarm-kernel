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
    /// `operator passphrase set|change|recover|status` (SPEC §12.4).
    Passphrase {
        action: PassphraseAction,
        id: String,
    },
    /// `operator approve` (SPEC §12.4).
    Approve {
        request: PathBuf,
        receipt: Option<PathBuf>,
        ttl_seconds: Option<String>,
    },
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PassphraseAction {
    Set,
    Change { new_recovery_code: bool },
    Recover,
    Status,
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
        "operator" => match words.split_first() {
            Some((&"passphrase", rest)) => {
                let (action, opts) = rest.split_first().ok_or("missing passphrase subcommand")?;
                (Some(*action), opts)
            }
            Some((&"approve", opts)) => (Some("approve"), opts),
            Some((other, _)) => return Err(format!("unknown operator subcommand {other}")),
            None => return Err("missing operator subcommand".into()),
        },
        _ => (None, words.as_slice()),
    };
    // The one option that takes no value (SPEC §12.3 `--new-recovery-code`).
    let mut flags = Vec::new();
    let opts: Vec<&str> = opts
        .iter()
        .copied()
        .filter(|w| {
            let flag = *w == "--new-recovery-code" && command == "operator";
            if flag {
                flags.push(*w);
            }
            !flag
        })
        .collect();
    if flags.len() > 1 {
        return Err("--new-recovery-code is repeated".into());
    }
    let options = options(&opts)?;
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
        ("operator", Some(action @ ("set" | "change" | "recover" | "status"))) => {
            allow(&["--id"])?;
            if !flags.is_empty() && action != "change" {
                return Err("--new-recovery-code is only for passphrase change".into());
            }
            Command::Passphrase {
                action: match action {
                    "set" => PassphraseAction::Set,
                    "change" => PassphraseAction::Change {
                        new_recovery_code: !flags.is_empty(),
                    },
                    "recover" => PassphraseAction::Recover,
                    _ => PassphraseAction::Status,
                },
                id: get("--id").ok_or("--id is required")?,
            }
        }
        ("operator", Some("approve")) => {
            allow(&["--request", "--receipt", "--ttl-seconds"])?;
            if !flags.is_empty() {
                return Err("--new-recovery-code is only for passphrase change".into());
            }
            Command::Approve {
                request: get("--request").ok_or("--request is required")?.into(),
                receipt: get("--receipt").map(PathBuf::from),
                ttl_seconds: get("--ttl-seconds"),
            }
        }
        ("operator", Some(other)) => return Err(format!("unknown passphrase subcommand {other}")),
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
        assert_eq!(
            p(&[
                "operator",
                "passphrase",
                "change",
                "--new-recovery-code",
                "--id",
                "op_x"
            ])
            .unwrap()
            .command,
            Command::Passphrase {
                action: PassphraseAction::Change {
                    new_recovery_code: true
                },
                id: "op_x".into()
            }
        );
        assert_eq!(
            p(&["operator", "passphrase", "status", "--id", "op_x"])
                .unwrap()
                .command,
            Command::Passphrase {
                action: PassphraseAction::Status,
                id: "op_x".into()
            }
        );
        assert_eq!(
            p(&[
                "operator",
                "approve",
                "--request",
                "/r",
                "--ttl-seconds",
                "60"
            ])
            .unwrap()
            .command,
            Command::Approve {
                request: "/r".into(),
                receipt: None,
                ttl_seconds: Some("60".into())
            }
        );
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
            &["operator"],
            &["operator", "passphrase"],
            &["operator", "passphrase", "set"],
            &[
                "operator",
                "passphrase",
                "set",
                "--id",
                "op",
                "--new-recovery-code",
            ],
            &[
                "operator",
                "passphrase",
                "change",
                "--id",
                "op",
                "--new-recovery-code",
                "--new-recovery-code",
            ],
            &["operator", "passphrase", "remove", "--id", "op"],
            &["operator", "approve"],
            &[
                "operator",
                "approve",
                "--request",
                "/r",
                "--new-recovery-code",
            ],
            &[
                "operator",
                "approve",
                "--request",
                "/r",
                "--passphrase",
                "x",
            ],
            &["principal", "list", "--new-recovery-code"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }
}
