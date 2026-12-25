//! `zt-controller`: the ZenTrust appliance's control service.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::info;
use zt_controller::Config;

#[derive(Parser, Debug)]
#[command(version, about = "ZenTrust controller")]
struct Args {
    /// PostgreSQL connection URL.
    #[arg(
        long,
        env = "ZT_DATABASE_URL",
        default_value = "postgres:///zentrust?host=/var/run/postgresql"
    )]
    database_url: String,
    /// Keep the controller's keys sealed to this TPM 2.0 (TCTI, such as
    /// `device:/dev/tpmrm0`). Requires a build with `--features tpm`.
    #[arg(long, global = true, env = "ZT_TPM")]
    tpm: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the controller.
    Serve {
        /// Keys and certificates.
        #[arg(long, default_value = "/var/lib/zentrust")]
        state_dir: PathBuf,
        /// Device API (enrolment and control channel).
        #[arg(long, default_value = "0.0.0.0:8443")]
        device_listen: SocketAddr,
        /// Admin API and console. Bind to the management interface only.
        #[arg(long, default_value = "127.0.0.1:9443")]
        admin_listen: SocketAddr,
        /// Also run the STUN and relay edge on this UDP address.
        #[arg(long)]
        edge_listen: Option<SocketAddr>,
        /// Edge address that devices should use (repeat for several). Needed
        /// when the edge listens on a wildcard address.
        #[arg(long = "edge-public")]
        edge_public: Vec<SocketAddr>,
        /// Public DNS name or address of the controller (repeat for
        /// several); goes into the generated certificates.
        #[arg(long = "name")]
        names: Vec<String>,
        /// Built admin console.
        #[arg(long, default_value = "/usr/share/zentrust/console")]
        console_dir: PathBuf,
        /// Overlay network.
        #[arg(long, default_value = "100.64.0.0/10")]
        overlay_net: zt_policy::Ipv4Net,
    },
    /// Create a user. Reads the password from standard input when it is not
    /// a terminal, otherwise prompts for it.
    CreateUser {
        #[arg(long)]
        username: String,
        /// owner, network_admin, policy_admin, helpdesk or auditor.
        #[arg(long)]
        role: Option<String>,
    },
    /// Set an existing user's console password (recovery). Prompts for it
    /// twice without echo, or reads one line from standard input when that
    /// is not a terminal; never from the command line. Unlocks the account
    /// and ends the user's sessions.
    SetPassword {
        #[arg(long)]
        username: String,
        /// Also remove the user's authenticator, passkeys and single sign-on
        /// link.
        #[arg(long)]
        remove_mfa: bool,
    },
    /// Turn the console's MFA requirement on or off. When off, users without
    /// an authenticator sign in with their password alone.
    SetConsoleMfa {
        /// on or off
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Set the shortest console password accepted (8 to 128; default 12).
    SetMinPasswordLength { length: usize },
    /// Check the audit trail's hash chain.
    VerifyAudit,
    /// Write an encrypted backup of the database and the controller's keys.
    Backup {
        #[arg(long, default_value = "/var/lib/zentrust")]
        state_dir: PathBuf,
        /// Where to write it (must not exist).
        #[arg(long)]
        out: PathBuf,
        /// File holding the backup passphrase ("-" for standard input); prompts
        /// when not given.
        #[arg(long, env = "ZT_BACKUP_PASSPHRASE_FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Restore a backup into an empty database and state directory, for
    /// example on a replacement or standby appliance.
    Restore {
        #[arg(long, default_value = "/var/lib/zentrust")]
        state_dir: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long, env = "ZT_BACKUP_PASSPHRASE_FILE")]
        passphrase_file: Option<PathBuf>,
        /// Only the keys and certificates (a standby whose database is a
        /// replica of the primary's).
        #[arg(long)]
        keys_only: bool,
    },
    /// Check a backup's passphrase and integrity and list what it holds.
    InspectBackup {
        file: PathBuf,
        #[arg(long, env = "ZT_BACKUP_PASSPHRASE_FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Store a signed client release so it can be offered to devices
    /// (Updates page of the console). The signature must be by a release key
    /// built into this controller.
    AddUpdate {
        #[arg(long, default_value = "/var/lib/zentrust")]
        state_dir: PathBuf,
        /// The `.manifest.json` that `zt-release sign` wrote.
        #[arg(long)]
        manifest: PathBuf,
        /// The release file (.deb, .msi or .pkg).
        #[arg(long)]
        file: PathBuf,
    },
    /// Print the pin devices use to trust this controller (creates the keys
    /// if they do not exist yet).
    Pin {
        #[arg(long, default_value = "/var/lib/zentrust")]
        state_dir: PathBuf,
        #[arg(long = "name")]
        names: Vec<String>,
    },
    /// Create a setup key and print it (for automation and first setup).
    CreateSetupKey {
        #[arg(long)]
        name: String,
        /// Tag for devices enrolled with the key (repeat for several).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Allow more than one device to use the key.
        #[arg(long)]
        reusable: bool,
        /// Lifetime in hours.
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// Create a logical network and print its join ID.
    CreateNetwork {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Approve a device for a network.
    ApproveMember {
        #[arg(long)]
        network: String,
        #[arg(long)]
        device: uuid::Uuid,
    },
    /// Add a device health check from a JSON object on stdin.
    AddCheck {
        #[arg(long)]
        update: bool,
    },
    /// Remove a policy rule by its unique ID.
    RemoveRule { id: uuid::Uuid },
    /// Add an access rule (for automation and first setup).
    AddRule {
        #[arg(long)]
        name: String,
        /// Sources, comma separated (for example group:eng,tag:ci).
        #[arg(long)]
        src: String,
        /// Destinations, comma separated.
        #[arg(long)]
        dst: String,
        /// Ports, comma separated (for example tcp:22,icmp).
        #[arg(long)]
        ports: String,
        #[arg(long = "require-posture", value_delimiter = ',')]
        require_posture: Vec<String>,
    },
}

fn read_password() -> Result<String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        let a = rpassword::prompt_password("Password: ")?;
        let b = rpassword::prompt_password("Again: ")?;
        anyhow::ensure!(a == b, "passwords differ");
        Ok(a)
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// The backup passphrase, from a file or typed (twice when making one).
fn passphrase(file: Option<&std::path::Path>, confirm: bool) -> Result<String> {
    if let Some(f) = file {
        // "-" is standard input, read without opening a path, so it also
        // works under the AppArmor profile (which allows no /dev/stdin).
        let s = if f == std::path::Path::new("-") {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin().lock(), &mut s)
                .context("reading the passphrase from standard input")?;
            s
        } else {
            std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?
        };
        let s = s.trim_end_matches(['\r', '\n']).to_string();
        anyhow::ensure!(!s.is_empty(), "the backup passphrase is empty");
        return Ok(s);
    }
    let a = rpassword::prompt_password("Backup passphrase: ")?;
    if confirm {
        let b = rpassword::prompt_password("Again: ")?;
        anyhow::ensure!(a == b, "passphrases differ");
    }
    Ok(a)
}

fn write_new_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    match args.cmd {
        Cmd::Serve {
            state_dir,
            device_listen,
            admin_listen,
            edge_listen,
            mut edge_public,
            mut names,
            console_dir,
            overlay_net,
        } => {
            if edge_public.is_empty() {
                match edge_listen {
                    Some(a) if !a.ip().is_unspecified() => edge_public.push(a),
                    Some(_) => anyhow::bail!(
                        "--edge-listen is a wildcard address; give --edge-public with the address devices should use"
                    ),
                    None => anyhow::bail!("give --edge-listen, --edge-public, or both"),
                }
            }
            if names.is_empty() {
                names.push("zentrust-controller".into());
            }
            let device_url = format!("https://{}:{}", names[0], device_listen.port());
            let cfg = Config {
                database_url: args.database_url,
                state_dir,
                device_listen,
                admin_listen,
                edge_listen,
                edges: edge_public,
                device_url,
                names,
                console_dir: console_dir.exists().then_some(console_dir),
                overlay_net,
                tpm: args.tpm,
                release_keys: zt_wire::update::release_keys(),
                appliance_dir: zt_controller::upkeep::DIR.into(),
            };
            let running = zt_controller::start(cfg).await?;
            shutdown_signal().await?;
            info!("shutting down");
            running.abort();
            Ok(())
        }
        Cmd::Backup {
            state_dir,
            out,
            passphrase_file,
        } => {
            let pass = passphrase(passphrase_file.as_deref(), true)?;
            let db = zt_controller::db::connect(&args.database_url).await?;
            let mut store = zt_controller::keys::open_store(args.tpm.as_deref())?;
            let data = zt_controller::backup::create(&db, &state_dir, &mut store, &pass).await?;
            write_new_private(&out, &data)?;
            let s = zt_controller::backup::inspect(&data, &pass)?;
            println!(
                "wrote {} ({} bytes, {} rows)",
                out.display(),
                data.len(),
                s.rows.values().sum::<usize>()
            );
            Ok(())
        }
        Cmd::Restore {
            state_dir,
            input,
            passphrase_file,
            keys_only,
        } => {
            let pass = passphrase(passphrase_file.as_deref(), false)?;
            let data =
                std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
            if keys_only {
                let mut store = zt_controller::keys::open_store(args.tpm.as_deref())?;
                zt_controller::backup::restore_keys(&state_dir, &mut store, &data, &pass)?;
                println!(
                    "restored the controller's keys into {}",
                    state_dir.display()
                );
                return Ok(());
            }
            let db = zt_controller::db::connect(&args.database_url).await?;
            let mut store = zt_controller::keys::open_store(args.tpm.as_deref())?;
            let s =
                zt_controller::backup::restore(&db, &state_dir, &mut store, &data, &pass).await?;
            println!(
                "restored the backup from {} ({} rows); start the controller",
                s.created_at,
                s.rows.values().sum::<usize>()
            );
            Ok(())
        }
        Cmd::InspectBackup {
            file,
            passphrase_file,
        } => {
            let pass = passphrase(passphrase_file.as_deref(), false)?;
            let s = zt_controller::backup::inspect(&std::fs::read(&file)?, &pass)?;
            println!("backup made at {} (Unix time)", s.created_at);
            for (t, n) in s.rows {
                println!("  {t}: {n}");
            }
            Ok(())
        }
        Cmd::AddUpdate {
            state_dir,
            manifest,
            file,
        } => {
            let signed: zt_wire::update::SignedManifest = serde_json::from_slice(
                &std::fs::read(&manifest)
                    .with_context(|| format!("reading {}", manifest.display()))?,
            )
            .context("not a signed manifest")?;
            let data =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let db = zt_controller::db::connect(&args.database_url).await?;
            let m = zt_controller::updates::add(
                &db,
                &state_dir,
                &zt_wire::update::release_keys(),
                &signed,
                &data,
            )
            .await?;
            println!(
                "added {} {} for {}; offer it on the console's Updates page",
                m.product, m.version, m.platform
            );
            Ok(())
        }
        Cmd::CreateUser { username, role } => {
            let pw = read_password()?;
            let id =
                zt_controller::create_user(&args.database_url, &username, &pw, role.as_deref())
                    .await
                    .context("creating user")?;
            println!("created user {username} ({id}); they set up TOTP at first sign-in");
            Ok(())
        }
        Cmd::SetPassword {
            username,
            remove_mfa,
        } => {
            let pw = read_password()?;
            zt_controller::cli_set_password(&args.database_url, &username, &pw, remove_mfa)
                .await
                .context("setting the password")?;
            println!(
                "password set for {username}; their sessions ended{}",
                if remove_mfa {
                    "; authenticator, passkeys and single sign-on link removed"
                } else {
                    ""
                }
            );
            Ok(())
        }
        Cmd::SetConsoleMfa { state } => {
            let on = state == "on";
            let before = zt_controller::cli_set_console_mfa(&args.database_url, on).await?;
            println!(
                "console MFA {} (was {})",
                if on {
                    "required"
                } else {
                    "not required: users without an authenticator sign in with a password alone"
                },
                if before { "required" } else { "not required" }
            );
            Ok(())
        }
        Cmd::SetMinPasswordLength { length } => {
            let before =
                zt_controller::cli_set_min_password_length(&args.database_url, length).await?;
            println!("minimum password length {length} (was {before})");
            Ok(())
        }
        Cmd::Pin {
            state_dir,
            mut names,
        } => {
            if names.is_empty() {
                names.push("zentrust-controller".into());
            }
            let keys = zt_controller::keys::load(&state_dir, &names, args.tpm.as_deref())?;
            println!("{}", keys.pin);
            Ok(())
        }
        Cmd::CreateSetupKey {
            name,
            tags,
            reusable,
            hours,
        } => {
            let key =
                zt_controller::cli_setup_key(&args.database_url, &name, &tags, reusable, hours)
                    .await?;
            println!("{key}");
            Ok(())
        }
        Cmd::CreateNetwork { name, description } => {
            println!(
                "{}",
                zt_controller::networks::cli_create(&args.database_url, name, description).await?
            );
            Ok(())
        }
        Cmd::ApproveMember { network, device } => {
            zt_controller::networks::cli_approve(&args.database_url, network, device).await
        }
        Cmd::AddCheck { update } => {
            zt_controller::cli_add_check(
                &args.database_url,
                serde_json::from_reader(std::io::stdin().lock())?,
                update,
            )
            .await
        }
        Cmd::RemoveRule { id } => zt_controller::cli_remove_rule(&args.database_url, id).await,
        Cmd::AddRule {
            name,
            src,
            dst,
            ports,
            require_posture,
        } => {
            let split = |s: &str| -> Vec<String> {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            };
            let id = zt_controller::cli_add_rule(
                &args.database_url,
                &name,
                split(&src),
                split(&dst),
                split(&ports),
                require_posture,
            )
            .await?;
            println!("{id}");
            Ok(())
        }
        Cmd::VerifyAudit => {
            let db = zt_controller::db::connect(&args.database_url).await?;
            let r = zt_controller::audit::verify(&db).await?;
            match r.broken_at {
                None => {
                    println!("audit trail intact: {} entries", r.entries);
                    Ok(())
                }
                Some(seq) => anyhow::bail!(
                    "audit trail broken at entry {seq} after {} good entries",
                    r.entries
                ),
            }
        }
    }
}

/// Waits for Ctrl-C, or SIGTERM from systemd.
async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r?,
            _ = term.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
