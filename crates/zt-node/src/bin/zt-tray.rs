//! ZenTrust tray icon for Windows: shows, to any user signed in at the
//! computer, whether this device is on the mesh, and lets them copy its
//! mesh address. It only reads the status the service shares over its pipe
//! (see `zt_node::ipc`); it changes nothing and needs no administrator.
//!
//! The installer starts it at sign-in. `zt-tray --print` prints the same
//! summary once instead (for scripts and tests).
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("zt-tray is the Windows tray app; use `zt-node status` here");
    ExitCode::FAILURE
}

#[cfg(windows)]
fn main() -> ExitCode {
    win::main()
}

#[cfg(windows)]
mod win {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, ExitCode, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use zt_node::Status;
    use zt_node::ipc::{Reply, Request};
    use zt_node::tray::{Health, Summary, summarize};
    use zt_winsys::tray::{App, Item, Look, View};

    const OPEN: u32 = 3;
    const COPY: u32 = 1;
    const QUIT: u32 = 2;
    /// No console window for the helper programs started from here.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    type Latest = Arc<Mutex<Result<Status, String>>>;

    fn fetch(rt: &tokio::runtime::Runtime) -> Result<Status, String> {
        let path = std::path::Path::new(zt_node::ipc::default_path());
        rt.block_on(async {
            match tokio::time::timeout(
                Duration::from_secs(5),
                zt_node::ipc::request(path, &Request::Status),
            )
            .await
            {
                Ok(Ok(Reply::Status(s))) => Ok(*s),
                Ok(Ok(Reply::Error(e))) => Err(e),
                Ok(Err(e)) => Err(format!("{e:#}")),
                Err(_) => Err("the service did not answer".into()),
            }
        })
    }

    struct Tray {
        latest: Latest,
        mesh_ip: Option<std::net::Ipv4Addr>,
    }

    impl Tray {
        fn summary(&self) -> Summary {
            let latest = self.latest.lock().unwrap_or_else(|e| e.into_inner());
            summarize(latest.as_ref().map_err(String::as_str))
        }
    }

    impl App for Tray {
        fn view(&mut self) -> View {
            let s = self.summary();
            self.mesh_ip = s.mesh_ip;
            let mut items: Vec<Item> = s.lines.into_iter().map(Item::Text).collect();
            items.push(Item::Separator);
            items.push(Item::Action {
                id: OPEN,
                text: "Manage networks…".into(),
                enabled: true,
            });
            items.push(Item::Action {
                id: COPY,
                text: "Copy mesh address".into(),
                enabled: s.mesh_ip.is_some(),
            });
            items.push(Item::Action {
                id: QUIT,
                text: "Close this icon".into(),
                enabled: true,
            });
            View {
                look: match s.health {
                    Health::Connected => Look::Good,
                    Health::Attention => Look::Attention,
                    Health::Disconnected => Look::Bad,
                },
                tip: s.tip,
                items,
            }
        }

        fn command(&mut self, id: u32) -> bool {
            match id {
                COPY => {
                    if let Some(ip) = self.mesh_ip {
                        copy(&ip.to_string());
                    }
                    true
                }
                OPEN => {
                    if let Ok(exe) = std::env::current_exe() {
                        // ShellExecute via the Windows shell handles the UAC prompt.
                        let _ = Command::new(r"C:\Windows\explorer.exe")
                            .arg(exe.with_file_name("zt-desktop.exe"))
                            .spawn();
                    }
                    true
                }
                QUIT => false,
                _ => true,
            }
        }
    }

    /// Puts `text` on the clipboard with Windows' own `clip`.
    fn copy(text: &str) {
        use std::io::Write;
        let child = Command::new("clip")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        if let Ok(mut child) = child {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    pub fn main() -> ExitCode {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return ExitCode::FAILURE;
        };
        if std::env::args().nth(1).as_deref() == Some("--print") {
            let r = fetch(&rt);
            let s = summarize(r.as_ref().map_err(String::as_str));
            println!("{}", s.lines.join("\n"));
            return if s.health == Health::Disconnected {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
        // one icon per signed-in session
        let _guard = match zt_winsys::tray::single_instance(r"Local\ZenTrustTray") {
            Ok(Some(g)) => Some(g),
            Ok(None) => return ExitCode::SUCCESS,
            Err(_) => None,
        };
        let latest: Latest = Arc::new(Mutex::new(Err("starting".into())));
        let poll = latest.clone();
        std::thread::spawn(move || {
            loop {
                let r = fetch(&rt);
                *poll.lock().unwrap_or_else(|e| e.into_inner()) = r;
                std::thread::sleep(Duration::from_secs(3));
            }
        });
        let tray = Tray {
            latest,
            mesh_ip: None,
        };
        match zt_winsys::tray::run(Box::new(tray), 1000) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        }
    }
}
