//! Administrator UI. Status comes from the live pipe, never a stale file.
//! Enrollment and join run on a worker and share the CLI's authentication.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("ZenTrust desktop is available on Windows");
}
#[cfg(windows)]
fn main() {
    if let Err(e) = desktop::start() {
        if !std::env::args().any(|a| a == "--self-test") {
            native_windows_gui::simple_message("ZenTrust", &e.to_string());
        }
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod desktop {
    use native_windows_gui as ui;
    use std::{
        io::Write,
        os::windows::process::CommandExt,
        path::Path,
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };
    use zt_node::ipc::{Reply, Request};

    const HIDDEN: u32 = 0x08000000;
    const ENROLMENT: &str = r"C:\ProgramData\ZenTrust\enrolment.json";
    enum Action {
        Enrol(String, String, String, String),
        Join(String),
    }
    fn run(action: Action) -> anyhow::Result<String> {
        let registry = Command::new(r"C:\Windows\System32\reg.exe")
            .args([
                "query",
                r"HKLM\SOFTWARE\ZenTrust",
                "/v",
                "ServiceArgs",
                "/reg:64",
            ])
            .creation_flags(HIDDEN)
            .output()?;
        anyhow::ensure!(
            registry.status.success(),
            "Repair the ZenTrust installation and try again."
        );
        let args = String::from_utf8_lossy(&registry.stdout);
        let mut cmd = Command::new(std::env::current_exe()?.with_file_name("zt-node.exe"));
        if args.contains("--tpm software") {
            cmd.args(["--tpm", "software"]);
        } else if args.contains("--tpm platform") {
            cmd.args(["--tpm", "platform"]);
        } else {
            anyhow::bail!("Use the CLI for custom key providers.");
        }
        cmd.creation_flags(HIDDEN)
            .stderr(Stdio::null())
            .stdout(Stdio::piped());
        let output = match action {
            Action::Enrol(url, pin, name, key) => {
                anyhow::ensure!(
                    url.starts_with("https://")
                        && pin.starts_with("sha256/")
                        && !name.is_empty()
                        && !key.is_empty(),
                    "Enter an HTTPS address, key pin, device name and one-time key."
                );
                let mut child = cmd
                    .args([
                        "enrol",
                        "--controller",
                        &url,
                        "--pin",
                        &pin,
                        "--name",
                        &name,
                        "--setup-key-stdin",
                    ])
                    .stdin(Stdio::piped())
                    .spawn()?;
                if let Some(mut input) = child.stdin.take() {
                    writeln!(input, "{key}")?;
                }
                child.wait_with_output()?
            }
            Action::Join(id) => {
                anyhow::ensure!(
                    !id.is_empty() && id.len() <= 128,
                    "Enter a network ID or invitation."
                );
                let mut child = cmd.arg("connect").stdin(Stdio::piped()).spawn()?;
                if let Some(mut input) = child.stdin.take() {
                    writeln!(input, "{id}")?;
                }
                child.wait_with_output()?
            }
        };
        anyhow::ensure!(
            output.status.success(),
            "Check the network ID, discovery settings or invitation expiry and try again."
        );
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
    pub fn start() -> anyhow::Result<()> {
        ui::init()?;
        ui::Font::set_global_family("Segoe UI")?;
        let test = std::env::args().any(|a| a == "--self-test");
        let mut win = ui::Window::default();
        ui::Window::builder()
            .title("ZenTrust   ·   Network manager")
            .size((640, 568))
            .center(true)
            .flags(ui::WindowFlags::WINDOW | ui::WindowFlags::MINIMIZE_BOX)
            .build(&mut win)?;
        let mut title = ui::Font::default();
        let mut bold = ui::Font::default();
        ui::Font::builder()
            .family("Segoe UI")
            .size(20)
            .weight(650)
            .build(&mut title)?;
        ui::Font::builder()
            .family("Segoe UI")
            .size(15)
            .weight(600)
            .build(&mut bold)?;
        let label =
            |text: &str, x, y, w, h, font: Option<&ui::Font>| -> Result<ui::Label, ui::NwgError> {
                let mut l = ui::Label::default();
                ui::Label::builder()
                    .parent(&win)
                    .position((x, y))
                    .size((w, h))
                    .text(text)
                    .font(font)
                    .build(&mut l)?;
                Ok(l)
            };
        let input = |x, y, w, text: &str, secret: bool| -> Result<ui::TextInput, ui::NwgError> {
            let mut l = ui::TextInput::default();
            ui::TextInput::builder()
                .parent(&win)
                .position((x, y))
                .size((w, 29))
                .text(text)
                .password(secret.then_some('●'))
                .limit(512)
                .build(&mut l)?;
            Ok(l)
        };
        let mut accent = ui::Label::default();
        ui::Label::builder()
            .parent(&win)
            .position((0, 0))
            .size((640, 5))
            .text("")
            .background_color(Some([0, 139, 126]))
            .build(&mut accent)?;
        let labels = [
            label("ZenTrust", 26, 17, 224, 36, Some(&title))?,
            label(
                concat!("WINDOWS    /    ", env!("CARGO_PKG_VERSION")),
                462,
                25,
                160,
                22,
                None,
            )?,
            label("Advanced enrollment", 26, 272, 260, 28, Some(&bold))?,
            label("Controller address", 26, 306, 270, 22, None)?,
            label("Device name", 331, 306, 274, 22, None)?,
            label("Controller key pin   ·   sha256/…", 26, 367, 560, 22, None)?,
            label("One-time setup key", 26, 427, 350, 22, None)?,
            label("Join a network", 26, 165, 315, 28, Some(&bold))?,
            label("Network ID or private invitation", 26, 196, 390, 22, None)?,
            label(
                "The controller must approve your membership before network rules apply.",
                26,
                530,
                596,
                26,
                None,
            )?,
        ];
        let mut detail = ui::TextBox::default();
        ui::TextBox::builder()
            .parent(&win)
            .position((26, 60))
            .size((588, 96))
            .readonly(true)
            .flags(ui::TextBoxFlags::VISIBLE | ui::TextBoxFlags::VSCROLL)
            .text("Checking service…")
            .build(&mut detail)?;
        let url = input(26, 329, 282, "https://", false)?;
        let name = input(
            331,
            329,
            283,
            &std::env::var("COMPUTERNAME").unwrap_or_default(),
            false,
        )?;
        let pin = input(26, 390, 588, "", false)?;
        let key = input(26, 450, 387, "", true)?;
        let id = input(26, 220, 387, "", false)?;
        let mut enrol = ui::Button::default();
        let mut join = ui::Button::default();
        ui::Button::builder()
            .parent(&win)
            .position((426, 448))
            .size((188, 33))
            .text("Enroll device")
            .build(&mut enrol)?;
        ui::Button::builder()
            .parent(&win)
            .position((426, 218))
            .size((188, 33))
            .text("Request access")
            .build(&mut join)?;
        let message = label("", 26, 490, 590, 39, None)?;
        let account = label("", 26, 310, 588, 45, None)?;
        let mut timer = ui::AnimationTimer::default();
        ui::AnimationTimer::builder()
            .parent(&win)
            .interval(Duration::from_millis(300))
            .active(true)
            .build(&mut timer)?;
        let (tx, rx) = mpsc::channel::<String>();
        let (result, done) = mpsc::channel::<String>();
        let busy = std::cell::Cell::new(false);
        let update = move |ready: bool,
                           detail: &ui::TextBox,
                           url: &ui::TextInput,
                           name: &ui::TextInput,
                           pin: &ui::TextInput,
                           key: &ui::TextInput,
                           id: &ui::TextInput,
                           enrol: &ui::Button,
                           join: &ui::Button| {
            let enrolled = Path::new(ENROLMENT).exists();
            for l in &labels[2..7] {
                l.set_visible(!enrolled);
            }
            for field in [url, name, pin, key] {
                field.set_visible(!enrolled);
                field.set_enabled(ready && !enrolled);
            }
            enrol.set_visible(!enrolled);
            account.set_visible(enrolled);
            if enrolled {
                detail.set_size(588, 245);
                labels[7].set_position(26, 365);
                labels[8].set_position(26, 396);
                id.set_position(26, 420);
                join.set_position(426, 418);
                if let Ok(saved) =
                    zt_node::control::Enrolment::load(Path::new(r"C:\ProgramData\ZenTrust"))
                {
                    account.set_text(&format!("Managed by {}\r\nSoftware inventory syncs hourly. Policy changes arrive automatically.",saved.controller));
                }
            }
            enrol.set_enabled(ready && !enrolled);
            enrol.set_text(if enrolled {
                "Enrolled"
            } else {
                "Enroll device"
            });
            id.set_enabled(ready);
            join.set_enabled(ready);
        };
        // Controls stay on their owning UI thread.
        update(true, &detail, &url, &name, &pin, &key, &id, &enrol, &join);
        if test {
            return Ok(());
        }
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            loop {
                let status = rt.block_on(async {
                    tokio::time::timeout(
                        Duration::from_secs(3),
                        zt_node::ipc::request(
                            Path::new(zt_node::ipc::default_path()),
                            &Request::Status,
                        ),
                    )
                    .await
                });
                let text = if let Ok(Ok(Reply::Status(s))) = status {
                    let mut lines = zt_node::tray::summarize(Ok(&s)).lines;
                    lines.push(format!("\r\nNETWORKS    /    {}", s.networks.len()));
                    for (id, name) in &s.networks {
                        let ip = s
                            .adapters
                            .get(id)
                            .map(|(a, _)| format!("    ·    {a}"))
                            .unwrap_or_default();
                        lines.push(format!("{name}    ·    {id}{ip}"));
                    }
                    if s.networks.is_empty() {
                        lines.push("No approved memberships yet.".into());
                    }
                    if let Some(addr) = s.relay_selected {
                        lines.push(format!("Relay    ·    {addr}"));
                    }
                    lines.push(format!("\r\nPEER CONNECTIONS    /    {}", s.peers.len()));
                    if s.peers.is_empty() {
                        lines.push("No permitted peers are connected.".into());
                    }
                    for p in &s.peers {
                        lines.push(format!(
                            "{}    ·    {}    ·    {}",
                            p.name, p.overlay_ip, p.path
                        ));
                    }
                    lines.join("\r\n")
                } else if Path::new(ENROLMENT).exists() {
                    "Waiting for the ZenTrust service…".into()
                } else {
                    "Set up this device\r\nPaste your network ID or invitation. ZenTrust will find and verify your controller.".into()
                };
                if tx.send(text).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(4));
            }
        });
        win.set_visible(true);
        let handler = ui::full_bind_event_handler(&win.handle, move |evt, _, handle| {
            use ui::Event::*;
            match evt {
                OnWindowClose => ui::stop_thread_dispatch(),
                OnTimerTick if handle == timer.handle => {
                    if let Ok(text) = rx.try_recv()
                        && text != detail.text()
                    {
                        detail.set_text(&text);
                    }
                    if let Ok(text) = done.try_recv() {
                        busy.set(false);
                        message.set_text(&text);
                        update(true, &detail, &url, &name, &pin, &key, &id, &enrol, &join);
                    }
                }
                OnButtonClick if !busy.get() => {
                    let action = if handle == enrol.handle {
                        let a = Action::Enrol(
                            url.text().trim().into(),
                            pin.text().trim().into(),
                            name.text().trim().into(),
                            key.text().trim().into(),
                        );
                        key.set_text("");
                        a
                    } else if handle == join.handle {
                        {
                            let value = id.text().trim().to_owned();
                            id.set_text("");
                            Action::Join(value)
                        }
                    } else {
                        return;
                    };
                    busy.set(true);
                    update(false, &detail, &url, &name, &pin, &key, &id, &enrol, &join);
                    message.set_text("Contacting the controller…");
                    let send = result.clone();
                    std::thread::spawn(move || {
                        let _ = send.send(run(action).unwrap_or_else(|e| e.to_string()));
                    });
                }
                _ => {}
            }
        });
        ui::dispatch_thread_events();
        ui::unbind_event_handler(&handler);
        Ok(())
    }
}
