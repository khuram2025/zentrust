//! Fixed operations only. Never interpret an SSH command with a shell.
use std::{
    env, fs,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let mut op = args.join(" ");
    // sshd invokes the login shell with -c. Reject any other shell syntax.
    if let [flag, cmd] = args.as_slice() {
        if flag == "-c" {
            op = cmd.strip_prefix("zt ").unwrap_or(cmd).to_owned();
        }
    }
    if op.is_empty() || op == "status" {
        println!("ZenTrust Appliance  |  System status");
        return match fs::read_to_string("/run/zt-health/status") {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("No system report. Check zentrust-health.timer.");
                ExitCode::FAILURE
            }
        };
    }
    let mut command = match op.as_str() {
        "network show" => {
            let mut cmd = Command::new("/usr/sbin/ip");
            cmd.args(["-brief", "address", "show"]);
            cmd
        }
        "setup" | "backup verify" | "backup create" | "update fetch" | "update plan"
        | "update apply" | "update rollback" | "audit verify" | "network stage"
        | "network confirm" | "inventory" | "health" => {
            let mut cmd = Command::new("/usr/bin/python3");
            cmd.args([
                "-I",
                "/usr/share/zentrust/appliance/managed/operations.py",
                &op,
            ]);
            cmd
        }
        _ => {
            eprintln!(
                "ZenTrust Appliance\n  status · network show\nMaintenance only\n  setup · health · inventory · audit verify\n  backup create|verify · update fetch|plan|apply|rollback · network stage|confirm"
            );
            return ExitCode::from(2);
        }
    };
    match command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C.UTF-8")
        .status()
    {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
