//! Running as a Windows service.
//!
//! The service control manager starts `zt-node.exe up --windows-service`.
//! [`run`] hands the process to the dispatcher, which calls back on a new
//! thread; there the body runs until it returns or the manager asks it to
//! stop (service stop, or system shutdown), which fires the [`Stop`]
//! signal. Exit status is reported back so failures show in the Services
//! console and the event log.

use std::ffi::OsString;
use std::sync::Mutex;
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// Resolves when the service manager asks the service to stop.
pub type Stop = tokio::sync::oneshot::Receiver<()>;

/// What the service runs. Returns an error message on failure.
pub type Body = Box<dyn FnOnce(Stop) -> Result<(), String> + Send>;

static SERVICE: Mutex<Option<(&'static str, Body)>> = Mutex::new(None);

/// Errors from the service manager.
#[derive(Debug, thiserror::Error)]
#[error("Windows service: {0}")]
pub struct Error(#[from] windows_service::Error);

/// Runs `body` as the service `name`. Blocks until the service stops. Fails
/// when the process was not started by the service control manager.
pub fn run(name: &'static str, body: Body) -> Result<(), Error> {
    *SERVICE.lock().unwrap_or_else(|p| p.into_inner()) = Some((name, body));
    service_dispatcher::start(name, ffi_service_main)?;
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let Some((name, body)) = SERVICE.lock().unwrap_or_else(|p| p.into_inner()).take() else {
        return;
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = Mutex::new(Some(tx));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(name, handler) else {
        return;
    };
    let report = |state, accept, code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: code,
            checkpoint: 0,
            wait_hint: Duration::from_secs(15),
            process_id: None,
        });
    };
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
    );
    let code = match body(rx) {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    report(ServiceState::Stopped, ServiceControlAccept::empty(), code);
}
