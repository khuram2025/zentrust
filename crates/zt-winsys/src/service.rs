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
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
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

/// How long a stop may take: the client finishes a change to routes, DNS
/// or protections that is under way (up to a minute) before it exits, so
/// whoever waits for the stop should not take it for a hung service.
const STOP_WAIT: Duration = Duration::from_secs(90);

fn report(
    status: ServiceStatusHandle,
    state: ServiceState,
    accept: ServiceControlAccept,
    code: ServiceExitCode,
) {
    let _ = status.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: code,
        checkpoint: u32::from(state == ServiceState::StopPending),
        wait_hint: if state == ServiceState::StopPending {
            STOP_WAIT
        } else {
            Duration::from_secs(15)
        },
        process_id: None,
    });
}

fn service_main(_args: Vec<OsString>) {
    let Some((name, body)) = SERVICE.lock().unwrap_or_else(|p| p.into_inner()).take() else {
        return;
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let tx = Mutex::new(Some(tx));
    // the handler reports the stop as pending; it is registered before
    // the handle exists, so the handle is handed over once it does
    let handle = std::sync::Arc::new(Mutex::new(None));
    let handle_in_handler = handle.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
                // before the signal, so it can never follow "stopped"
                if let Some(h) = *handle_in_handler.lock().unwrap_or_else(|p| p.into_inner()) {
                    report(
                        h,
                        ServiceState::StopPending,
                        ServiceControlAccept::empty(),
                        ServiceExitCode::Win32(0),
                    );
                }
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
    *handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(status);
    let report = |state, accept, code| report(status, state, accept, code);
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
