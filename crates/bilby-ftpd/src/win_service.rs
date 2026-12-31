//! Native Windows Service Control Manager (SCM) integration for `bilby-ftpd`.
//!
//! Avoids `windows_service::define_windows_service!` because that macro expands to an `unsafe`
//! block calling `parse_service_arguments`, which violates `#![forbid(unsafe_code)]`.
//! Instead, `ffi_service_main` matches `extern "system" fn(u32, *mut *mut u16)` directly without
//! dereferencing the raw SCM argv pointers; configuration comes from CLI `--config` parsed in
//! `main()` and stored in `SERVICE_CONFIG_PATH`.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

pub const SERVICE_NAME: &str = "BilbyFtpd";
pub const DEFAULT_CONFIG_PATH: &str = r"C:\ProgramData\bilby-ftpd\config\bilby-ftpd.toml";

static SERVICE_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Start the Windows Service control dispatcher and block until the service stops.
pub fn dispatch(config_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let _ = SERVICE_CONFIG_PATH.set(config_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

extern "system" fn ffi_service_main(_num_service_arguments: u32, _service_arguments: *mut *mut u16) {
    if let Err(err) = run_service() {
        eprintln!("bilby-ftpd Windows service failed: {err}");
    }
}

fn service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

fn run_service() -> windows_service::Result<()> {
    // 1. Register SCM control handler and create shutdown channel.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

    // 2. Report StartPending while constructing the Tokio runtime.
    status_handle.set_service_status(service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::NO_ERROR,
        1,
        Duration::from_secs(10),
    ))?;

    let config_path = SERVICE_CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));

    let rt = match crate::build_runtime() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("bilby-ftpd failed to build Tokio runtime: {err}");
            let _ = status_handle.set_service_status(service_status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
                0,
                Duration::default(),
            ));
            return Ok(());
        }
    };

    // 3. Report Running and accept Stop / Shutdown signals.
    status_handle.set_service_status(service_status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::NO_ERROR,
        0,
        Duration::default(),
    ))?;

    let run_result = rt.block_on(crate::run_server(config_path, shutdown_rx));

    // 4. Report StopPending, then Stopped with ServiceSpecific(1) on error.
    let _ = status_handle.set_service_status(service_status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::NO_ERROR,
        1,
        Duration::from_secs(5),
    ));

    let exit_code = match run_result {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(err) => {
            eprintln!("bilby-ftpd service runtime error: {err}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    status_handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
        Duration::default(),
    ))
}
