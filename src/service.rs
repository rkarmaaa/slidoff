//! Integrazione con il Service Control Manager.

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Arc;

use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_DATA, ERROR_OPEN_FAILED, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::config::Config;
use crate::log::Log;
use crate::mdns;
use crate::notice::{Signals, WithNotice, SERVICE_SCOPE};
use crate::power::{Power, WindowsPower};
use crate::server::{listen, serve, App};
use crate::win::{self, check, wide, Code};

pub const NAME: &str = "Slidoff";

pub fn data_folder() -> Result<PathBuf, Code> {
    Ok(win::program_data()?.join(NAME))
}

pub fn config_path() -> Result<PathBuf, Code> {
    Ok(data_folder()?.join("slidoff.conf"))
}

pub fn log_path() -> Result<PathBuf, Code> {
    Ok(data_folder()?.join("slidoff.log"))
}

/// Handle con cui il servizio comunica il proprio stato a Windows.
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// Consegna il thread al Service Control Manager. Ritorna quando il servizio
/// si ferma, oppure subito se il programma è stato avviato a mano.
pub fn run() -> Result<(), Code> {
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: la tabella termina con una voce nulla e, come `name`, vive
    // fino al ritorno della funzione.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
}

fn report(state: u32, exit_code: Code) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwWaitHint: if state == SERVICE_START_PENDING {
            5000
        } else {
            0
        },
        ..Default::default()
    };
    // SAFETY: l'handle arriva da RegisterServiceCtrlHandlerExW e non va chiuso.
    unsafe { SetServiceStatus(STATUS.load(Ordering::Acquire), &status) };
}

fn log() -> Log {
    log_path().map_or_else(|_| Log::nothing(), Log::file)
}

/// Chiamata da Windows quando il servizio deve fermarsi.
unsafe extern "system" fn control(
    code: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            log().line("Servizio arrestato");
            // Dopo questo stato il dispatcher in `run` ritorna e il processo
            // termina: non serve svegliare il thread fermo in `accept`.
            report(SERVICE_STOPPED, NO_ERROR);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// Corpo del servizio, chiamato da Windows in un thread dedicato.
unsafe extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
    let name = wide(NAME);
    // SAFETY: `name` è terminato da zero e `control` ha la firma richiesta.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, Ordering::Release);
    report(SERVICE_START_PENDING, NO_ERROR);

    match start() {
        Ok((listener, app)) => {
            report(SERVICE_RUNNING, NO_ERROR);
            serve(listener, app)
        }
        Err((message, code)) => {
            log().line(&format!("Avvio non riuscito: {message}"));
            report(SERVICE_STOPPED, code);
        }
    }
}

fn start() -> Result<(std::net::TcpListener, Arc<App>), (String, Code)> {
    let windows = |code: Code| (format!("errore {code} di Windows"), code);
    let path = config_path().map_err(windows)?;
    let text = std::fs::read_to_string(path).map_err(|e| {
        let code = e.raw_os_error().map_or(ERROR_INVALID_DATA, |c| c as Code);
        (
            format!("configurazione non leggibile (errore {code})"),
            code,
        )
    })?;
    let config = Config::parse(&text).map_err(|e| {
        (
            format!("configurazione non valida, {e}"),
            ERROR_INVALID_DATA,
        )
    })?;
    let listener = listen(config.port).map_err(|e| {
        let code = e.raw_os_error().map_or(ERROR_OPEN_FAILED, |c| c as Code);
        (
            format!("porta {} non disponibile (errore {code})", config.port),
            code,
        )
    })?;
    let name = win::computer_name().map_err(windows)?;
    let power = WindowsPower {
        force: config.force,
    };
    // Senza avviso sul PC lo spegnimento deve funzionare lo stesso.
    let signals = Signals::create(SERVICE_SCOPE)
        .inspect_err(|code| log().line(&format!("Errore {code}: avviso sul PC non disponibile")))
        .ok();
    let power: Box<dyn Power> = match &signals {
        Some(signals) => Box::new(WithNotice::new(power, signals.clone(), log())),
        None => Box::new(power),
    };
    let app =
        Arc::new(App::new(&config, config.port, &name, power, log(), false).map_err(windows)?);
    if let Some(signals) = signals {
        let app = app.clone();
        signals.on_cancel(move || app.cancel_here());
    }
    mdns::start(&name);
    log().line(&format!("Servizio avviato sulla porta {}", config.port));
    Ok((listener, app))
}
