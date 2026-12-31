//! Spegnimento di Windows e regole su chi può annullarlo.

use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_NOT_ALL_ASSIGNED, ERROR_NO_SHUTDOWN_IN_PROGRESS, ERROR_SHUTDOWN_IN_PROGRESS,
    ERROR_SHUTDOWN_IS_SCHEDULED, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    SE_SHUTDOWN_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Shutdown::{
    AbortSystemShutdownW, InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED,
    SHTDN_REASON_MAJOR_OTHER, SHTDN_REASON_MINOR_OTHER,
};

use crate::log::Log;
use crate::win::{check, last_error, wide, Code, Token};

/// Chi esegue davvero (o per finta) lo spegnimento.
pub trait Power: Send {
    fn start(&mut self, delay: u32) -> Result<(), Code>;
    fn abort(&mut self) -> Result<(), Code>;
    /// Controlla in anticipo che lo spegnimento sia permesso.
    fn ready(&mut self) -> Result<(), Code> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Non c'è uno spegnimento annullabile.
    Nothing,
    Failed(Code),
}

/// Ricorda lo spegnimento avviato da Slidoff, l'unico che può annullare.
pub struct Controller {
    power: Box<dyn Power>,
    delay: u32,
    deadline: Option<Instant>,
}

impl Controller {
    pub fn new(power: Box<dyn Power>, delay: u32) -> Self {
        Self {
            power,
            delay,
            deadline: None,
        }
    }

    fn waiting(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|deadline| now < deadline)
    }

    pub fn off(&mut self, now: Instant) -> Outcome {
        // Si chiede sempre a Windows, anche se risulta un'attesa in corso:
        // potrebbe essere stata annullata dal PC con `shutdown /a`.
        match self.power.start(self.delay) {
            Ok(()) => {
                self.deadline = Some(now + Duration::from_secs(self.delay.into()));
                Outcome::Done
            }
            Err(ERROR_SHUTDOWN_IN_PROGRESS) => Outcome::Done,
            Err(ERROR_SHUTDOWN_IS_SCHEDULED) if self.waiting(now) => Outcome::Done,
            // Uno spegnimento programmato da altri può essere tra ore:
            // rispondere "ok" sarebbe falso.
            Err(code) => Outcome::Failed(code),
        }
    }

    pub fn cancel(&mut self, now: Instant) -> Outcome {
        if !self.waiting(now) {
            return Outcome::Nothing;
        }
        match self.power.abort() {
            Ok(()) => {
                self.deadline = None;
                Outcome::Done
            }
            Err(ERROR_NO_SHUTDOWN_IN_PROGRESS) => {
                self.deadline = None;
                Outcome::Nothing
            }
            Err(ERROR_SHUTDOWN_IN_PROGRESS) => Outcome::Nothing,
            Err(code) => Outcome::Failed(code),
        }
    }
}

/// Spegnimento reale. Viene creato solo dal servizio installato.
pub struct WindowsPower {
    pub force: bool,
}

impl Power for WindowsPower {
    fn start(&mut self, delay: u32) -> Result<(), Code> {
        enable_shutdown_privilege()?;
        let message = wide("Slidoff: spegnimento richiesto dall'iPhone.");
        // SAFETY: nome nullo indica il computer locale; `message` è terminato
        // da zero e resta vivo per tutta la chiamata.
        check(unsafe {
            InitiateSystemShutdownExW(
                null(),
                message.as_ptr(),
                delay,
                self.force.into(),
                0,
                SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED,
            )
        })
    }

    fn abort(&mut self) -> Result<(), Code> {
        enable_shutdown_privilege()?;
        // SAFETY: nome nullo indica il computer locale.
        check(unsafe { AbortSystemShutdownW(null()) })
    }

    fn ready(&mut self) -> Result<(), Code> {
        enable_shutdown_privilege()
    }
}

fn enable_shutdown_privilege() -> Result<(), Code> {
    let token = Token::open(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Attributes: SE_PRIVILEGE_ENABLED,
            ..Default::default()
        }],
    };
    // SAFETY: il nome è una costante terminata da zero; il LUID è un output
    // e la struttura contiene un solo privilegio, come dichiarato.
    unsafe {
        check(LookupPrivilegeValueW(
            null(),
            SE_SHUTDOWN_NAME,
            &mut privileges.Privileges[0].Luid,
        ))?;
        check(AdjustTokenPrivileges(
            token.0,
            0,
            &privileges,
            0,
            null_mut(),
            null_mut(),
        ))?;
    }
    // La chiamata può riuscire senza assegnare il privilegio.
    match last_error() {
        ERROR_SUCCESS => Ok(()),
        ERROR_NOT_ALL_ASSIGNED => Err(ERROR_NOT_ALL_ASSIGNED),
        code => Err(code),
    }
}

/// Spegnimento simulato per `run --dry-run` e per i test: non chiama Windows.
#[derive(Default)]
pub struct DryRun {
    deadline: Option<Instant>,
    log: Option<Log>,
}

impl DryRun {
    pub fn verbose() -> Self {
        Self {
            deadline: None,
            log: Some(Log::console()),
        }
    }

    fn say(&self, message: &str) {
        if let Some(log) = &self.log {
            log.line(message);
        }
    }
}

impl Power for DryRun {
    fn start(&mut self, delay: u32) -> Result<(), Code> {
        let now = Instant::now();
        if self.deadline.is_some_and(|deadline| now < deadline) {
            return Err(ERROR_SHUTDOWN_IS_SCHEDULED);
        }
        self.deadline = Some(now + Duration::from_secs(delay.into()));
        self.say("[DRY-RUN] Il PC si spegnerebbe ora. Non succede nulla.");
        Ok(())
    }

    fn abort(&mut self) -> Result<(), Code> {
        match self.deadline.take() {
            Some(deadline) if Instant::now() < deadline => {
                self.say("[DRY-RUN] Spegnimento simulato annullato.");
                Ok(())
            }
            _ => Err(ERROR_NO_SHUTDOWN_IN_PROGRESS),
        }
    }
}
