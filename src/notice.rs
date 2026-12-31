//! Avviso sul PC con il pulsante per annullare lo spegnimento.
//!
//! L'avviso di Windows per gli spegnimenti programmati non accetta pulsanti e un
//! servizio non può mostrare finestre. Un piccolo processo nella sessione
//! dell'utente (`slidoff notify`) aspetta quindi un segnale dal servizio, mostra
//! la notifica e, se si preme Annulla, risponde con un altro segnale.
//!
//! Il conto alla rovescia è del servizio solo se l'avviso conferma di essere
//! visibile. Altrimenti lo fa Windows, che avvisa a modo suo.

use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use windows::core::{Interface, HSTRING};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastActivatedEventArgs, ToastNotification, ToastNotificationManager,
    ToastNotificationMode, ToastNotifier,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, ERROR_SHUTDOWN_IS_SCHEDULED, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, HKEY_CLASSES_ROOT, KEY_READ,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, ResetEvent, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    SYNCHRONIZATION_SYNCHRONIZE,
};
use windows_sys::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_ACCEPTS_NOTIFICATIONS};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, IDCANCEL, MB_ICONWARNING, MB_OKCANCEL,
    MB_SETFOREGROUND, MB_TOPMOST, WM_CLOSE,
};

use crate::log::Log;
use crate::power::Power;
use crate::win::{check, last_error, wide, Code};

/// Prefisso dei segnali del servizio, visibili da tutte le sessioni.
pub const SERVICE_SCOPE: &str = r"Global\Slidoff";
/// Identità con cui Windows mostra le notifiche.
pub const APP_ID: &str = "Slidoff";
/// Un solo avviso per sessione.
const SINGLE: &str = r"Local\Slidoff-avviso";
/// Quanto il servizio aspetta che l'avviso compaia. L'iPhone aspetta 3 secondi.
const SHOW_LIMIT: Duration = Duration::from_millis(1200);

// ---------------------------------------------------------------- segnali

struct Event(HANDLE);

// SAFETY: gli handle di Windows si possono usare da qualsiasi thread.
unsafe impl Send for Event {}
// SAFETY: come sopra; le funzioni sugli eventi sono atomiche.
unsafe impl Sync for Event {}

impl Event {
    /// Crea il segnale, spento. `user` è il permesso dato a chi usa il PC;
    /// servizio e amministratori hanno il controllo completo.
    fn create(name: &str, manual: bool, user: u32) -> Result<Self, Code> {
        let sddl = wide(&format!(
            "D:(A;;GA;;;SY)(A;;GA;;;LS)(A;;GA;;;BA)(A;;{user:#x};;;IU)"
        ));
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        // SAFETY: testi terminati da zero; il descrittore è allocato da
        // Windows, resta valido durante CreateEventW e viene liberato una volta.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut attributes.lpSecurityDescriptor,
                null_mut(),
            ))?;
            let handle = CreateEventW(&attributes, manual.into(), 0, wide(name).as_ptr());
            let error = last_error();
            LocalFree(attributes.lpSecurityDescriptor);
            if handle.is_null() {
                return Err(error);
            }
            let event = Self(handle);
            if error == ERROR_ALREADY_EXISTS {
                // Tenuto vivo dall'avviso durante un riavvio del servizio.
                event.reset();
            }
            Ok(event)
        }
    }

    fn open(name: &str, access: u32) -> Option<Self> {
        // SAFETY: `name` è terminato da zero.
        let handle = unsafe { OpenEventW(access, 0, wide(name).as_ptr()) };
        (!handle.is_null()).then_some(Self(handle))
    }

    fn set(&self) {
        // SAFETY: handle valido finché esiste `self`.
        unsafe { SetEvent(self.0) };
    }

    fn reset(&self) {
        // SAFETY: come sopra.
        unsafe { ResetEvent(self.0) };
    }

    fn wait(&self, limit: Option<Duration>) -> bool {
        let limit = limit.map_or(INFINITE, |limit| limit.as_millis() as u32);
        // SAFETY: come sopra.
        unsafe { WaitForSingleObject(self.0, limit) == WAIT_OBJECT_0 }
    }

    fn is_set(&self) -> bool {
        self.wait(Some(Duration::ZERO))
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: handle posseduto e chiuso una sola volta.
        unsafe { CloseHandle(self.0) };
    }
}

fn names(scope: &str) -> [String; 4] {
    ["attesa", "visibile", "annulla", "esci"].map(|name| format!("{scope}-{name}"))
}

/// Segnali dal lato del servizio.
pub struct Signals {
    /// Acceso durante il conto alla rovescia.
    pending: Event,
    /// L'avviso è sullo schermo.
    shown: Event,
    /// Qualcuno ha premuto Annulla sul PC.
    cancel: Event,
    /// Chiede agli avvisi di chiudersi, prima di un aggiornamento.
    _quit: Event,
}

impl Signals {
    pub fn create(scope: &str) -> Result<Arc<Self>, Code> {
        let [pending, shown, cancel, quit] = names(scope);
        let signal = EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE;
        Ok(Arc::new(Self {
            pending: Event::create(&pending, true, SYNCHRONIZATION_SYNCHRONIZE)?,
            shown: Event::create(&shown, false, signal)?,
            cancel: Event::create(&cancel, false, signal)?,
            _quit: Event::create(&quit, true, SYNCHRONIZATION_SYNCHRONIZE)?,
        }))
    }

    /// Esegue `action` a ogni Annulla premuto sul PC.
    pub fn on_cancel(self: &Arc<Self>, action: impl Fn() + Send + 'static) {
        let signals = self.clone();
        let _ = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                while signals.cancel.wait(None) {
                    action();
                }
            });
    }
}

// ----------------------------------------------------- conto alla rovescia

#[derive(Default)]
struct Countdown {
    /// Numero dello spegnimento in attesa, zero se non ce n'è.
    active: u64,
    last: u64,
}

/// Spegnimento con l'avviso sul PC, sopra quello reale o simulato.
pub struct WithNotice<P> {
    power: Arc<Mutex<P>>,
    signals: Arc<Signals>,
    countdown: Arc<(Mutex<Countdown>, Condvar)>,
    log: Arc<Log>,
}

impl<P: Power + 'static> WithNotice<P> {
    pub fn new(power: P, signals: Arc<Signals>, log: Log) -> Self {
        Self {
            power: Arc::new(Mutex::new(power)),
            signals,
            countdown: Arc::default(),
            log: Arc::new(log),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<P: Power + 'static> Power for WithNotice<P> {
    fn start(&mut self, delay: u32) -> Result<(), Code> {
        let deadline = Instant::now() + Duration::from_secs(delay.into());
        if lock(&self.countdown.0).active != 0 {
            return Err(ERROR_SHUTDOWN_IS_SCHEDULED);
        }
        lock(&self.power).ready()?;
        // Un Annulla premuto prima di adesso non riguarda questo spegnimento.
        self.signals.cancel.reset();
        self.signals.shown.reset();
        self.signals.pending.set();
        if !self.signals.shown.wait(Some(SHOW_LIMIT)) {
            self.signals.pending.reset();
            self.log
                .line("Avviso con Annulla non disponibile: avvisa Windows");
            return lock(&self.power).start(delay);
        }

        let number = {
            let mut countdown = lock(&self.countdown.0);
            countdown.last += 1;
            countdown.active = countdown.last;
            countdown.last
        };
        let (power, signals) = (self.power.clone(), self.signals.clone());
        let (countdown, log) = (self.countdown.clone(), self.log.clone());
        let started = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut state = lock(&countdown.0);
                while state.active == number {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        state.active = 0;
                        signals.pending.reset();
                        if let Err(code) = lock(&power).start(0) {
                            log.line(&format!("Errore {code} di Windows allo spegnimento"));
                        }
                        return;
                    }
                    state = countdown
                        .1
                        .wait_timeout(state, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            });
        if started.is_err() {
            lock(&self.countdown.0).active = 0;
            self.signals.pending.reset();
            return lock(&self.power).start(delay);
        }
        Ok(())
    }

    fn abort(&mut self) -> Result<(), Code> {
        let mut countdown = lock(&self.countdown.0);
        if countdown.active != 0 {
            countdown.active = 0;
            self.signals.pending.reset();
            self.countdown.1.notify_all();
            return Ok(());
        }
        drop(countdown);
        lock(&self.power).abort()
    }
}

// -------------------------------------------------- processo dell'avviso

/// Vero se l'avviso è attivo nella sessione corrente.
pub fn running() -> bool {
    // SAFETY: nome terminato da zero; l'handle ottenuto viene chiuso.
    unsafe {
        let handle = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, wide(SINGLE).as_ptr());
        !handle.is_null() && CloseHandle(handle) != 0
    }
}

/// Chiude gli avvisi di tutte le sessioni, così il programma si può sostituire.
pub fn quit_all() {
    if let Some(quit) = Event::open(&names(SERVICE_SCOPE)[3], EVENT_MODIFY_STATE) {
        quit.set();
        let limit = Instant::now() + Duration::from_secs(3);
        while running() && Instant::now() < limit {
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Corpo di `slidoff notify`: aspetta gli spegnimenti, senza consumare CPU.
pub fn run(scope: &str, delay: u32) -> Result<(), String> {
    if scope == SERVICE_SCOPE {
        // SAFETY: nome terminato da zero. L'handle resta aperto di proposito
        // fino alla fine del processo.
        let mutex = unsafe { CreateMutexW(null_mut(), 0, wide(SINGLE).as_ptr()) };
        if mutex.is_null() || last_error() == ERROR_ALREADY_EXISTS {
            return Ok(());
        }
    }
    let [pending, shown, cancel, quit] = names(scope);
    let open = |name: &str, access| loop {
        // Il servizio può partire dopo l'accesso dell'utente.
        if let Some(event) = Event::open(name, access) {
            return event;
        }
        thread::sleep(Duration::from_secs(2));
    };
    let pending = open(&pending, SYNCHRONIZATION_SYNCHRONIZE);
    let shown = open(&shown, EVENT_MODIFY_STATE);
    let cancel = Arc::new(open(&cancel, EVENT_MODIFY_STATE));
    let quit = open(&quit, SYNCHRONIZATION_SYNCHRONIZE);

    loop {
        let handles = [quit.0, pending.0];
        // SAFETY: due handle validi per tutta l'attesa.
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
            1 => {}
            _ => return Ok(()),
        }
        let notice = Notice::show(delay, &cancel);
        shown.set();
        while pending.is_set() && !quit.is_set() {
            thread::sleep(Duration::from_millis(100));
        }
        notice.hide();
    }
}

/// Ciò che è sullo schermo: la notifica o, se Windows la nasconderebbe (Non
/// disturbare, giochi a schermo intero, notifiche disattivate), una finestra.
enum Notice {
    Toast(ToastNotifier, ToastNotification),
    Window,
}

const WINDOW_TITLE: &str = "Slidoff: il PC si sta spegnendo";

impl Notice {
    fn show(delay: u32, cancel: &Arc<Event>) -> Self {
        if let Ok((notifier, toast)) = show_toast(delay, cancel) {
            return Self::Toast(notifier, toast);
        }
        let cancel = cancel.clone();
        thread::spawn(move || {
            let text = wide(&format!(
                "Spegnimento richiesto dall'iPhone, tra {delay} secondi.\n\n\
                 Premi Annulla per lasciare il PC acceso."
            ));
            // SAFETY: testi terminati da zero, vivi fino alla chiusura.
            let answer = unsafe {
                MessageBoxW(
                    null_mut(),
                    text.as_ptr(),
                    wide(WINDOW_TITLE).as_ptr(),
                    MB_OKCANCEL | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND,
                )
            };
            if answer == IDCANCEL {
                cancel.set();
            }
        });
        Self::Window
    }

    fn hide(self) {
        match self {
            Self::Toast(notifier, toast) => {
                let _ = notifier.Hide(&toast);
            }
            // Chiuderla equivale ad Annulla, che a conto finito non ha effetto.
            // SAFETY: titolo terminato da zero; un handle nullo non viene usato.
            Self::Window => unsafe {
                let window = FindWindowW(null_mut(), wide(WINDOW_TITLE).as_ptr());
                if !window.is_null() {
                    PostMessageW(window, WM_CLOSE, 0, 0);
                }
            },
        }
    }
}

fn show_toast(
    delay: u32,
    cancel: &Arc<Event>,
) -> windows::core::Result<(ToastNotifier, ToastNotification)> {
    let hidden = || windows::core::Error::empty();
    let mut state = 0;
    // SAFETY: `state` è un output.
    let result = unsafe { SHQueryUserNotificationState(&mut state) };
    if result != 0 || state != QUNS_ACCEPTS_NOTIFICATIONS {
        return Err(hidden());
    }
    if !registered() {
        return Err(hidden());
    }
    // Disponibile da Windows 11 22H2: dove manca si prosegue.
    if let Ok(mode) = ToastNotificationManager::GetDefault().and_then(|m| m.NotificationMode()) {
        if mode != ToastNotificationMode::Unrestricted {
            return Err(hidden());
        }
    }
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?;
    if notifier
        .Setting()
        .is_ok_and(|s| s != NotificationSetting::Enabled)
    {
        return Err(hidden());
    }

    let document = XmlDocument::new()?;
    document.LoadXml(&HSTRING::from(toast_xml(delay)))?;
    let toast = ToastNotification::CreateToastNotification(&document)?;
    let cancel = cancel.clone();
    toast.Activated(&TypedEventHandler::new(
        move |_, arguments: windows::core::Ref<windows::core::IInspectable>| {
            // Solo il pulsante annulla: un tocco sul testo non basta.
            let arguments: ToastActivatedEventArgs = arguments.ok()?.cast()?;
            if arguments.Arguments()? == "annulla" {
                cancel.set();
            }
            Ok(())
        },
    ))?;
    notifier.Show(&toast)?;
    Ok((notifier, toast))
}

/// Vero se l'installazione ha registrato l'identità. Senza, Windows accetta la
/// notifica ma non la mostra, e non segnala alcun errore.
fn registered() -> bool {
    let key = wide(&format!(r"AppUserModelId\{APP_ID}"));
    let mut handle = null_mut();
    // SAFETY: `key` è terminato da zero; l'handle, se aperto, viene chiuso.
    unsafe {
        RegOpenKeyExW(HKEY_CLASSES_ROOT, key.as_ptr(), 0, KEY_READ, &mut handle) == 0
            && RegCloseKey(handle) == 0
    }
}

/// `reminder` tiene la notifica sullo schermo finché non serve più.
fn toast_xml(delay: u32) -> String {
    format!(
        "<toast scenario='reminder' launch='testo'><visual><binding template='ToastGeneric'>\
         <text>Il PC si spegne tra {delay} secondi</text>\
         <text>Richiesto dall'iPhone. I programmi aperti verranno chiusi.</text>\
         </binding></visual><actions>\
         <action content='Annulla spegnimento' arguments='annulla'/>\
         </actions></toast>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::power::{Controller, Outcome};

    /// Annota le chiamate invece di spegnere.
    struct Fake(Arc<Mutex<Vec<String>>>);

    impl Power for Fake {
        fn start(&mut self, delay: u32) -> Result<(), Code> {
            lock(&self.0).push(format!("start {delay}"));
            Ok(())
        }
        fn abort(&mut self) -> Result<(), Code> {
            lock(&self.0).push("abort".into());
            Ok(())
        }
    }

    type Calls = Arc<Mutex<Vec<String>>>;

    /// `visible`: un finto avviso conferma di essere sullo schermo.
    fn setup(name: &str, delay: u32, visible: bool) -> (Controller, Arc<Signals>, Calls) {
        let scope = format!(r"Local\Slidoff-test-{}-{name}", std::process::id());
        let signals = Signals::create(&scope).unwrap();
        if visible {
            let signals = signals.clone();
            thread::spawn(move || {
                signals.pending.wait(None);
                signals.shown.set();
            });
        }
        let calls = Calls::default();
        let power = WithNotice::new(Fake(calls.clone()), signals.clone(), Log::nothing());
        (Controller::new(Box::new(power), delay), signals, calls)
    }

    #[test]
    fn windows_warns_when_the_notice_is_missing() {
        let (mut controller, signals, calls) = setup("assente", 9, false);
        assert_eq!(controller.off(Instant::now()), Outcome::Done);
        assert_eq!(*lock(&calls), ["start 9"]);
        assert!(!signals.pending.is_set());
        assert_eq!(controller.cancel(Instant::now()), Outcome::Done);
        assert_eq!(*lock(&calls), ["start 9", "abort"]);
    }

    #[test]
    fn shuts_down_when_nobody_cancels() {
        let (mut controller, signals, calls) = setup("fine", 1, true);
        assert_eq!(controller.off(Instant::now()), Outcome::Done);
        assert!(lock(&calls).is_empty() && signals.pending.is_set());
        thread::sleep(Duration::from_millis(1400));
        assert_eq!(*lock(&calls), ["start 0"]);
        assert!(!signals.pending.is_set());
    }

    #[test]
    fn cancelled_countdown_never_shuts_down() {
        let (mut controller, signals, calls) = setup("annulla", 1, true);
        assert_eq!(controller.off(Instant::now()), Outcome::Done);
        // Un secondo comando non raddoppia il conto alla rovescia.
        assert_eq!(controller.off(Instant::now()), Outcome::Done);
        assert_eq!(controller.cancel(Instant::now()), Outcome::Done);
        assert!(!signals.pending.is_set());
        assert_eq!(controller.cancel(Instant::now()), Outcome::Nothing);
        thread::sleep(Duration::from_millis(1400));
        assert!(lock(&calls).is_empty());
    }

    #[test]
    fn button_on_the_pc_reaches_the_service() {
        let (controller, signals, calls) = setup("pulsante", 1, true);
        let controller = Arc::new(Mutex::new(controller));
        // Premuto quando non c'è nulla da annullare: non deve avere effetti dopo.
        signals.cancel.set();
        assert_eq!(lock(&controller).off(Instant::now()), Outcome::Done);
        let shared = controller.clone();
        signals.on_cancel(move || {
            lock(&shared).cancel(Instant::now());
        });
        thread::sleep(Duration::from_millis(200));
        assert!(signals.pending.is_set());
        signals.cancel.set();
        thread::sleep(Duration::from_millis(1300));
        assert!(!signals.pending.is_set() && lock(&calls).is_empty());
    }
}
