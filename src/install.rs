//! Installazione, permessi, firewall, stato e disinstallazione.

use std::ffi::c_void;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::thread::sleep;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_ALREADY_EXISTS, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SUCCESS,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, SetFileSecurityW, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::auth::to_hex;
use crate::config::Config;
use crate::mdns;
use crate::notice;
use crate::service::{config_path, data_folder, log_path, NAME};
use crate::win::{self, check, last_error, wide, Code};

type Outcome<T> = Result<T, String>;

const EXE: &str = "slidoff.exe";
/// Diverso dal nome del programma: Windows può creare da solo regole "slidoff"
/// quando si usa `run`, e non vanno confuse con questa.
const FIREWALL_RULE: &str = "name=Slidoff LAN";
/// Diritto standard DELETE, richiesto da DeleteService.
const DELETE: u32 = 0x0001_0000;

fn explain<'a>(what: &'a str) -> impl Fn(Code) -> String + 'a {
    move |code| {
        let detail = std::io::Error::from_raw_os_error(code as i32);
        format!("{what}: {detail}")
    }
}

fn explain_io<'a>(what: &'a str) -> impl Fn(std::io::Error) -> String + 'a {
    move |error| format!("{what}: {error}")
}

// ---------------------------------------------------------------- permessi

/// SID di `NT SERVICE\<nome>`: Windows lo ricava dallo SHA-1 del nome
/// maiuscolo in UTF-16. Calcolarlo evita di cercare nomi tradotti.
pub fn service_sid(name: &str) -> Result<String, Code> {
    let bytes: Vec<u8> = name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut sid = String::from("S-1-5-80");
    for part in win::sha1(&bytes)?.as_chunks::<4>().0 {
        let number = u32::from_le_bytes(*part);
        sid.push_str(&format!("-{number}"));
    }
    Ok(sid)
}

/// Descrittore di sicurezza creato da testo SDDL.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn new(sddl: &str) -> Result<Self, Code> {
        let mut pointer = null_mut();
        // SAFETY: il testo è terminato da zero; `pointer` riceve memoria
        // allocata da Windows, liberata in `drop`.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut pointer,
                null_mut(),
            )
        })?;
        Ok(Self(pointer))
    }

    fn apply(&self, path: &Path) -> Result<(), Code> {
        // SAFETY: percorso terminato da zero e descrittore valido.
        check(unsafe {
            SetFileSecurityW(
                wide(&path.to_string_lossy()).as_ptr(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                self.0,
            )
        })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: memoria allocata da Windows con LocalAlloc, liberata una volta.
        unsafe { LocalFree(self.0) };
    }
}

/// Solo SYSTEM e Administrators hanno il controllo; il servizio legge.
fn folder_sddl(sid: &str) -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;{sid})")
}

/// Il log è l'unico file che il servizio può scrivere.
fn log_sddl(sid: &str) -> String {
    format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;{sid})")
}

fn owned_by_admins(path: &Path) -> Result<bool, Code> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: `owner` punta dentro `descriptor`, che viene liberato dopo l'uso.
    unsafe {
        let code = GetNamedSecurityInfoW(
            wide(&path.to_string_lossy()).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if code != ERROR_SUCCESS {
            return Err(code);
        }
        let trusted = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(descriptor);
        Ok(trusted)
    }
}

/// Crea la cartella dei dati già protetta. In ProgramData chiunque può creare
/// cartelle: se ne esiste una preparata da un altro utente, non ci si fida.
fn secure_data_folder(folder: &Path, sid: &str) -> Outcome<()> {
    let fail = explain("Impossibile proteggere la cartella dei dati");
    let descriptor = Descriptor::new(&folder_sddl(sid)).map_err(&fail)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: percorso terminato da zero; `attributes` e `descriptor` sono vivi.
    let created =
        check(unsafe { CreateDirectoryW(wide(&folder.to_string_lossy()).as_ptr(), &attributes) });
    match created {
        Ok(()) => return Ok(()),
        Err(ERROR_ALREADY_EXISTS) => {}
        Err(code) => return Err(fail(code)),
    }
    let link = fs::symlink_metadata(folder)
        .map_err(explain_io("Cartella dei dati non leggibile"))?
        .file_attributes()
        & FILE_ATTRIBUTE_REPARSE_POINT
        != 0;
    if link || !owned_by_admins(folder).map_err(&fail)? {
        return Err(format!(
            "La cartella {} esiste già ma non è stata creata da un amministratore.\n\
             Controllarne il contenuto, eliminarla e riprovare.",
            folder.display()
        ));
    }
    descriptor.apply(folder).map_err(fail)
}

fn prepare_log(path: &Path, sid: &str) -> Outcome<()> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(explain_io("Impossibile creare il log"))?;
    Descriptor::new(&log_sddl(sid))
        .and_then(|d| d.apply(path))
        .map_err(explain("Impossibile impostare i permessi del log"))
}

// ---------------------------------------------------------- configurazione

fn new_key() -> Outcome<[u8; 32]> {
    let mut key = [0u8; 32];
    win::random(&mut key).map_err(explain("Impossibile creare la chiave"))?;
    Ok(key)
}

fn load_config(path: &Path) -> Outcome<Option<Config>> {
    match fs::read_to_string(path) {
        Ok(text) => Config::parse(&text).map(Some).map_err(|e| {
            format!(
                "La configurazione {} non è valida: {e}.\nCorreggerla e riprovare.",
                path.display()
            )
        }),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Configurazione non leggibile: {e}")),
    }
}

fn installed_config() -> Outcome<Config> {
    let path = config_path().map_err(explain("Cartella dei dati non trovata"))?;
    load_config(&path)?.ok_or_else(|| "Slidoff non è installato: eseguire slidoff install.".into())
}

/// Scrive in un file accanto e poi lo scambia: un'interruzione non lascia
/// mai una configurazione a metà. I permessi si ereditano dalla cartella.
fn save_config(path: &Path, config: &Config) -> Outcome<()> {
    let temporary = path.with_extension("conf.tmp");
    let write = || {
        let mut file = fs::File::create(&temporary)?;
        file.write_all(config.to_text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    };
    write().map_err(explain_io("Impossibile salvare la configurazione"))
}

// ---------------------------------------------------------------- servizio

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: handle aperto da questo modulo e chiuso una sola volta.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn wrap(handle: SC_HANDLE) -> Result<Handle, Code> {
    if handle.is_null() {
        Err(last_error())
    } else {
        Ok(Handle(handle))
    }
}

fn open_manager(access: u32) -> Outcome<Handle> {
    // SAFETY: nomi nulli indicano il PC locale e il database predefinito.
    wrap(unsafe { OpenSCManagerW(null(), null(), access) })
        .map_err(explain("Impossibile aprire l'elenco dei servizi"))
}

fn open_service(manager: &Handle, access: u32) -> Outcome<Option<Handle>> {
    // SAFETY: handle valido e nome terminato da zero.
    match wrap(unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), access) }) {
        Ok(handle) => Ok(Some(handle)),
        Err(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(code) => Err(explain("Impossibile aprire il servizio")(code)),
    }
}

fn query(service: &Handle) -> Outcome<SERVICE_STATUS> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `status` è un output della dimensione attesa.
    check(unsafe { QueryServiceStatus(service.0, &mut status) })
        .map_err(explain("Stato del servizio non leggibile"))?;
    Ok(status)
}

fn stop(service: &Handle) -> Outcome<()> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `status` è un output della dimensione attesa.
    match check(unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }) {
        Ok(()) => {}
        Err(ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
        Err(code) => return Err(explain("Impossibile arrestare il servizio")(code)),
    }
    let limit = Instant::now() + Duration::from_secs(10);
    while query(service)?.dwCurrentState != SERVICE_STOPPED {
        if Instant::now() > limit {
            return Err("Il servizio non si è arrestato in tempo.".into());
        }
        sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn start(service: &Handle) -> Outcome<()> {
    // SAFETY: nessun argomento aggiuntivo per il servizio.
    check(unsafe { StartServiceW(service.0, 0, null()) })
        .map_err(explain("Impossibile avviare il servizio"))?;
    let limit = Instant::now() + Duration::from_secs(10);
    loop {
        let status = query(service)?;
        match status.dwCurrentState {
            SERVICE_RUNNING => return Ok(()),
            SERVICE_STOPPED => {
                let detail = explain("Il servizio si è fermato subito")(status.dwWin32ExitCode);
                let log = log_path().map_or_else(|_| String::new(), |p| p.display().to_string());
                return Err(format!("{detail}\nDettagli in {log}"));
            }
            _ if Instant::now() > limit => return Err("Il servizio non è partito in tempo.".into()),
            _ => sleep(Duration::from_millis(100)),
        }
    }
}

/// Crea il servizio o ne aggiorna le impostazioni.
fn configure_service(manager: &Handle, exe: &Path) -> Outcome<Handle> {
    let access = SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
    let command = wide(&format!("\"{}\" service", exe.display()));
    let display = wide("Slidoff");
    let account = wide("NT AUTHORITY\\LocalService");
    let fail = explain("Impossibile configurare il servizio");
    let service = match open_service(manager, access)? {
        Some(service) => {
            // SAFETY: tutte le stringhe sono terminate da zero; i puntatori
            // nulli lasciano invariate le impostazioni che non ci riguardano.
            check(unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    account.as_ptr(),
                    wide("").as_ptr(),
                    display.as_ptr(),
                )
            })
            .map_err(&fail)?;
            service
        }
        // SAFETY: come sopra; LocalService non ha password.
        None => wrap(unsafe {
            CreateServiceW(
                manager.0,
                wide(NAME).as_ptr(),
                display.as_ptr(),
                access,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                null(),
                null_mut(),
                null(),
                account.as_ptr(),
                null(),
            )
        })
        .map_err(&fail)?,
    };

    let mut description = wide("Spegne il PC su richiesta dell'iPhone abbinato.");
    let mut privileges: Vec<u16> = "SeShutdownPrivilege\0SeChangeNotifyPrivilege\0\0"
        .encode_utf16()
        .collect();
    // Tre tentativi sempre più lenti, poi basta: una configurazione errata
    // non deve far ripartire il servizio all'infinito.
    let action = |kind, delay| SC_ACTION {
        Type: kind,
        Delay: delay,
    };
    let mut actions = [
        action(SC_ACTION_RESTART, 5_000),
        action(SC_ACTION_RESTART, 30_000),
        action(SC_ACTION_RESTART, 60_000),
        action(SC_ACTION_NONE, 0),
    ];
    set(
        &service,
        SERVICE_CONFIG_DESCRIPTION,
        &SERVICE_DESCRIPTIONW {
            lpDescription: description.as_mut_ptr(),
        },
    )?;
    set(
        &service,
        SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
        &SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: privileges.as_mut_ptr(),
        },
    )?;
    set(
        &service,
        SERVICE_CONFIG_SERVICE_SID_INFO,
        &SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
        },
    )?;
    set(
        &service,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        &SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 3600,
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
            ..Default::default()
        },
    )?;
    set(
        &service,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        &SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: 1,
        },
    )?;
    Ok(service)
}

fn set<T>(service: &Handle, level: u32, value: &T) -> Outcome<()> {
    // SAFETY: ogni chiamata qui sopra abbina il livello alla sua struttura, i
    // cui puntatori restano validi fino al ritorno.
    check(unsafe { ChangeServiceConfig2W(service.0, level, value as *const T as *const c_void) })
        .map_err(explain("Impossibile configurare il servizio"))
}

// -------------------------------------------------------- firewall e rete

fn system_command(program: &str) -> Outcome<Command> {
    // Percorso completo: evita di eseguire un programma omonimo trovato nel PATH.
    let folder = win::system_folder().map_err(explain("Cartella di sistema non trovata"))?;
    let mut command = Command::new(folder.join(program));
    command.creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn netsh(arguments: &[&str]) -> Outcome<bool> {
    Ok(system_command("netsh.exe")?
        .args(["advfirewall", "firewall"])
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(explain_io("Impossibile eseguire netsh"))?
        .success())
}

fn firewall_present() -> Outcome<bool> {
    netsh(&["show", "rule", FIREWALL_RULE])
}

fn remove_firewall_rule() -> Outcome<()> {
    if firewall_present()? && !netsh(&["delete", "rule", FIREWALL_RULE])? {
        return Err("Impossibile rimuovere la regola del firewall.".into());
    }
    Ok(())
}

fn add_firewall_rule(exe: &Path, port: u16) -> Outcome<()> {
    remove_firewall_rule()?;
    // La porta di Slidoff e quella con cui l'iPhone cerca il PC per nome.
    for (protocol, port) in [("TCP", port), ("UDP", mdns::PORT)] {
        let added = netsh(&[
            "add",
            "rule",
            FIREWALL_RULE,
            "dir=in",
            "action=allow",
            &format!("protocol={protocol}"),
            &format!("localport={port}"),
            &format!("program={}", exe.display()),
            "profile=private",
            "remoteip=localsubnet",
        ])?;
        if !added {
            return Err("Impossibile creare la regola del firewall.".into());
        }
    }
    Ok(())
}

// --------------------------------------------------------- avviso sul PC

/// Attività pianificata che avvia l'avviso, senza privilegi, a ogni accesso.
const TASK: &str = "Slidoff";
/// Nome e icona mostrati da Windows nella notifica.
const APP_KEY: &str = r"HKLM\SOFTWARE\Classes\AppUserModelId\Slidoff";
const ICON: &str = "icona.png";
const TASK_FILE: &str = "avviso.xml";

fn run_quietly(program: &str, arguments: &[&str]) -> Outcome<bool> {
    Ok(system_command(program)?
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(explain_io("Impossibile eseguire un comando di Windows"))?
        .success())
}

/// `conhost --headless` evita che si apra una finestra nera. Il gruppo
/// S-1-5-32-545 (Users) fa partire un avviso nella sessione di ogni utente.
fn task_xml(conhost: &Path, exe: &Path, delay: u32) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>Notifica per annullare lo spegnimento chiesto dall'iPhone.</Description></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
<Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings>
<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
<Hidden>true</Hidden>
<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
</Settings>
<Actions Context="Author"><Exec><Command>{}</Command><Arguments>--headless "{}" notify {delay}</Arguments></Exec></Actions>
</Task>"#,
        conhost.display(),
        exe.display()
    )
}

fn install_notice(folder: &Path, exe: &Path, delay: u32) -> Outcome<()> {
    let failed = || "Impossibile preparare la notifica sul PC.".to_string();
    let icon = folder.join(ICON);
    fs::write(&icon, crate::server::ICON).map_err(explain_io("Icona non copiata"))?;
    let icon = icon.display().to_string();
    for (name, value) in [("DisplayName", "Slidoff"), ("IconUri", &icon)] {
        let arguments = [
            "add", APP_KEY, "/v", name, "/t", "REG_SZ", "/d", value, "/f",
        ];
        if !run_quietly("reg.exe", &arguments)? {
            return Err(failed());
        }
    }

    let system = win::system_folder().map_err(explain("Cartella di sistema non trovata"))?;
    let xml: Vec<u8> = std::iter::once(0xFEFF)
        .chain(task_xml(&system.join("conhost.exe"), exe, delay).encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let file = folder.join(TASK_FILE);
    fs::write(&file, xml).map_err(explain_io("Attività non preparata"))?;
    let path = file.display().to_string();
    let created = run_quietly(
        "schtasks.exe",
        &["/create", "/tn", TASK, "/xml", &path, "/f"],
    );
    remove(fs::remove_file(&file))?;
    if !created? {
        return Err(failed());
    }

    let _ = run_quietly("schtasks.exe", &["/run", "/tn", TASK])?;
    let limit = Instant::now() + Duration::from_secs(5);
    while !notice::running() && Instant::now() < limit {
        sleep(Duration::from_millis(100));
    }
    if !notice::running() {
        println!("La notifica con Annulla sarà attiva dal prossimo accesso a Windows.");
    }
    Ok(())
}

fn remove_notice(folder: &Path) -> Outcome<()> {
    if run_quietly("schtasks.exe", &["/query", "/tn", TASK])?
        && !run_quietly("schtasks.exe", &["/delete", "/tn", TASK, "/f"])?
    {
        return Err("Impossibile rimuovere l'attività pianificata.".into());
    }
    if run_quietly("reg.exe", &["query", APP_KEY])?
        && !run_quietly("reg.exe", &["delete", APP_KEY, "/f"])?
    {
        return Err("Impossibile rimuovere la voce delle notifiche.".into());
    }
    remove(fs::remove_file(folder.join(ICON)))
}

/// Reti collegate a Internet con la loro categoria (0 = Pubblica).
fn networks() -> Outcome<Vec<(String, bool)>> {
    const SCRIPT: &str = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;\
        $i=(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).ifIndex;\
        Get-NetConnectionProfile|Where-Object{$i -contains $_.InterfaceIndex}|\
        ForEach-Object{\"$([int]$_.NetworkCategory)|$($_.InterfaceAlias)\"}";
    let output = system_command("WindowsPowerShell\\v1.0\\powershell.exe")?
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .output()
        .map_err(explain_io("Impossibile leggere il profilo di rete"))?;
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().split_once('|'))
        .map(|(category, name)| (name.to_owned(), category == "0"))
        .collect())
}

fn show_networks() -> Outcome<()> {
    let networks = networks()?;
    if networks.is_empty() {
        println!("Rete:      nessuna connessione attiva");
    }
    for (name, public) in &networks {
        println!(
            "Rete:      {name}, profilo {}",
            if *public { "Pubblico" } else { "Privato" }
        );
    }
    if networks.iter().any(|(_, public)| *public) {
        println!(
            "\nATTENZIONE: con il profilo Pubblico l'iPhone non può raggiungere il PC.\n\
             Se questa è la rete di casa, impostarla su Privata:\n\
             Impostazioni > Rete e Internet > Ethernet (o Wi-Fi > Proprietà) > Rete privata.\n\
             Slidoff non cambia questa impostazione da solo."
        );
    }
    Ok(())
}

/// Indirizzo usato per uscire verso la rete. `connect` su UDP non invia nulla:
/// sceglie soltanto l'interfaccia.
fn lan_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if ip.is_private() => Some(ip),
        _ => None,
    }
}

// --------------------------------------------------------- abbinamento e QR

/// Il QR come testo: ogni carattere contiene due moduli, uno sopra l'altro.
/// Bianco e nero sono espliciti, così si legge con qualsiasi tema.
pub fn qr_text(content: &str) -> Outcome<String> {
    let code = qrcodegen::QrCode::encode_text(content, qrcodegen::QrCodeEcc::Low)
        .map_err(|_| "Indirizzo troppo lungo per il QR.".to_string())?;
    const BORDER: i32 = 4;
    let end = code.size() + BORDER;
    let mut text = String::new();
    for y in (-BORDER..end).step_by(2) {
        text.push_str("  \x1b[38;2;0;0;0;48;2;255;255;255m");
        for x in -BORDER..end {
            // Fuori dal codice `get_module` restituisce falso, cioè bianco.
            text.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        text.push_str("\x1b[0m\n");
    }
    Ok(text)
}

/// Mostra i QR di abbinamento: con il nome fisso e, sotto, con l'indirizzo IP.
pub fn show_pairing(config: &Config, port: u16) -> Outcome<()> {
    let name = win::computer_name().map_err(explain("Nome del PC non disponibile"))?;
    let key = to_hex(&config.key);
    win::enable_ansi();
    let link = format!("http://{}.local:{port}/#k={key}", mdns::label(&name));
    println!("\nInquadrare con la fotocamera dell'iPhone, collegato alla stessa rete:\n");
    println!("{}\n  {link}\n", qr_text(&link)?);
    if let Some(ip) = lan_address() {
        let link = format!("http://{ip}:{port}/#k={key}");
        println!(
            "Solo se il primo QR non si apre, usare l'indirizzo IP.\n\
             Se il router lo cambia, l'icona smette di funzionare:\n"
        );
        println!("{}\n  {link}\n", qr_text(&link)?);
    }
    println!(
        "I QR contengono la chiave: non fotografarli né condividerli.\n\
         Dopo l'abbinamento chiudere questa finestra."
    );
    Ok(())
}

// ----------------------------------------------------------------- comandi

pub fn install() -> Outcome<()> {
    let sid = service_sid(NAME).map_err(explain("SID del servizio non calcolabile"))?;
    let data = data_folder().map_err(explain("Cartella dei dati non trovata"))?;
    let config_file = data.join("slidoff.conf");
    secure_data_folder(&data, &sid)?;
    let config = match load_config(&config_file)? {
        Some(config) => config,
        None => {
            let config = Config::with_key(new_key()?);
            save_config(&config_file, &config)?;
            config
        }
    };
    prepare_log(&data.join("slidoff.log"), &sid)?;

    let manager = open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    if let Some(service) = open_service(&manager, SERVICE_STOP | SERVICE_QUERY_STATUS)? {
        stop(&service)?;
    }
    notice::quit_all();

    let folder = win::program_files()
        .map_err(explain("Cartella dei programmi non trovata"))?
        .join(NAME);
    let exe = folder.join(EXE);
    fs::create_dir_all(&folder).map_err(explain_io("Impossibile creare la cartella"))?;
    copy_self(&exe)?;

    let service = configure_service(&manager, &exe)?;
    add_firewall_rule(&exe, config.port)?;
    start(&service)?;
    install_notice(&folder, &exe, config.delay)?;
    println!("Slidoff è installato e attivo sulla porta {}.", config.port);
    show_networks()?;
    show_pairing(&config, config.port)
}

fn copy_self(target: &Path) -> Outcome<()> {
    let current =
        std::env::current_exe().map_err(explain_io("Percorso del programma non trovato"))?;
    if same_file(&current, target) {
        return Ok(());
    }
    // Il processo del servizio può impiegare un attimo a rilasciare il file.
    let limit = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::copy(&current, target) {
            Ok(_) => return Ok(()),
            Err(_) if Instant::now() < limit => sleep(Duration::from_millis(200)),
            Err(e) => return Err(format!("Impossibile copiare il programma: {e}")),
        }
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

pub fn pair() -> Outcome<()> {
    let config = installed_config()?;
    show_pairing(&config, config.port)
}

pub fn rekey() -> Outcome<()> {
    let path = config_path().map_err(explain("Cartella dei dati non trovata"))?;
    let mut config = installed_config()?;
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let service = open_service(
        &manager,
        SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
    )?
    .ok_or("Il servizio non è installato: eseguire slidoff install.")?;
    config.key = new_key()?;
    save_config(&path, &config)?;
    stop(&service)?;
    start(&service)?;
    println!("Chiave sostituita: quella vecchia non funziona più.");
    println!("Sull'iPhone eliminare l'icona Slidoff e ripetere l'abbinamento.");
    show_pairing(&config, config.port)
}

pub fn status() -> Outcome<()> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let state = match open_service(&manager, SERVICE_QUERY_STATUS)? {
        None => "non installato",
        Some(service) => match query(&service)?.dwCurrentState {
            SERVICE_RUNNING => "attivo",
            SERVICE_STOPPED => "fermo",
            _ => "in transizione",
        },
    };
    println!("Servizio:  {state}");
    match installed_config() {
        Ok(config) => println!("Porta:     {}", config.port),
        Err(message) => println!("Porta:     {message}"),
    }
    println!(
        "Firewall:  regola {}",
        if firewall_present()? {
            "presente"
        } else {
            "assente"
        }
    );
    let name = win::computer_name().map_err(explain("Nome del PC non disponibile"))?;
    let label = mdns::label(&name);
    match mdns::lookup(&name, Duration::from_secs(3)) {
        Some(ip) => println!("Nome:      {label}.local, ora {ip}"),
        None => println!("Nome:      {label}.local non risponde"),
    }
    println!(
        "Notifica:  {}",
        if notice::running() {
            "attiva"
        } else {
            "non attiva, avvisa Windows"
        }
    );
    show_networks()
}

pub fn uninstall() -> Outcome<()> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    if let Some(service) = open_service(&manager, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)? {
        stop(&service)?;
        // SAFETY: handle valido, aperto con il diritto DELETE.
        check(unsafe { DeleteService(service.0) })
            .map_err(explain("Impossibile rimuovere il servizio"))?;
    }
    remove_firewall_rule()?;
    notice::quit_all();

    // Si eliminano solo i file di Slidoff: eventuali altri file restano.
    let data = data_folder().map_err(explain("Cartella dei dati non trovata"))?;
    for file in ["slidoff.conf", "slidoff.conf.tmp", "slidoff.log"] {
        remove(fs::remove_file(data.join(file)))?;
    }
    remove(fs::remove_dir(&data))?;

    let folder = win::program_files()
        .map_err(explain("Cartella dei programmi non trovata"))?
        .join(NAME);
    remove_notice(&folder)?;
    let exe = folder.join(EXE);
    if std::env::current_exe().is_ok_and(|current| same_file(&current, &exe)) {
        // Un programma in esecuzione non può eliminare se stesso: se ne
        // occupa cmd, un paio di secondi dopo la nostra uscita.
        system_command("cmd.exe")?
            .raw_arg(format!(
                "/d /c \"ping -n 3 127.0.0.1 >nul & del /q \"{}\" & rmdir \"{}\"\"",
                exe.display(),
                folder.display()
            ))
            .current_dir(win::system_folder().map_err(explain("Cartella di sistema"))?)
            .spawn()
            .map_err(explain_io("Impossibile eliminare il programma"))?;
        println!("Slidoff è stato rimosso. Il programma sparirà tra pochi secondi.");
    } else {
        let limit = Instant::now() + Duration::from_secs(5);
        while exe.exists() && fs::remove_file(&exe).is_err() && Instant::now() < limit {
            sleep(Duration::from_millis(200));
        }
        remove(fs::remove_file(&exe))?;
        remove(fs::remove_dir(&folder))?;
        println!("Slidoff è stato rimosso.");
    }
    println!("Sull'iPhone si può eliminare l'icona dalla schermata Home.");
    Ok(())
}

fn remove(result: std::io::Result<()>) -> Outcome<()> {
    match result {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(format!("Alcuni file non sono stati eliminati: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_sid_matches_windows() {
        // SID pubblico e documentato di TrustedInstaller.
        assert_eq!(
            service_sid("TrustedInstaller").unwrap(),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
    }

    #[test]
    fn permissions_are_valid_sddl() {
        let sid = service_sid(NAME).unwrap();
        assert!(Descriptor::new(&folder_sddl(&sid)).is_ok());
        assert!(Descriptor::new(&log_sddl(&sid)).is_ok());
    }

    #[test]
    fn qr_is_square_with_border() {
        let link = format!("http://nome-del-pc.local:47800/#k={}", "a".repeat(64));
        let text = qr_text(&link).unwrap();
        let width = text
            .lines()
            .next()
            .unwrap()
            .matches(['█', '▀', '▄', ' '])
            .count()
            - 2;
        assert_eq!(text.lines().count(), width.div_ceil(2));
    }
}
