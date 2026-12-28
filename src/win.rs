//! Piccoli involucri sicuri attorno alle funzioni di Windows usate da più moduli.

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, SYSTEMTIME};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCryptHash, BCRYPT_ALG_HANDLE, BCRYPT_HMAC_SHA256_ALG_HANDLE,
    BCRYPT_SHA1_ALG_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetLocalTime,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath,
};

/// Codice di errore Win32 (o NTSTATUS convertito in `u32`).
pub type Code = u32;

/// Testo UTF-16 terminato da zero, come richiesto dalle funzioni `...W`.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

pub fn last_error() -> Code {
    // SAFETY: nessun argomento; legge un valore locale al thread.
    unsafe { GetLastError() }
}

/// Converte un `BOOL` di Windows in `Result`, leggendo subito l'errore.
pub fn check(ok: i32) -> Result<(), Code> {
    if ok != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// Riempie il buffer con numeri casuali crittografici di Windows.
pub fn random(buffer: &mut [u8]) -> Result<(), Code> {
    // SAFETY: puntatore e lunghezza provengono dalla stessa slice, valida e scrivibile.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(status as Code)
    }
}

fn hash<const N: usize>(
    algorithm: BCRYPT_ALG_HANDLE,
    key: &[u8],
    data: &[u8],
) -> Result<[u8; N], Code> {
    let mut output = [0u8; N];
    let key_pointer = if key.is_empty() { null() } else { key.as_ptr() };
    // SAFETY: le lunghezze corrispondono alle slice; N è la dimensione
    // dell'algoritmo, scelta solo dalle tre funzioni qui sotto.
    let status = unsafe {
        BCryptHash(
            algorithm,
            key_pointer,
            key.len() as u32,
            data.as_ptr(),
            data.len() as u32,
            output.as_mut_ptr(),
            N as u32,
        )
    };
    if status == 0 {
        Ok(output)
    } else {
        Err(status as Code)
    }
}

pub fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], Code> {
    hash(BCRYPT_HMAC_SHA256_ALG_HANDLE, key, data)
}

pub fn sha256(data: &[u8]) -> Result<[u8; 32], Code> {
    hash(BCRYPT_SHA256_ALG_HANDLE, &[], data)
}

/// SHA-1 serve solo a derivare il SID di servizio, come definito da Windows.
pub fn sha1(data: &[u8]) -> Result<[u8; 20], Code> {
    hash(BCRYPT_SHA1_ALG_HANDLE, &[], data)
}

/// Nome DNS del PC, senza dominio.
pub fn computer_name() -> Result<String, Code> {
    let mut buffer = [0u16; 256];
    let mut length = buffer.len() as u32;
    // SAFETY: `length` contiene la capacità reale del buffer.
    check(unsafe {
        GetComputerNameExW(ComputerNameDnsHostname, buffer.as_mut_ptr(), &mut length)
    })?;
    Ok(String::from_utf16_lossy(&buffer[..length as usize]))
}

/// Data e ora locali nel formato del log.
pub fn local_time() -> String {
    let mut t = SYSTEMTIME::default();
    // SAFETY: la funzione scrive soltanto nella struttura passata.
    unsafe { GetLocalTime(&mut t) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    )
}

fn known_folder(id: &GUID) -> Result<PathBuf, Code> {
    let mut pointer = null_mut();
    // SAFETY: `pointer` riceve una stringa allocata da Windows, terminata da
    // zero, che copiamo e poi liberiamo come richiede la documentazione
    // (anche in caso di errore; CoTaskMemFree accetta un puntatore nullo).
    unsafe {
        let result = SHGetKnownFolderPath(id, 0, null_mut(), &mut pointer);
        let path = if result == 0 {
            let mut length = 0;
            while *pointer.add(length) != 0 {
                length += 1;
            }
            Ok(PathBuf::from(String::from_utf16_lossy(
                std::slice::from_raw_parts(pointer, length),
            )))
        } else {
            Err(result as Code)
        };
        CoTaskMemFree(pointer as *const c_void);
        path
    }
}

pub fn program_files() -> Result<PathBuf, Code> {
    known_folder(&FOLDERID_ProgramFiles)
}

pub fn program_data() -> Result<PathBuf, Code> {
    known_folder(&FOLDERID_ProgramData)
}

pub fn system_folder() -> Result<PathBuf, Code> {
    known_folder(&FOLDERID_System)
}

/// Token del processo corrente, chiuso automaticamente.
pub struct Token(pub HANDLE);

impl Token {
    pub fn open(access: u32) -> Result<Self, Code> {
        let mut handle = null_mut();
        // SAFETY: lo pseudo-handle del processo è sempre valido; `handle` è un output.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut handle) })?;
        Ok(Self(handle))
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: l'handle è stato aperto da `open` e viene chiuso una sola volta.
        unsafe { CloseHandle(self.0) };
    }
}

/// Vero se il processo ha i privilegi di amministratore attivi.
pub fn is_elevated() -> bool {
    let Ok(token) = Token::open(TOKEN_QUERY) else {
        return false;
    };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut size = 0;
    // SAFETY: buffer e dimensione si riferiscono alla stessa struttura.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

/// Abilita i colori ANSI nella console, necessari per un QR sempre leggibile.
pub fn enable_ansi() {
    // SAFETY: se l'output non è una console GetConsoleMode fallisce e non si fa nulla.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(handle, &mut mode) != 0 {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}
