//! Codici monouso, prova HMAC e confronto a tempo costante.

use std::hint::black_box;
use std::time::{Duration, Instant};

use crate::win;

pub const NONCE_LIFE: Duration = Duration::from_secs(30);
pub const NONCE_SLOTS: usize = 8;

pub type Key = [u8; 32];

/// Chiave pubblica del vettore di test: il servizio la rifiuta.
pub const TEST_KEY: Key = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Off,
    Cancel,
}

impl Action {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "cancel" => Some(Self::Cancel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Cancel => "cancel",
        }
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 15) as usize] as char);
    }
    text
}

/// Decodifica esattamente `N` byte da cifre esadecimali minuscole.
pub fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let text = text.as_bytes();
    if text.len() != N * 2 {
        return None;
    }
    let mut bytes = [0u8; N];
    for (byte, pair) in bytes.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(bytes)
}

/// `HMAC-SHA256(K, azione + ":" + nonce)`, con il nonce in forma esadecimale.
pub fn proof(key: &Key, action: Action, nonce: &str) -> Result<[u8; 32], win::Code> {
    win::hmac_sha256(key, format!("{}:{nonce}", action.as_str()).as_bytes())
}

/// Verifica una prova. Il confronto dura lo stesso tempo a prescindere da
/// quanti byte coincidono.
pub fn verify(key: &Key, action: Action, nonce: &str, received: &str) -> bool {
    let (Ok(expected), Some(received)) = (proof(key, action, nonce), from_hex::<32>(received))
    else {
        return false;
    };
    let difference = expected
        .iter()
        .zip(&received)
        .fold(0u8, |all, (a, b)| black_box(all | (a ^ b)));
    black_box(difference) == 0
}

#[derive(Clone, Copy)]
struct Slot {
    nonce: [u8; 16],
    issued: Instant,
}

/// Tabella fissa dei codici in attesa, solo in memoria.
#[derive(Default)]
pub struct Nonces {
    slots: [Option<Slot>; NONCE_SLOTS],
}

impl Nonces {
    /// Crea un codice. A tabella piena sostituisce il più vecchio.
    pub fn issue(&mut self, now: Instant) -> Result<String, win::Code> {
        let mut nonce = [0u8; 16];
        win::random(&mut nonce)?;
        // `None` è minore di qualsiasi `Some`: i posti liberi vengono usati per primi.
        if let Some(slot) = self
            .slots
            .iter_mut()
            .min_by_key(|slot| slot.map(|s| s.issued))
        {
            *slot = Some(Slot { nonce, issued: now });
        }
        Ok(to_hex(&nonce))
    }

    /// Consuma un codice e dice se era ancora valido.
    pub fn take(&mut self, nonce: &str, now: Instant) -> bool {
        let Some(wanted) = from_hex::<16>(nonce) else {
            return false;
        };
        self.slots
            .iter_mut()
            .find(|slot| slot.is_some_and(|s| s.nonce == wanted))
            .and_then(Option::take)
            .is_some_and(|slot| now.saturating_duration_since(slot.issued) < NONCE_LIFE)
    }
}
