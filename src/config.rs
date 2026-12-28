//! Lettura e validazione di `slidoff.conf`.
//!
//! Gli errori non riportano mai il contenuto del file, che include la chiave.

use std::fmt::Write;

use crate::auth::{from_hex, to_hex, Key, TEST_KEY};

pub const DEFAULT_PORT: u16 = 47800;
pub const DEFAULT_DELAY: u32 = 10;

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub port: u16,
    pub delay: u32,
    pub force: bool,
    pub key: Key,
}

impl Config {
    pub fn with_key(key: Key) -> Self {
        Self {
            port: DEFAULT_PORT,
            delay: DEFAULT_DELAY,
            force: true,
            key,
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let (mut port, mut delay, mut force, mut key) = (None, None, None, None);
        // Il Blocco note può aggiungere un BOM all'inizio del file.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = index + 1;
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| format!("riga {at}: manca il segno ="))?;
            let value = value.trim();
            let repeated = match name.trim() {
                "port" => port
                    .replace(
                        number(value, 1024, 65535)
                            .ok_or("port deve essere un numero tra 1024 e 65535")?
                            as u16,
                    )
                    .is_some(),
                "delay" => delay
                    .replace(
                        number(value, 5, 300).ok_or("delay deve essere un numero tra 5 e 300")?,
                    )
                    .is_some(),
                "force" => force
                    .replace(match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err("force deve essere true o false".into()),
                    })
                    .is_some(),
                "key" => key
                    .replace(
                        from_hex::<32>(value)
                            .ok_or("key deve avere 64 caratteri esadecimali minuscoli")?,
                    )
                    .is_some(),
                _ => return Err(format!("riga {at}: voce sconosciuta")),
            };
            if repeated {
                return Err(format!("riga {at}: voce ripetuta"));
            }
        }
        let key = key.ok_or("manca key")?;
        if key == TEST_KEY {
            return Err("key è la chiave pubblica di test: eseguire slidoff rekey".into());
        }
        Ok(Self {
            port: port.ok_or("manca port")?,
            delay: delay.ok_or("manca delay")?,
            force: force.ok_or("manca force")?,
            key,
        })
    }

    pub fn to_text(&self) -> String {
        let mut text = String::new();
        let _ = write!(
            text,
            "port={}\r\ndelay={}\r\nforce={}\r\nkey={}\r\n",
            self.port,
            self.delay,
            self.force,
            to_hex(&self.key)
        );
        text
    }
}

fn number(text: &str, min: u32, max: u32) -> Option<u32> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|n| (min..=max).contains(n))
}
