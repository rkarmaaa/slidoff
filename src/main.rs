//! Comandi di Slidoff.

use std::process::{Command, ExitCode};
use std::sync::Arc;

use slidoff::config::{Config, DEFAULT_PORT};
use slidoff::log::Log;
use slidoff::notice::{self, Signals, WithNotice};
use slidoff::power::{DryRun, Power};
use slidoff::server::{listen, serve, App};
use slidoff::{install, mdns, service, win};

const HELP: &str = "\
Slidoff: scorri sull'iPhone e il PC si spegne.

  slidoff install          installa o aggiorna, poi mostra il QR
  slidoff pair             mostra di nuovo il QR
  slidoff rekey            crea una chiave nuova e invalida la vecchia
  slidoff status           stato di servizio, rete e firewall
  slidoff uninstall        rimuove tutto
  slidoff run --dry-run    prova in console, senza spegnere davvero
                           (--port N per usare un'altra porta,
                           poi --notify per provare la notifica sul PC)

Tutti i comandi tranne run richiedono un terminale aperto come amministratore.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match arguments[..] {
        ["install"] => as_admin(install::install),
        ["pair"] => as_admin(install::pair),
        ["rekey"] => as_admin(install::rekey),
        ["status"] => as_admin(install::status),
        ["uninstall"] => as_admin(install::uninstall),
        ["service"] => service::run()
            .map_err(|_| "Questo comando è riservato a Windows: usare slidoff install.".into()),
        // Avviato all'accesso dell'utente, con il ritardo configurato.
        ["notify", delay] => notify(notice::SERVICE_SCOPE, delay),
        ["notify", delay, scope] => notify(scope, delay),
        ["run", "--dry-run"] => dry_run(DEFAULT_PORT, false),
        ["run", "--dry-run", "--notify"] => dry_run(DEFAULT_PORT, true),
        ["run", "--dry-run", "--port", port] | ["run", "--dry-run", "--port", port, "--notify"] => {
            match port.parse() {
                Ok(port) if port >= 1024 => dry_run(port, arguments.len() == 5),
                _ => Err("La porta deve essere un numero tra 1024 e 65535.".into()),
            }
        }
        ["run", ..] => Err("run funziona solo in prova: slidoff run --dry-run".into()),
        [] | ["help" | "--help" | "-h" | "/?"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err(format!("Comando non riconosciuto.\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn as_admin(command: fn() -> Result<(), String>) -> Result<(), String> {
    if !win::is_elevated() {
        return Err("Servono i privilegi di amministratore.\n\
             Aprire il menu Start, cercare Terminale, scegliere \"Esegui come amministratore\" \
             e ripetere il comando."
            .into());
    }
    command()
}

fn notify(scope: &str, delay: &str) -> Result<(), String> {
    let delay = delay.parse().map_err(|_| "Ritardo non valido.")?;
    notice::run(scope, delay)
}

/// Server di prova: chiave usa e getta e spegnimento simulato. Non legge la
/// configurazione installata e non può spegnere il PC.
fn dry_run(port: u16, with_notice: bool) -> Result<(), String> {
    let windows = |code| format!("Errore {code} di Windows.");
    let mut key = [0u8; 32];
    win::random(&mut key).map_err(windows)?;
    let config = Config::with_key(key);
    let name = win::computer_name().map_err(windows)?;
    let listener = listen(port).map_err(|e| format!("Porta {port} non disponibile: {e}"))?;
    let signals = if with_notice {
        // Segnali e processo propri: non tocca l'avviso installato.
        let scope = format!(r"Local\Slidoff-prova-{}", std::process::id());
        let signals = Signals::create(&scope).map_err(windows)?;
        std::env::current_exe()
            .and_then(|exe| {
                let delay = config.delay.to_string();
                Command::new(exe).args(["notify", &delay, &scope]).spawn()
            })
            .map_err(|e| format!("Avviso non avviato: {e}"))?;
        Some(signals)
    } else {
        None
    };
    let power: Box<dyn Power> = match &signals {
        Some(signals) => Box::new(WithNotice::new(
            DryRun::verbose(),
            signals.clone(),
            Log::console(),
        )),
        None => Box::new(DryRun::verbose()),
    };
    let app =
        Arc::new(App::new(&config, port, &name, power, Log::console(), true).map_err(windows)?);
    if let Some(signals) = signals {
        let app = app.clone();
        signals.on_cancel(move || app.cancel_here());
    }
    println!("[DRY-RUN] MODALITÀ DI PROVA: il PC non verrà spento.");
    install::show_pairing(&config, port)?;
    mdns::start(&name);
    println!("\n[DRY-RUN] In ascolto sulla porta {port}. Ctrl+C per uscire.");
    serve(listener, app)
}
