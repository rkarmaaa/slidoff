//! Comandi di Slidoff.

use std::process::ExitCode;
use std::sync::Arc;

use slidoff::config::{Config, DEFAULT_PORT};
use slidoff::log::Log;
use slidoff::power::DryRun;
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
                           (--port N per usare un'altra porta)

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
        ["run", "--dry-run"] => dry_run(DEFAULT_PORT),
        ["run", "--dry-run", "--port", port] => match port.parse() {
            Ok(port) if port >= 1024 => dry_run(port),
            _ => Err("La porta deve essere un numero tra 1024 e 65535.".into()),
        },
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

/// Server di prova: chiave usa e getta e spegnimento simulato. Non legge la
/// configurazione installata e non può spegnere il PC.
fn dry_run(port: u16) -> Result<(), String> {
    let windows = |code| format!("Errore {code} di Windows.");
    let mut key = [0u8; 32];
    win::random(&mut key).map_err(windows)?;
    let config = Config::with_key(key);
    let name = win::computer_name().map_err(windows)?;
    let listener = listen(port).map_err(|e| format!("Porta {port} non disponibile: {e}"))?;
    let power = Box::new(DryRun::verbose());
    let app = App::new(&config, port, &name, power, Log::console(), true).map_err(windows)?;
    println!("[DRY-RUN] MODALITÀ DI PROVA: il PC non verrà spento.");
    install::show_pairing(&config, port)?;
    mdns::start(&name);
    println!("\n[DRY-RUN] In ascolto sulla porta {port}. Ctrl+C per uscire.");
    serve(listener, Arc::new(app))
}
