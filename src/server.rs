//! Ascolto TCP e parser HTTP minimale.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth::{to_hex, verify, Action, Key, Nonces};
use crate::config::Config;
use crate::log::Log;
use crate::mdns;
use crate::power::{Controller, Outcome, Power};
use crate::win;

pub const MAX_REQUEST: usize = 4096;
pub const MAX_CONNECTIONS: usize = 4;
pub const CONNECTION_LIFE: Duration = Duration::from_secs(3);

const PAGE: &str = include_str!("../web/index.html");
pub const ICON: &[u8] = include_bytes!("../web/icon.png");

/// Tutto ciò che serve a rispondere alle richieste.
pub struct App {
    key: Key,
    port: u16,
    name: String,
    /// Nome fisso annunciato da `mdns`.
    alias: String,
    page: String,
    page_headers: String,
    /// Intestazioni di `ping`: normali e dopo un annullamento dal PC.
    ping_headers: [String; 2],
    stopped: AtomicBool,
    nonces: Mutex<Nonces>,
    power: Mutex<Controller>,
    log: Log,
}

impl App {
    /// `port` è quella su cui si ascolta davvero; `trial` segnala nella pagina
    /// che lo spegnimento è simulato.
    pub fn new(
        config: &Config,
        port: u16,
        name: &str,
        power: Box<dyn Power>,
        log: Log,
        trial: bool,
    ) -> Result<Self, win::Code> {
        let page = render(name, config.delay, trial);
        // Cambia con la pagina, l'icona o il ritardo: l'app aperta sull'iPhone
        // la confronta con la propria e capisce quando aggiornarsi.
        let version = to_hex(&win::sha256(&[page.as_bytes(), ICON].concat())?[..8]);
        let page = page.replace("{{VERSION}}", &version);
        let page_headers = format!(
            "Content-Security-Policy: default-src 'none'; connect-src 'self'; img-src 'self'; \
             script-src 'sha256-{}'; style-src 'sha256-{}'; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'\r\n\
             X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
            hash_of(&page, "<script>", "</script>")?,
            hash_of(&page, "<style>", "</style>")?,
        );
        Ok(Self {
            key: config.key,
            port,
            name: name.to_owned(),
            alias: mdns::label(name),
            page,
            page_headers,
            ping_headers: ["", "X-Slidoff-Stopped: 1\r\n"]
                .map(|extra| format!("X-Slidoff-Version: {version}\r\n{extra}")),
            stopped: AtomicBool::new(false),
            nonces: Mutex::default(),
            power: Mutex::new(Controller::new(power, config.delay)),
            log,
        })
    }

    fn respond(&self, request: &Request, peer: IpAddr) -> Response<'_> {
        let now = Instant::now();
        match (request.method, request.path) {
            ("GET", "/") => Response {
                status: 200,
                kind: "text/html; charset=utf-8",
                headers: &self.page_headers,
                body: self.page.as_bytes().into(),
            },
            ("GET", "/icon.png") => Response {
                status: 200,
                kind: "image/png",
                headers: "X-Content-Type-Options: nosniff\r\n",
                body: ICON.into(),
            },
            ("GET", "/v1/ping") => Response {
                headers: &self.ping_headers[self.stopped.load(Ordering::Relaxed) as usize],
                ..Response::text(200, "slidoff")
            },
            ("GET", "/v1/nonce") => {
                let nonce = lock(&self.nonces).issue(now);
                match nonce {
                    Ok(nonce) => Response {
                        body: nonce.into_bytes().into(),
                        ..Response::text(200, "")
                    },
                    Err(code) => {
                        self.log
                            .line(&format!("Errore {code}: numeri casuali non disponibili"));
                        Response::text(500, "errore")
                    }
                }
            }
            ("POST", path) => match parse_action(path) {
                Some((action, nonce, proof)) => self.act(action, nonce, proof, peer, now),
                None => Response::empty(404),
            },
            _ => Response::empty(404),
        }
    }

    /// Annulla premuto sul PC. L'iPhone lo scopre con il `ping` successivo.
    pub fn cancel_here(&self) {
        let outcome = lock(&self.power).cancel(Instant::now());
        match outcome {
            Outcome::Done => {
                self.stopped.store(true, Ordering::Relaxed);
                self.log.line("Spegnimento annullato dal PC");
            }
            Outcome::Nothing => {}
            Outcome::Failed(code) => self
                .log
                .line(&format!("Errore {code}: annullamento dal PC non riuscito")),
        }
    }

    fn act(
        &self,
        action: Action,
        nonce: &str,
        proof: &str,
        peer: IpAddr,
        now: Instant,
    ) -> Response<'_> {
        // Il codice si consuma sempre, prima di guardare la prova.
        let fresh = lock(&self.nonces).take(nonce, now);
        if !(fresh && verify(&self.key, action, nonce, proof)) {
            self.log
                .reject(&format!("Richiesta rifiutata da {peer}"), now);
            return Response::text(403, "no");
        }
        let mut power = lock(&self.power);
        let (outcome, done) = match action {
            Action::Off => (power.off(now), "Spegnimento accettato"),
            Action::Cancel => (power.cancel(now), "Spegnimento annullato"),
        };
        match outcome {
            Outcome::Done => {
                if matches!(action, Action::Off) {
                    self.stopped.store(false, Ordering::Relaxed);
                }
                self.log.line(done);
                Response::text(200, "ok")
            }
            Outcome::Nothing => Response::text(409, "no"),
            Outcome::Failed(code) => {
                self.log.line(&format!(
                    "Errore {code} di Windows per il comando {}",
                    action.as_str()
                ));
                Response::text(500, "errore")
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Inserisce nella pagina nome, ritardo e avviso di prova. Sono attributi
/// HTML: script e stile non cambiano. La chiave non c'è mai.
fn render(name: &str, delay: u32, trial: bool) -> String {
    let safe: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || "-_. ".contains(*c))
        .collect();
    slim(PAGE)
        .replace("{{PC}}", &safe)
        .replace("{{DELAY}}", &delay.to_string())
        .replace("{{TRIAL}}", if trial { "1" } else { "" })
}

/// Toglie rientri, righe vuote e commenti a riga intera: servono a chi legge
/// il sorgente, non all'iPhone. `lines` elimina anche i `\r`, che il browser
/// normalizza prima di calcolare gli hash.
fn slim(page: &str) -> String {
    let mut text = String::with_capacity(page.len());
    let mut comment = false;
    for line in page.lines().map(str::trim) {
        comment |= line.starts_with("/*");
        if !(comment || line.is_empty() || line.starts_with("//")) {
            text.push_str(line);
            text.push('\n');
        }
        comment &= !line.ends_with("*/");
    }
    text
}

fn hash_of(page: &str, open: &str, close: &str) -> Result<String, win::Code> {
    let content = page
        .split_once(open)
        .and_then(|(_, rest)| rest.split_once(close))
        .map_or("", |(content, _)| content);
    Ok(base64(&win::sha256(content.as_bytes())?))
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |all, (i, b)| all | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                ALPHABET[(group >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    text
}

/// `/v1/<azione>/<nonce>/<prova>`
fn parse_action(path: &str) -> Option<(Action, &str, &str)> {
    let mut parts = path.strip_prefix("/v1/")?.split('/');
    let action = Action::parse(parts.next()?)?;
    let (nonce, proof) = (parts.next()?, parts.next()?);
    parts.next().is_none().then_some((action, nonce, proof))
}

struct Response<'a> {
    status: u16,
    kind: &'static str,
    headers: &'a str,
    body: std::borrow::Cow<'a, [u8]>,
}

impl Response<'_> {
    fn text(status: u16, body: &'static str) -> Self {
        Self {
            status,
            kind: "text/plain",
            headers: "",
            body: body.as_bytes().into(),
        }
    }

    fn empty(status: u16) -> Self {
        Self::text(status, "")
    }

    fn send(&self, stream: &mut TcpStream, deadline: Instant) -> Option<()> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Internal Server Error",
        };
        let head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n{}\r\n",
            self.status,
            self.kind,
            self.body.len(),
            self.headers
        );
        let mut message = head.into_bytes();
        message.extend_from_slice(&self.body);
        let mut rest = &message[..];
        while !rest.is_empty() {
            stream.set_write_timeout(Some(time_left(deadline)?)).ok()?;
            match stream.write(rest) {
                Ok(0) | Err(_) => return None,
                Ok(n) => rest = &rest[n..],
            }
        }
        Some(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    host: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed<'a> {
    Incomplete,
    Invalid,
    Ready(Request<'a>),
}

/// Analizza i byte ricevuti finora. Accetta solo la forma più semplice di
/// HTTP/1.x: tutto ciò che è ambiguo viene rifiutato.
fn parse(buffer: &[u8]) -> Parsed<'_> {
    let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buffer.len() >= MAX_REQUEST {
            Parsed::Invalid
        } else {
            Parsed::Incomplete
        };
    };
    match parse_head(&buffer[..end]) {
        Some((request, body)) => match body.checked_add(end + 4) {
            Some(total) if total <= MAX_REQUEST => {
                if buffer.len() < total {
                    Parsed::Incomplete
                } else {
                    Parsed::Ready(request)
                }
            }
            _ => Parsed::Invalid,
        },
        None => Parsed::Invalid,
    }
}

/// Restituisce la richiesta e la lunghezza del corpo.
fn parse_head(head: &[u8]) -> Option<(Request<'_>, usize)> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path, version) = (first.next()?, first.next()?, first.next()?);
    let printable = |text: &str| text.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if first.next().is_some()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !path.starts_with('/')
        || !printable(path)
    {
        return None;
    }
    let (mut host, mut length) = (None, None);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !printable(name)
            || !value
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if host.replace(value).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if length.replace(value.parse().ok()?).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
    }
    Some((
        Request {
            method,
            path,
            host: host?,
        },
        length.unwrap_or(0),
    ))
}

/// Accetta solo il nome del PC o l'indirizzo a cui il client si è collegato,
/// che è per forza un indirizzo del PC. Blocca il DNS rebinding.
fn host_allowed(host: &str, name: &str, local: IpAddr, port: u16) -> bool {
    let host = match host.split_once(':') {
        Some((host, given)) if given == port.to_string() => host,
        Some(_) => return false,
        None => host,
    };
    host == local.to_string()
        || host.eq_ignore_ascii_case(name)
        || host.len() == name.len() + 6
            && host.is_char_boundary(name.len())
            && host[..name.len()].eq_ignore_ascii_case(name)
            && host[name.len()..].eq_ignore_ascii_case(".local")
}

fn source_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        IpAddr::V6(_) => false,
    }
}

fn time_left(deadline: Instant) -> Option<Duration> {
    // Windows arrotonda i timeout al millisecondo e zero significa "infinito".
    Some(deadline.saturating_duration_since(Instant::now()))
        .filter(|left| *left >= Duration::from_millis(1))
}

fn handle(app: &App, stream: &mut TcpStream) -> Option<()> {
    let deadline = Instant::now() + CONNECTION_LIFE;
    let peer = stream.peer_addr().ok()?.ip();
    let local = stream.local_addr().ok()?.ip();
    if !source_allowed(peer) {
        app.log.reject(
            &format!("Connessione rifiutata da {peer}: indirizzo non privato"),
            Instant::now(),
        );
        return None;
    }
    let mut buffer = [0u8; MAX_REQUEST];
    let mut used = 0;
    loop {
        match parse(&buffer[..used]) {
            Parsed::Ready(request) => {
                let allowed = |name| host_allowed(request.host, name, local, app.port);
                if !allowed(&app.name) && !allowed(&app.alias) {
                    app.log.reject(
                        &format!("Richiesta rifiutata da {peer}: Host non valido"),
                        Instant::now(),
                    );
                    return refuse(stream, deadline);
                }
                return app.respond(&request, peer).send(stream, deadline);
            }
            Parsed::Invalid => return refuse(stream, deadline),
            Parsed::Incomplete => {}
        }
        stream.set_read_timeout(Some(time_left(deadline)?)).ok()?;
        match stream.read(&mut buffer[used..]) {
            Ok(0) if used == 0 => return None,
            Ok(0) => return refuse(stream, deadline),
            Ok(n) => used += n,
            Err(_) => return None,
        }
    }
}

/// Risponde 400. Poi scarta per poco i dati in arrivo: chiudere subito, con
/// byte non letti, farebbe perdere la risposta al client.
fn refuse(stream: &mut TcpStream, deadline: Instant) -> Option<()> {
    Response::empty(400).send(stream, deadline)?;
    stream.shutdown(Shutdown::Write).ok()?;
    let deadline = deadline.min(Instant::now() + Duration::from_millis(300));
    let mut waste = [0u8; 1024];
    loop {
        stream.set_read_timeout(Some(time_left(deadline)?)).ok()?;
        if stream.read(&mut waste).ok()? == 0 {
            return Some(());
        }
    }
}

/// Posti per le connessioni contemporanee.
#[derive(Default)]
struct Seats {
    taken: Mutex<usize>,
    freed: Condvar,
}

struct Seat(Arc<Seats>);

impl Seat {
    /// Attende, senza consumare CPU, che si liberi un posto.
    fn wait(seats: &Arc<Seats>) -> Self {
        let mut taken = lock(&seats.taken);
        while *taken >= MAX_CONNECTIONS {
            taken = seats.freed.wait(taken).unwrap_or_else(|e| e.into_inner());
        }
        *taken += 1;
        Self(seats.clone())
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        *lock(&self.0.taken) -= 1;
        self.0.freed.notify_one();
    }
}

pub fn listen(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
}

/// Serve le connessioni per sempre. A riposo il thread è fermo in `accept`.
pub fn serve(listener: TcpListener, app: Arc<App>) -> ! {
    let seats = Arc::new(Seats::default());
    loop {
        let seat = Seat::wait(&seats);
        match listener.accept() {
            Ok((mut stream, _)) => {
                let app = app.clone();
                // Se il thread non parte, connessione e posto si liberano da soli.
                let _ = thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        let _seat = seat;
                        handle(&app, &mut stream);
                    });
            }
            Err(error) => {
                app.log.reject(
                    &format!("Errore di rete {}", error.raw_os_error().unwrap_or(0)),
                    Instant::now(),
                );
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn only_private_sources() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.9",
            "169.254.1.1",
            "127.0.0.1",
        ] {
            assert!(source_allowed(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.64.0.1", "26.1.1.1", "::1"] {
            assert!(!source_allowed(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn host_rules() {
        let ip = "192.168.1.5".parse().unwrap();
        for host in [
            "mypc",
            "MyPC.local",
            "mypc.LOCAL:47800",
            "192.168.1.5:47800",
            "192.168.1.5",
        ] {
            assert!(host_allowed(host, "MYPC", ip, 47800), "{host}");
        }
        for host in [
            "",
            "evil.com",
            "mypc.local:80",
            "mypc.local.evil.com",
            "xmypc.local",
            "192.168.1.6",
            "mypc:",
            "localhost:47800",
            "mypè.locale",
        ] {
            assert!(!host_allowed(host, "MYPC", ip, 47800), "{host}");
        }
    }

    #[test]
    fn strict_parser() {
        let ok = b"POST /v1/x HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
        assert!(matches!(parse(ok), Parsed::Ready(_)));
        assert_eq!(parse(&ok[..ok.len() - 1]), Parsed::Incomplete);
        for bad in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/2\r\nHost: a\r\n\r\n",
            "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            "GET / HTTP/1.1\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: 1\n2\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 4096\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(parse(bad.as_bytes()), Parsed::Invalid, "{bad:?}");
        }
    }

    #[test]
    fn slim_removes_only_comments_and_indentation() {
        let page = "  a /* b */\r\n/* c\n d */\n\n  // e\n  f: 'http://g'\n/* h */\ni";
        assert_eq!(slim(page), "a /* b */\nf: 'http://g'\ni\n");
    }

    #[test]
    fn page_is_small_and_complete() {
        let page = render("PC<\"1\">", 25, true).replace("{{VERSION}}", "0123456789abcdef");
        assert!(page.len() <= 30 * 1024, "{} byte", page.len());
        assert!(!page.contains("{{"));
        assert!(page.contains("PC1"));
        assert_eq!(page.matches("<script>").count(), 1);
        assert_eq!(page.matches("<style>").count(), 1);
    }
}
