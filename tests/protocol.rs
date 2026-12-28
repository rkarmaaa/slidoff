//! Test del protocollo attraverso un vero socket. Lo spegnimento è sempre
//! simulato: `WindowsPower` non viene mai creato qui.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use slidoff::auth::{proof, to_hex, verify, Action, Nonces, NONCE_LIFE, NONCE_SLOTS, TEST_KEY};
use slidoff::config::Config;
use slidoff::log::{Log, MAX_SIZE};
use slidoff::power::{Controller, DryRun, Outcome, Power};
use slidoff::server::{serve, App};

const NONCE: &str = "00112233445566778899aabbccddeeff";
const PROOF_OFF: &str = "9f7c9356ab7a2fd85b425e822772af9c2c22039137990b2fb78593da67ee4880";
const PROOF_CANCEL: &str = "46d52b0e468d5c9da74e9434f3aeb6a8c0aa71d351695e6559d23071441c06b8";

const NO_SHUTDOWN: u32 = 1116;
const IN_PROGRESS: u32 = 1115;
const SCHEDULED: u32 = 1190;

fn server_with(power: Box<dyn Power>) -> SocketAddr {
    // Solo loopback: così Windows non chiede nulla sul firewall.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config::with_key(TEST_KEY);
    let app = App::new(&config, port, "TESTPC", power, Log::nothing(), true).unwrap();
    thread::spawn(move || serve(listener, Arc::new(app)));
    (Ipv4Addr::LOCALHOST, port).into()
}

fn server() -> SocketAddr {
    server_with(Box::new(DryRun::default()))
}

fn raw(address: SocketAddr, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // Il server può chiudere prima di aver ricevuto tutto: non è un errore.
    let _ = stream.write_all(bytes);
    let _ = stream.shutdown(Shutdown::Write);
    read(&mut stream)
}

fn read(stream: &mut TcpStream) -> String {
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

fn request(address: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let text = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\n\r\n");
    split(&raw(address, text.as_bytes()))
}

fn split(reply: &str) -> (u16, String) {
    let (head, body) = reply.split_once("\r\n\r\n").expect("risposta completa");
    (head[9..12].parse().unwrap(), body.to_owned())
}

fn nonce(address: SocketAddr) -> String {
    let (status, nonce) = request(address, "GET", "/v1/nonce");
    assert_eq!((status, nonce.len()), (200, 32));
    nonce
}

fn send(address: SocketAddr, action: Action, nonce: &str) -> (u16, String) {
    let proof = to_hex(&proof(&TEST_KEY, action, nonce).unwrap());
    let path = format!("/v1/{}/{nonce}/{proof}", action.as_str());
    request(address, "POST", &path)
}

fn reply(status: u16, body: &str) -> (u16, String) {
    (status, body.to_owned())
}

// ------------------------------------------------------------ autenticazione

#[test]
fn test_vector() {
    assert_eq!(
        to_hex(&proof(&TEST_KEY, Action::Off, NONCE).unwrap()),
        PROOF_OFF
    );
    assert_eq!(
        to_hex(&proof(&TEST_KEY, Action::Cancel, NONCE).unwrap()),
        PROOF_CANCEL
    );
    assert!(verify(&TEST_KEY, Action::Off, NONCE, PROOF_OFF));
    assert!(!verify(&TEST_KEY, Action::Cancel, NONCE, PROOF_OFF));
    assert!(!verify(
        &TEST_KEY,
        Action::Off,
        NONCE,
        &PROOF_OFF.to_uppercase()
    ));
    assert!(!verify(&TEST_KEY, Action::Off, NONCE, &PROOF_OFF[..62]));
    assert!(!verify(&TEST_KEY, Action::Off, NONCE, ""));
}

#[test]
fn nonce_is_single_use_and_expires() {
    let mut nonces = Nonces::default();
    let now = Instant::now();
    let nonce = nonces.issue(now).unwrap();
    assert!(!nonces.take(NONCE, now), "sconosciuto");
    assert!(nonces.take(&nonce, now), "valido");
    assert!(!nonces.take(&nonce, now), "riutilizzato");

    let almost = NONCE_LIFE - Duration::from_millis(1);
    let nonce = nonces.issue(now).unwrap();
    assert!(nonces.take(&nonce, now + almost));
    let nonce = nonces.issue(now).unwrap();
    assert!(!nonces.take(&nonce, now + NONCE_LIFE), "scaduto");
}

#[test]
fn full_table_replaces_the_oldest() {
    let mut nonces = Nonces::default();
    let now = Instant::now();
    let issued: Vec<String> = (0..=NONCE_SLOTS as u64)
        .map(|i| nonces.issue(now + Duration::from_millis(i)).unwrap())
        .collect();
    let later = now + Duration::from_secs(1);
    assert!(
        !nonces.take(&issued[0], later),
        "il più vecchio è sostituito"
    );
    for nonce in &issued[1..] {
        assert!(nonces.take(nonce, later));
    }
}

// ----------------------------------------------------------------- protocollo

#[test]
fn page_and_icon() {
    let address = server();
    let page = raw(
        address,
        format!("GET / HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
    );
    for header in [
        "HTTP/1.1 200 OK",
        "Content-Security-Policy: default-src 'none'; connect-src 'self'; img-src 'self'; script-src 'sha256-",
        "frame-ancestors 'none'",
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy: no-referrer",
        "Cache-Control: no-store",
        "Connection: close",
    ] {
        assert!(page.contains(header), "{header}");
    }
    assert!(page.contains("data-pc=\"TESTPC\" data-delay=\"10\" data-trial=\"1\""));
    let (_, body) = page.split_once("\r\n\r\n").unwrap();
    assert!(page.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert_eq!(request(address, "GET", "/icon.png").0, 200);

    // L'app si aggiorna quando la versione del ping non è più la sua.
    let ping = raw(
        address,
        format!("GET /v1/ping HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
    );
    let (_, version) = ping.split_once("X-Slidoff-Version: ").unwrap();
    assert!(page.contains(&format!("data-version=\"{}\"", &version[..16])));
}

#[test]
fn ping_and_unknown_routes() {
    let address = server();
    assert_eq!(request(address, "GET", "/v1/ping"), reply(200, "slidoff"));
    let long = format!("/v1/off/{NONCE}/{PROOF_OFF}/x");
    for (method, path) in [
        ("GET", "/favicon.ico"),
        ("GET", "/?x"),
        ("POST", "/"),
        ("HEAD", "/v1/ping"),
        ("GET", "/v1/off/a/b"),
        ("POST", "/v1/reboot/a/b"),
        ("POST", "/v1/off/a"),
        ("POST", long.as_str()),
    ] {
        assert_eq!(
            request(address, method, path),
            reply(404, ""),
            "{method} {path}"
        );
    }
}

#[test]
fn off_and_cancel() {
    let address = server();
    assert_eq!(
        send(address, Action::Cancel, &nonce(address)),
        reply(409, "no")
    );
    assert_eq!(
        send(address, Action::Off, &nonce(address)),
        reply(200, "ok")
    );
    assert_eq!(
        send(address, Action::Off, &nonce(address)),
        reply(200, "ok"),
        "già in corso"
    );
    assert_eq!(
        send(address, Action::Cancel, &nonce(address)),
        reply(200, "ok")
    );
    assert_eq!(
        send(address, Action::Cancel, &nonce(address)),
        reply(409, "no")
    );
}

#[test]
fn rejections_are_identical() {
    let address = server();
    let no = reply(403, "no");
    assert_eq!(send(address, Action::Off, NONCE), no, "sconosciuto");
    assert_eq!(request(address, "POST", "/v1/off/a/b"), no, "forma errata");

    let used = nonce(address);
    assert_eq!(send(address, Action::Cancel, &used).0, 409);
    assert_eq!(send(address, Action::Cancel, &used), no, "già usato");

    // Una prova sbagliata consuma comunque il codice.
    let burned = nonce(address);
    let path = format!("/v1/off/{burned}/{PROOF_OFF}");
    assert_eq!(request(address, "POST", &path), no, "prova errata");
    assert_eq!(send(address, Action::Off, &burned), no, "consumato");
}

#[test]
fn post_body_is_read_and_ignored() {
    let address = server();
    let nonce = nonce(address);
    let proof = to_hex(&proof(&TEST_KEY, Action::Off, &nonce).unwrap());
    let text = format!(
        "POST /v1/off/{nonce}/{proof} HTTP/1.1\r\nHost: testpc.local:{}\r\nContent-Length: 5\r\n\r\nhello",
        address.port()
    );
    assert_eq!(split(&raw(address, text.as_bytes())), reply(200, "ok"));
}

#[test]
fn wrong_host_is_refused() {
    let address = server();
    for host in ["evil.example", "localhost", "", "testpc.local:1"] {
        let text = format!("GET /v1/ping HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            split(&raw(address, text.as_bytes())),
            reply(400, ""),
            "{host}"
        );
    }
    let text = "GET /v1/ping HTTP/1.1\r\nHost: TestPC.local\r\n\r\n";
    assert_eq!(split(&raw(address, text.as_bytes())).0, 200);
}

// ---------------------------------------------------------------- robustezza

#[test]
fn request_in_many_packets() {
    let address = server();
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    for byte in format!("GET /v1/ping HTTP/1.1\r\nHost: {address}\r\n\r\n").bytes() {
        stream.write_all(&[byte]).unwrap();
        sleep(Duration::from_millis(2));
    }
    assert_eq!(split(&read(&mut stream)), reply(200, "slidoff"));
}

#[test]
fn oversized_empty_and_binary_requests() {
    let address = server();
    let big = format!(
        "GET / HTTP/1.1\r\nHost: {address}\r\nX: {}\r\n\r\n",
        "a".repeat(10_000)
    );
    assert_eq!(split(&raw(address, big.as_bytes())), reply(400, ""));
    let body = format!("POST / HTTP/1.1\r\nHost: {address}\r\nContent-Length: 5000\r\n\r\n");
    assert_eq!(split(&raw(address, body.as_bytes())), reply(400, ""));
    assert_eq!(
        split(&raw(address, b"\xff\xfe\x00\x01\r\n\r\n")),
        reply(400, "")
    );
    assert_eq!(raw(address, b""), "", "nessuna richiesta, nessuna risposta");
    assert_eq!(request(address, "GET", "/v1/ping").0, 200);
}

#[test]
fn slow_client_hits_the_total_deadline() {
    let address = server();
    let start = Instant::now();
    let mut stream = TcpStream::connect(address).unwrap();
    // Un byte ogni 100 ms: ogni lettura riesce, ma il totale scade.
    let mut closed = false;
    while start.elapsed() < Duration::from_secs(6) {
        if stream.write_all(b"G").is_err() {
            closed = true;
            break;
        }
        sleep(Duration::from_millis(100));
    }
    assert!(closed);
    let elapsed = start.elapsed();
    assert!(
        elapsed > Duration::from_millis(2500) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[test]
fn four_idle_connections_only_delay_the_next() {
    let address = server();
    let idle: Vec<_> = (0..4)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    sleep(Duration::from_millis(100));
    let start = Instant::now();
    assert_eq!(request(address, "GET", "/v1/ping").0, 200);
    let elapsed = start.elapsed();
    assert!(
        elapsed > Duration::from_secs(2) && elapsed < Duration::from_secs(4),
        "{elapsed:?}"
    );
    drop(idle);
}

#[test]
fn survives_a_thousand_malformed_requests() {
    let address = server();
    let samples: [&[u8]; 5] = [
        b"\r\n\r\n",
        b"GET\r\n\r\n",
        b"\x00\xff\x80garbage\r\n\r\n",
        b"POST /v1/off/// HTTP/1.1\r\nHost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n",
    ];
    thread::scope(|scope| {
        for worker in 0..4 {
            scope.spawn(move || {
                for i in 0..250 {
                    let reply = raw(address, samples[(worker + i) % samples.len()]);
                    assert!(reply.starts_with("HTTP/1.1 400"), "{reply:?}");
                }
            });
        }
    });
    assert_eq!(request(address, "GET", "/v1/ping"), reply(200, "slidoff"));
}

// --------------------------------------------------------------- spegnimento

/// Windows finto, con risposte decise dal test.
struct Fake {
    start: Arc<AtomicU32>,
    abort: Arc<AtomicU32>,
}

impl Power for Fake {
    fn start(&mut self, _delay: u32) -> Result<(), u32> {
        match self.start.load(Ordering::SeqCst) {
            0 => Ok(()),
            code => Err(code),
        }
    }

    fn abort(&mut self) -> Result<(), u32> {
        match self.abort.load(Ordering::SeqCst) {
            0 => Ok(()),
            code => Err(code),
        }
    }
}

fn fake() -> (Box<Fake>, Arc<AtomicU32>, Arc<AtomicU32>) {
    let (start, abort) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
    let power = Box::new(Fake {
        start: start.clone(),
        abort: abort.clone(),
    });
    (power, start, abort)
}

#[test]
fn windows_errors_become_500() {
    let (power, start, _) = fake();
    start.store(5, Ordering::SeqCst);
    let address = server_with(power);
    assert_eq!(
        send(address, Action::Off, &nonce(address)),
        reply(500, "errore")
    );
}

#[test]
fn only_our_shutdown_can_be_cancelled() {
    let (power, start, abort) = fake();
    let mut controller = Controller::new(power, 10);
    let now = Instant::now();

    // Programmato da altri: non è nostro, quindi né "ok" né annullabile.
    start.store(SCHEDULED, Ordering::SeqCst);
    assert_eq!(controller.off(now), Outcome::Failed(SCHEDULED));
    assert_eq!(controller.cancel(now), Outcome::Nothing);

    start.store(0, Ordering::SeqCst);
    assert_eq!(controller.off(now), Outcome::Done);
    start.store(SCHEDULED, Ordering::SeqCst);
    assert_eq!(controller.off(now), Outcome::Done, "già avviato da noi");

    // Fermato al PC con `shutdown /a`.
    abort.store(NO_SHUTDOWN, Ordering::SeqCst);
    assert_eq!(controller.cancel(now), Outcome::Nothing);

    start.store(0, Ordering::SeqCst);
    abort.store(0, Ordering::SeqCst);
    assert_eq!(controller.off(now), Outcome::Done);
    let late = now + Duration::from_secs(10);
    assert_eq!(controller.cancel(late), Outcome::Nothing, "troppo tardi");

    start.store(IN_PROGRESS, Ordering::SeqCst);
    assert_eq!(controller.off(late), Outcome::Done, "già in corso");
}

// ------------------------------------------------------- configurazione e log

#[test]
fn config_round_trip() {
    let mut config = Config::with_key([7; 32]);
    config.port = 50000;
    config.delay = 30;
    config.force = false;
    let text = config.to_text();
    assert!(Config::parse(&text).is_ok_and(|parsed| parsed == config));
    assert!(Config::parse(&format!("\u{feff}# nota\r\n\r\n{text}")).is_ok());
}

#[test]
fn invalid_config_is_refused_without_leaking() {
    let key = to_hex(&[7; 32]);
    let good = format!("port=47800\ndelay=10\nforce=true\nkey={key}\n");
    assert!(Config::parse(&good).is_ok());
    let cases = [
        String::new(),
        good.replace(&key, &to_hex(&TEST_KEY)),
        good.replace(&key, &key[1..]),
        good.replace(&key, &format!("{}g", &key[1..])),
        good.replace("47800", "1023"),
        good.replace("47800", "65536"),
        good.replace("47800", "+47800"),
        good.replace("=10", "=4"),
        good.replace("=10", "=301"),
        good.replace("true", "si"),
        good.replace("port=47800\n", ""),
        good.replace("delay=10\n", ""),
        good.replace("force=true\n", ""),
        good.replace(&format!("key={key}\n"), ""),
        format!("{good}port=47800\n"),
        format!("{good}dry-run=true\n"),
        format!("{good}{key}\n"),
    ];
    for text in cases {
        let error = Config::parse(&text).err().expect(&text);
        assert!(!error.contains(&key[2..]), "{error}");
    }
}

#[test]
fn log_restarts_and_limits_rejections() {
    let path = std::env::temp_dir().join(format!("slidoff-test-{}.log", std::process::id()));
    std::fs::write(&path, vec![b'x'; MAX_SIZE as usize - 5]).unwrap();
    let log = Log::file(path.clone());
    log.line("nuovo inizio");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.ends_with("nuovo inizio\r\n") && text.len() < 100,
        "{}",
        text.len()
    );

    let now = Instant::now();
    for _ in 0..50 {
        log.reject("rifiutato", now);
    }
    log.reject("rifiutato", now + Duration::from_secs(61));
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(text.matches("rifiutato").count(), 2);
    assert!(text.contains("altri 49"));
}
