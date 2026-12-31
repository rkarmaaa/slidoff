//! Nome fisso del PC sulla rete locale (mDNS, RFC 6762).
//!
//! L'icona sull'iPhone apre sempre lo stesso indirizzo, mentre il router può
//! cambiare l'IP del PC. Il servizio risponde quindi da sé a un nome proprio,
//! con l'IP che il PC ha in quel momento. Il nome di Windows (`<pc>.local`) non
//! basta: comprende anche gli indirizzi di VPN e IPv6, dove Slidoff non risponde.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, Type};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const PORT: u16 = 5353;
/// Breve, così un IP vecchio non resta a lungo nella memoria dell'iPhone.
const TTL: u32 = 60;
/// Ogni quanto si controlla se gli indirizzi del PC sono cambiati.
const REFRESH: Duration = Duration::from_secs(15);
/// Ogni quanto si ricomincia da capo. Dopo una sospensione o un cavo staccato
/// Windows può smettere di consegnare le domande anche se l'IP è lo stesso.
const RENEW: Duration = Duration::from_secs(60);
/// Attesa quando la rete non è pronta, per esempio all'avvio del PC.
const RETRY: Duration = Duration::from_secs(5);

const TYPE_A: u16 = 1;
const TYPE_NSEC: u16 = 47;
const CLASS_IN: u16 = 1;
/// In una domanda chiede risposta diretta, in una risposta svuota la cache.
const TOP_BIT: u16 = 0x8000;

/// Etichetta mDNS del PC, senza `.local`: solo lettere, cifre e trattini,
/// perché altri caratteri (come `_`) non sono validi in un indirizzo web.
pub fn label(computer: &str) -> String {
    let mut label = String::from("slidoff");
    let clean = computer.to_ascii_lowercase();
    for part in clean.split(|c: char| !c.is_ascii_alphanumeric()) {
        if !part.is_empty() {
            label.push('-');
            label.push_str(part);
        }
    }
    label.truncate(63);
    label.trim_end_matches('-').to_owned()
}

/// Avvia il risponditore in un thread. Se la rete non è pronta riprova da solo.
pub fn start(computer: &str) {
    let computer = computer.to_owned();
    let _ = thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            let label = label(&computer);
            loop {
                if respond(&computer, &label).is_err() {
                    thread::sleep(RETRY);
                }
            }
        });
}

/// Indirizzi privati attuali del PC, da tutte le schede.
fn addresses(computer: &str) -> Vec<Ipv4Addr> {
    let Ok(found) = (computer, 0).to_socket_addrs() else {
        return Vec::new();
    };
    let mut found: Vec<Ipv4Addr> = found
        .filter_map(|address| match address.ip() {
            IpAddr::V4(ip) if ip.is_private() => Some(ip),
            _ => None,
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

fn open() -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // La porta è condivisa con Windows e con i browser.
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into())?;
    socket.set_multicast_ttl_v4(255)?;
    Ok(socket.into())
}

/// Risponde finché gli indirizzi non cambiano, al massimo per `RENEW`.
fn respond(computer: &str, label: &str) -> std::io::Result<()> {
    let current = addresses(computer);
    if current.is_empty() {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    let socket = open()?;
    for ip in &current {
        let _ = socket.join_multicast_v4(&GROUP, ip);
        // Annuncia l'indirizzo a chi ne ricorda uno vecchio.
        let _ = multicast(&socket, *ip, &answer(label, *ip, None));
    }
    let opened = Instant::now();
    let mut checked = opened;
    let mut buffer = [0u8; 9000];
    loop {
        if opened.elapsed() >= RENEW {
            return Ok(());
        }
        if checked.elapsed() >= REFRESH {
            if addresses(computer) != current {
                return Ok(());
            }
            checked = Instant::now();
        }
        socket.set_read_timeout(Some(REFRESH))?;
        let (size, sender) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(e) => match e.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut => continue,
                // Pacchetto troppo grande o risposta ICMP a un invio precedente.
                _ if matches!(e.raw_os_error(), Some(10040 | 10052 | 10054)) => continue,
                _ => return Err(e),
            },
        };
        let Some(question) = find_question(&buffer[..size], label) else {
            continue;
        };
        let Some(ip) = address_towards(sender, &current) else {
            continue;
        };
        if sender.port() != PORT {
            // Client DNS semplice: vuole l'id e la domanda nella risposta.
            let _ = socket.send_to(&answer(label, ip, Some(&question)), sender);
            continue;
        }
        let packet = answer(label, ip, None);
        if question.unicast {
            let _ = socket.send_to(&packet, sender);
        }
        let _ = multicast(&socket, ip, &packet);
    }
}

fn multicast(socket: &UdpSocket, from: Ipv4Addr, packet: &[u8]) -> std::io::Result<()> {
    SockRef::from(socket).set_multicast_if_v4(&from)?;
    socket.send_to(packet, (GROUP, PORT)).map(|_| ())
}

/// Indirizzo del PC sulla rete di chi chiede. `connect` su UDP non invia nulla.
fn address_towards(sender: SocketAddr, own: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(sender).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if own.contains(&ip) => Some(ip),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
struct Question {
    id: u16,
    kind: u16,
    unicast: bool,
}

/// Cerca nel pacchetto una domanda sul nostro nome.
fn find_question(packet: &[u8], label: &str) -> Option<Question> {
    let word = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
    // Bit QR e opcode a zero: è una domanda normale.
    if word(2)? & 0xF800 != 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..word(4)? {
        let (name, next) = read_name(packet, at)?;
        let (kind, class) = (word(next)?, word(next + 2)?);
        at = next + 4;
        let ours = name.len() == 2
            && name[0].eq_ignore_ascii_case(label.as_bytes())
            && name[1].eq_ignore_ascii_case(b"local");
        if ours && matches!(class & !TOP_BIT, CLASS_IN | 255) {
            return Some(Question {
                id: word(0)?,
                kind,
                unicast: class & TOP_BIT != 0,
            });
        }
    }
    None
}

/// Legge un nome, anche compresso, e la posizione che lo segue.
fn read_name(packet: &[u8], start: usize) -> Option<(Vec<&[u8]>, usize)> {
    let (mut at, mut end, mut labels) = (start, None, Vec::new());
    // Il limite ferma i puntatori circolari.
    for _ in 0..128 {
        let length = *packet.get(at)? as usize;
        match length {
            0 => return Some((labels, end.unwrap_or(at + 1))),
            1..=63 => {
                labels.push(packet.get(at + 1..at + 1 + length)?);
                at += 1 + length;
            }
            192.. => {
                end.get_or_insert(at + 2);
                at = (length & 0x3F) << 8 | *packet.get(at + 1)? as usize;
            }
            _ => return None,
        }
    }
    None
}

/// Risposta con l'indirizzo. Il record NSEC dichiara che il nome ha solo
/// indirizzi IPv4: senza, l'iPhone aspetterebbe invano quello IPv6.
fn answer(label: &str, ip: Ipv4Addr, plain: Option<&Question>) -> Vec<u8> {
    let mut name = vec![label.len() as u8];
    name.extend(label.as_bytes());
    name.extend(b"\x05local\0");

    let mut packet = Vec::with_capacity(160);
    let push = |packet: &mut Vec<u8>, words: &[u16]| {
        words.iter().for_each(|w| packet.extend(w.to_be_bytes()));
    };
    let id = plain.map_or(0, |question| question.id);
    push(&mut packet, &[id, 0x8400, plain.is_some() as u16, 1, 0, 1]);
    if let Some(question) = plain {
        packet.extend(&name);
        push(&mut packet, &[question.kind, CLASS_IN]);
    }
    let class = CLASS_IN | if plain.is_none() { TOP_BIT } else { 0 };

    let mut nsec = name.clone();
    nsec.extend([0, 1, 0x40]); // blocco 0, un byte, solo il tipo A
    for (kind, data) in [(TYPE_A, &ip.octets()[..]), (TYPE_NSEC, &nsec[..])] {
        packet.extend(&name);
        push(&mut packet, &[kind, class]);
        packet.extend(TTL.to_be_bytes());
        push(&mut packet, &[data.len() as u16]);
        packet.extend(data);
    }
    packet
}

/// Chiede il nome alla rete come farebbe l'iPhone. Serve a `slidoff status`.
pub fn lookup(computer: &str, wait: Duration) -> Option<Ipv4Addr> {
    let label = label(computer);
    let own = addresses(computer);
    let mut query = vec![0x51, 0x1D, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.len() as u8];
    query.extend(label.as_bytes());
    query.extend(b"\x05local\0\0\x01\0\x01");
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let deadline = Instant::now() + wait;
    let mut buffer = [0u8; 1500];
    while Instant::now() < deadline {
        for ip in &own {
            let _ = multicast(&socket, *ip, &query);
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        if let Ok((size, _)) = socket.recv_from(&mut buffer) {
            let reply = &buffer[..size];
            let answer = |ip: &&Ipv4Addr| reply.windows(4).any(|w| w == ip.octets());
            if reply.starts_with(&[0x51, 0x1D, 0x84]) {
                return own.iter().find(answer).copied();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[u8], kind: u16, class: u16) -> Vec<u8> {
        let mut packet = vec![0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.extend(name);
        packet.extend(kind.to_be_bytes());
        packet.extend(class.to_be_bytes());
        packet
    }

    #[test]
    fn labels_are_valid_host_names() {
        assert_eq!(label("THE_BIG_BOY"), "slidoff-the-big-boy");
        assert_eq!(label("pc"), "slidoff-pc");
        assert_eq!(label("-è_"), "slidoff");
        assert!(label(&"a".repeat(80)).len() <= 63);
    }

    #[test]
    fn answers_only_to_its_name() {
        let ours = b"\x0aSLIDOFF-pc\x05local\0";
        let found = find_question(&query(ours, 255, 0x8001), "slidoff-pc").unwrap();
        assert!(found.unicast && found.id == 7 && found.kind == 255);
        assert!(find_question(&query(b"\x02pc\x05local\0", 1, 1), "slidoff-pc").is_none());
        let mut response = query(ours, 1, 1);
        response[2] = 0x84;
        assert!(find_question(&response, "slidoff-pc").is_none());
    }

    #[test]
    fn second_question_may_be_compressed() {
        let mut packet = query(b"\x03foo\x05local\0", 1, 1);
        packet[5] = 2;
        packet.extend(b"\x0aslidoff-pc\xC0\x10\0\x1c\0\x01");
        assert_eq!(find_question(&packet, "slidoff-pc").unwrap().kind, 28);
    }

    #[test]
    fn broken_packets_are_ignored() {
        let good = query(b"\x0aslidoff-pc\x05local\0", 1, 1);
        for end in 0..good.len() {
            assert!(find_question(&good[..end], "slidoff-pc").is_none());
        }
        // Puntatore che rimanda a se stesso.
        assert!(find_question(&query(b"\xC0\x0C", 1, 1), "slidoff-pc").is_none());
    }

    #[test]
    fn answer_layout() {
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let packet = answer("slidoff-pc", ip, None);
        assert_eq!(packet[..12], [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 1]);
        let (name, at) = read_name(&packet, 12).unwrap();
        assert_eq!(name, [&b"slidoff-pc"[..], b"local"]);
        assert_eq!(
            packet[at..at + 14],
            [0, 1, 0x80, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 50]
        );
    }
}
