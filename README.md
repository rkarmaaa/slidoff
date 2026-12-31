<div align="center">

<img src="web/icon.svg" width="120" alt="">

# Slidoff

**Scorri sull'iPhone e il PC si spegne.**

Un servizio Windows da meno di 500 KB e una pagina con uno slider.<br>
Niente cloud, account, abbonamenti o certificati da rinnovare.

<img src="docs/img/demo.gif" width="260" alt="Il cursore scorre, il display a punti passa da ON al conto alla rovescia, poi lo spegnimento viene annullato">

</div>

## Come funziona

Il PC serve una pagina web nella rete di casa. La aggiungi alla schermata Home dell'iPhone e la usi come un'app: scorri fino in fondo, rilasci e parte un conto alla rovescia di 10 secondi. Se cambi idea, tocchi **Annulla**.

<img src="docs/img/stati.png" alt="Cinque schermate: pronto, gesto a metà, soglia superata, conto alla rovescia, annullato">

- **Sempre pronto.** Parte con Windows, anche prima del login.
- **Leggero.** 0 ms di CPU e 1,4 MB di memoria a riposo.
- **Prudente.** Uno sfioramento non basta: conta solo il gesto completo.
- **Si aggiorna da solo.** Quando aggiorni il PC, l'app sull'iPhone prende la nuova versione alla riapertura.
- **Accessibile.** Funziona con VoiceOver, tastiera, testo ingrandito e Riduci movimento.

> [!WARNING]
> Per impostazione predefinita lo spegnimento chiude i programmi senza chiedere: **il lavoro non salvato va perso**. Puoi annullare dall'iPhone o dalla notifica che compare sul PC.

## Installazione

Servono Windows 11, un iPhone con iOS 17 o successivo e [Rust](https://rustup.rs) con gli strumenti di compilazione MSVC.

```powershell
git clone https://github.com/rkarmaaa/slidoff.git
cd slidoff
cargo build --release
```

Poi, nella stessa cartella ma in un terminale **aperto come amministratore**:

```powershell
.\target\x86_64-pc-windows-msvc\release\slidoff.exe install
```

Inquadra il QR con la fotocamera e aggiungi la pagina alla Home. I passaggi sono nella [guida per iPhone](docs/iphone.md).

La rete deve avere il profilo **Privato**: su una rete Pubblica l'iPhone non raggiunge il PC. Per aggiornare, ricompila e riesegui `install`: la chiave resta la stessa.

## Accendere il PC e widget

La pagina arriva dal PC, quindi da sola non può accenderlo. Con due app gratuite puoi avere un widget che mostra lo stato, spegne il PC e lo accende via Wake-on-LAN: [guida al widget](docs/widget.md).

## Comandi

Dopo l'installazione il programma è in `C:\Program Files\Slidoff\slidoff.exe`.

| Comando | Effetto |
|---|---|
| `slidoff install` | Installa o aggiorna, mantenendo la chiave |
| `slidoff pair` | Mostra di nuovo il QR |
| `slidoff rekey` | Crea una chiave nuova e invalida la vecchia |
| `slidoff status` | Stato di servizio, porta, rete, firewall e notifica |
| `slidoff uninstall` | Rimuove servizio, notifica, regole del firewall e file |
| `slidoff run --dry-run` | Prova in console, senza spegnere davvero. Con `--notify` prova anche l'avviso sul PC |

Tutti tranne `run` richiedono un terminale amministratore.

### Annullare dal PC

Durante il conto alla rovescia Windows mostra una notifica con **Annulla spegnimento**, e l'iPhone segnala che è stato fermato dal PC. Con Non disturbare, un gioco a schermo intero o le notifiche disattivate compare invece una finestra con **Annulla**.

La mostra `slidoff notify`, un processo senza privilegi avviato a ogni accesso dall'attività pianificata `Slidoff`. Se non è attivo, per esempio prima dell'accesso, il conto alla rovescia lo fa Windows con il suo avviso: in quel caso si annulla con `shutdown /a`.

## Configurazione

`C:\ProgramData\Slidoff\slidoff.conf`, modificabile come amministratore:

| Voce | Predefinito | Valori |
|---|---|---|
| `port` | `47800` | da 1024 a 65535 |
| `delay` | `10` | secondi prima dello spegnimento, da 5 a 300 |
| `force` | `true` | `false` non chiude i programmi con lavoro non salvato, che però possono bloccare lo spegnimento |
| `key` | casuale | da cambiare solo con `slidoff rekey` |

Dopo una modifica esegui `slidoff install`, che aggiorna anche il firewall. Se cambi la porta devi abbinare di nuovo l'iPhone. Con una configurazione non valida il servizio non parte e scrive il motivo in `slidoff.log`, nella stessa cartella.

## Sicurezza

La chiave a 256 bit è solo sul PC, nel QR e sull'iPhone, e non viene mai inviata in rete. L'iPhone dimostra di conoscerla così:

```mermaid
sequenceDiagram
    participant I as iPhone
    participant P as PC
    I->>P: GET /v1/nonce
    P-->>I: codice monouso, valido 30 secondi
    I->>P: POST /v1/off/codice/HMAC-SHA256(chiave, "off:codice")
    P-->>I: ok, spegnimento tra 10 secondi
```

Il servizio gira con l'account limitato `LocalService`, accetta solo indirizzi privati e il firewall lo apre alla sola rete locale: la porta TCP di Slidoff e la UDP 5353, con cui l'iPhone trova il PC per nome (mDNS).

<details>
<summary><b>Rischi accettati</b></summary>

- Il traffico non è cifrato: chi osserva la rete vede che è stato chiesto uno spegnimento, ma non la chiave.
- Chi riesce ad alterare attivamente il traffico nella rete può modificare la pagina e rubare la chiave. Potrebbe spegnere il PC finché non esegui `slidoff rekey`, ma non leggere file o eseguire comandi.
- Un dispositivo nella rete può saturare il servizio e impedirne l'uso per un po', ma non spegnere il PC.
- Chi apre la pagina nella rete vede il nome del PC e il ritardo impostato.
- Chi ha l'iPhone sbloccato può spegnere il PC. Se lo perdi, esegui `slidoff rekey`.
- La chiave è nell'indirizzo aperto in Safari e può finire nella cronologia sincronizzata: dopo l'abbinamento elimina quella voce.
- Il QR contiene la chiave: non fotografarlo né condividerlo, e chiudi la finestra dopo l'uso.

</details>

## Sviluppo

```powershell
cargo test
cargo build --release
node tests/web.mjs
node tests/widget.mjs
```

I test Rust coprono protocollo, server e configurazione. Gli altri provano la pagina in Microsoft Edge e lo script del widget, e richiedono Node 22 o successivo. Nessuno può spegnere il PC.

Per vedere l'app senza rischi usa `slidoff run --dry-run`: crea una chiave nuova a ogni avvio e accetta `--port N`. Se Windows chiede di consentire l'accesso alla rete e rifiuti, blocca quell'eseguibile e l'iPhone non raggiunge la prova. La versione installata non ne risente.

| Misura | Valore | Limite |
|---|---|---|
| CPU aggiunta in 10 minuti a riposo | 0 ms | 0 ms |
| Memoria privata a riposo | 1,4 MB | 3 MB |
| Thread a riposo | da 1 a 2 | 4 |
| `slidoff.exe` | 472 KB | 500 KB |
| Pagina | 28 KB | 30 KB |

CPU, memoria e thread sono misurati con `run --dry-run`; il servizio installato va ancora misurato.

<details>
<summary><b>Collaudo manuale</b></summary>

Da completare su PC e iPhone reali.

Prova sull'iPhone (M0), possibile anche con `slidoff run --dry-run`:

- [ ] La pagina si apre con `slidoff-<nome-pc>.local`, anche dopo un cambio di IP del PC
- [ ] Dalla schermata Home si apre a tutto schermo
- [ ] La chiave resta dopo l'aggiunta alla Home, la chiusura e il riavvio dell'iPhone
- [ ] Lo slider è fluido e la pagina non scorre durante il gesto

La pagina verifica da sola il vettore di test a ogni apertura: se non coincide mostra "iPhone non compatibile".

Con il servizio installato:

- [ ] Funziona dopo un riavvio, prima del login
- [ ] Funziona a schermo bloccato
- [ ] Lo slider rilasciato prima della soglia non invia nulla
- [ ] Annulla dall'app ferma lo spegnimento
- [ ] L'app è utilizzabile con VoiceOver e Riduci movimento
- [ ] `shutdown /a` annulla durante l'attesa
- [ ] Si spegne con un documento non salvato aperto, se `force=true`
- [ ] Un utente non amministratore non può leggere `slidoff.conf`
- [ ] Con la rete Pubblica la porta non è raggiungibile dall'iPhone
- [ ] Dopo `rekey` l'app chiede un nuovo abbinamento
- [ ] `uninstall` non lascia servizio, regola del firewall o file
- [ ] I limiti di CPU e memoria sono rispettati anche dal servizio installato

</details>

## Licenza

[MIT](LICENSE)
