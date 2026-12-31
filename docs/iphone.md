# Slidoff sull'iPhone

Serve iOS 17 o successivo. L'iPhone deve essere collegato al Wi-Fi di casa, la stessa rete del PC.

## Abbinare

1. Sul PC, `slidoff install` o `slidoff pair` mostra un QR.
2. Inquadralo con la fotocamera e apri il link in Safari.
3. Tocca **Condividi**. In alcune versioni di iOS è nel menu con i tre puntini.
4. Scegli **Aggiungi alla schermata Home**. Se vedi "Apri come app web", lascialo attivo.
5. Apri Slidoff dalla nuova icona.
6. Elimina la pagina dalla cronologia di Safari, perché il suo indirizzo contiene la chiave. Chiudi anche la finestra con il QR.

Se Safari avvisa che la connessione non è sicura, è normale: la pagina arriva dal tuo PC senza HTTPS. La chiave non viene inviata in rete.

## Usare

Trascina il cursore fino in fondo e rilascialo. Se lo lasci prima, torna indietro e non succede nulla. Dopo il rilascio hai 10 secondi per toccare **Annulla**.

"Buonanotte" compare quando il PC ha smesso davvero di rispondere.

Con VoiceOver o una tastiera usa il pulsante "Spegni il PC", che chiede conferma.

## Se qualcosa non va

| Cosa vedi | Cosa fare |
|---|---|
| L'icona apre un errore di connessione | Il PC è spento, oppure l'iPhone non è sul Wi-Fi di casa |
| Il QR non si apre | Sul PC esegui `slidoff status`: la rete deve essere Privata e il nome deve rispondere. Poi prova il secondo QR, con l'indirizzo IP |
| "PC spento o non raggiungibile" | Controlla il Wi-Fi. L'app riprova da sola |
| L'app chiede la chiave | In Safari, nella pagina aperta dal QR, tocca "Copia chiave" e incollala nell'app |
| "Abbina di nuovo il PC" | La chiave è cambiata: elimina l'icona e ripeti l'abbinamento |
| "Windows ha rifiutato" | Forse uno spegnimento o un riavvio è già programmato sul PC |

Il primo QR usa un nome fisso, `slidoff-<nome-pc>.local`: se il router cambia l'IP del PC, l'icona continua a funzionare. Smette solo se rinomini il PC.

Se usi il QR con l'indirizzo IP, riserva quell'indirizzo al PC nelle impostazioni del router (prenotazione DHCP). Altrimenti può cambiare e l'icona smette di funzionare.
