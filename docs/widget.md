# Accendere il PC e widget

Tutto gratis e senza rinnovi. Servono due app dall'App Store: **Scriptable** e un'app Wake-on-LAN che offra un'azione in Comandi, per esempio WakeyToo o Wake Me Up. Controlla nella scheda dell'app che non chieda abbonamenti.

## 1. Preparare il PC

1. Nel BIOS disattiva **ErP** e, se presente, attiva **Wake on LAN**. I nomi possono variare con la versione.
2. Con una scheda di rete Intel controlla che **Enable PME** sia attivo, altrimenti il PC può non svegliarsi da spento. In un terminale amministratore (la rete si interrompe per qualche secondo):

```powershell
Set-NetAdapterAdvancedProperty -Name Ethernet -RegistryKeyword EnablePME -RegistryValue 1
```

3. In PowerShell leggi l'indirizzo MAC della scheda di rete:

```powershell
Get-NetAdapter -Name Ethernet | Select-Object MacAddress
```

Il PC deve restare collegato alla corrente e al router con il cavo.

## 2. Accendere dall'iPhone

1. Nell'app Wake-on-LAN aggiungi il PC con il suo indirizzo MAC.
2. Spegni il PC e prova ad accenderlo dall'app. Se non funziona, ricontrolla il BIOS.
3. In **Comandi** crea un comando chiamato esattamente `Accendi PC` con l'azione di quell'app.

## 3. Widget

1. In Scriptable crea uno script chiamato `Slidoff` e incolla il contenuto di `iphone/slidoff-widget.js`.
2. Avvialo e incolla l'indirizzo completo mostrato da `slidoff pair`. Consenti l'accesso alla rete locale. L'indirizzo resta nel Portachiavi dell'iPhone.
3. Aggiungi alla Home un widget piccolo di Scriptable, tienilo premuto, scegli Modifica widget e seleziona `Slidoff`.

Toccando il widget, a PC acceso l'app chiede conferma e lo spegne. A PC spento avvia `Accendi PC`.

Lo stato mostrato è quello dell'ora indicata: iOS decide quando aggiornare i widget. Al tocco viene sempre ricontrollato.
