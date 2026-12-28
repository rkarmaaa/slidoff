// Slidoff: widget per l'app gratuita Scriptable.
//
// Nel widget mostra se il PC è acceso. Toccandolo, a PC acceso chiede
// conferma e lo spegne; a PC spento avvia il Comando rapido qui sotto.
// La chiave non è in questo file: si incolla una volta e resta nel Portachiavi.

const WAKE_SHORTCUT = 'Accendi PC';
const LINK = 'slidoff.link';

const COLORS = { back: '#1c1c1f', dim: '#323237', lit: '#ffffff', soft: '#adadb3', red: '#ff5147' };
const GLYPHS = { O: 'ehhhhhe', N: 'hhpljhh', F: 'vgguggg', '?': 'eh12404' };

// ------------------------------------------------------------ HMAC-SHA256

const ROUND = ('428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 ' +
  'd807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 ' +
  'e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da ' +
  '983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 ' +
  '27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 ' +
  'a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 ' +
  '19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 ' +
  '748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2').split(' ').map(x => parseInt(x, 16));

function sha256(bytes) {
  const size = (bytes.length + 72) & ~63;
  const data = new Uint8Array(size);
  data.set(bytes);
  data[bytes.length] = 128;
  const view = new DataView(data.buffer);
  view.setUint32(size - 4, bytes.length * 8);
  const h = Uint32Array.of(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19);
  const w = new Uint32Array(64);
  const turn = (x, n) => (x >>> n) | (x << (32 - n));
  for (let at = 0; at < size; at += 64) {
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i++) {
      if (i < 16) w[i] = view.getUint32(at + i * 4);
      else {
        const x = w[i - 15], y = w[i - 2];
        w[i] = w[i - 16] + w[i - 7] + (turn(x, 7) ^ turn(x, 18) ^ (x >>> 3)) + (turn(y, 17) ^ turn(y, 19) ^ (y >>> 10));
      }
      const s = (k + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + ((e & f) ^ (~e & g)) + ROUND[i] + w[i]) | 0;
      const t = ((turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      k = g; g = f; f = e; e = (d + s) | 0; d = c; c = b; b = a; a = (s + t) | 0;
    }
    [a, b, c, d, e, f, g, k].forEach((x, i) => { h[i] += x; });
  }
  const out = new DataView(new ArrayBuffer(32));
  h.forEach((x, i) => out.setUint32(i * 4, x));
  return new Uint8Array(out.buffer);
}

function hmac(keyHex, message) {
  const text = Array.from(message, c => c.charCodeAt(0));
  const inner = new Uint8Array(64 + text.length).fill(0x36, 0, 64);
  const outer = new Uint8Array(96).fill(0x5c, 0, 64);
  for (let i = 0; i < 32; i++) {
    const byte = parseInt(keyHex.slice(i * 2, i * 2 + 2), 16);
    inner[i] ^= byte;
    outer[i] ^= byte;
  }
  inner.set(text, 64);
  outer.set(sha256(inner), 64);
  return Array.from(sha256(outer), b => b.toString(16).padStart(2, '0')).join('');
}

// ------------------------------------------------------------------- rete

// Restituisce stato 0 se il PC non risponde.
async function call(base, path, method = 'GET') {
  const request = new Request(base + path);
  request.method = method;
  request.timeoutInterval = 3;
  request.allowInsecureRequest = true; // HTTP in LAN: la chiave non viaggia mai
  try {
    const text = await request.loadString();
    return { status: request.response.statusCode, text };
  } catch (error) {
    return { status: 0, text: '' };
  }
}

const isOn = async pc => (await call(pc.base, '/v1/ping')).text === 'slidoff';

// Restituisce lo stato HTTP, 0 se la risposta si è persa, -1 se non è partito.
async function command(pc, action) {
  const nonce = await call(pc.base, '/v1/nonce');
  if (nonce.status !== 200 || !/^[0-9a-f]{32}$/.test(nonce.text)) return -1;
  const proof = hmac(pc.key, `${action}:${nonce.text}`);
  return (await call(pc.base, `/v1/${action}/${nonce.text}/${proof}`, 'POST')).status;
}

// ------------------------------------------------------------ abbinamento

function parseLink(text) {
  const found = /^(http:\/\/[^/\s#]+)\/#k=([0-9a-f]{64})$/i.exec((text || '').trim());
  return found && { base: found[1], key: found[2].toLowerCase() };
}

async function ask(title, message, buttons, destructive) {
  const alert = new Alert();
  alert.title = title;
  alert.message = message;
  for (const button of buttons) {
    if (button === destructive) alert.addDestructiveAction(button);
    else alert.addAction(button);
  }
  alert.addCancelAction('Chiudi');
  return alert.presentSheet();
}

async function pair() {
  const alert = new Alert();
  alert.title = 'Abbina il PC';
  alert.message = 'Incolla l’indirizzo completo mostrato da "slidoff pair", quello che finisce con #k= e la chiave.';
  alert.addTextField('http://…');
  alert.addAction('Abbina');
  alert.addCancelAction('Annulla');
  if (await alert.presentAlert() !== 0) return null;
  const link = alert.textFieldValue(0);
  if (!parseLink(link)) {
    await ask('Indirizzo non valido', 'Copialo per intero e riprova.', []);
    return null;
  }
  Keychain.set(LINK, link.trim());
  return parseLink(link);
}

// ----------------------------------------------------------------- widget

function drawMatrix(text, color) {
  const columns = 19, rows = 9, step = 16;
  const context = new DrawContext();
  context.size = new Size(columns * step, rows * step);
  context.opaque = false;
  context.respectScreenScale = true;
  const left = (columns - text.length * 6 + 1) / 2;
  for (let x = 0; x < columns; x++) {
    for (let y = 0; y < rows; y++) {
      const letter = GLYPHS[text[Math.floor((x - left) / 6)]];
      const column = (x - left) % 6;
      const lit = letter && x >= left && column < 5 && y > 0 && y < 8 &&
        (parseInt(letter[y - 1], 32) >> (4 - column)) & 1;
      context.setFillColor(new Color(lit ? color : COLORS.dim));
      context.fillEllipse(new Rect(x * step + 2, y * step + 2, step - 4, step - 4));
    }
  }
  return context.getImage();
}

function buildWidget(pc, on) {
  const widget = new ListWidget();
  widget.backgroundColor = new Color(COLORS.back);
  widget.url = `scriptable:///run/${encodeURIComponent(Script.name())}`;
  // Solo una richiesta: è iOS a decidere quando aggiornare davvero.
  widget.refreshAfterDate = new Date(Date.now() + 15 * 60 * 1000);
  widget.addImage(drawMatrix(!pc ? '?' : on ? 'ON' : 'OFF', COLORS.lit));
  widget.addSpacer();
  const title = widget.addText(!pc ? 'Tocca per abbinare' : on ? 'PC acceso' : 'PC non raggiungibile');
  title.font = Font.mediumSystemFont(13);
  title.textColor = new Color(COLORS.lit);
  const now = new Date();
  const time = widget.addText(`alle ${now.getHours()}:${String(now.getMinutes()).padStart(2, '0')}`);
  time.font = Font.regularMonospacedSystemFont(11);
  time.textColor = new Color(COLORS.soft);
  return widget;
}

// ----------------------------------------------------------------- azioni

async function turnOff(pc) {
  if (await ask('Spegnere il PC?', 'Il lavoro non salvato va perso.', ['Spegni'], 'Spegni') !== 0) return;
  const status = await command(pc, 'off');
  if (status === 200 || status === 0) {
    const message = status === 200
      ? 'Il PC si spegne tra pochi secondi.'
      : 'La risposta non è arrivata: il PC potrebbe spegnersi tra poco.';
    if (await ask('Spegnimento', message, ['Annulla spegnimento']) !== 0) return;
    const cancelled = await command(pc, 'cancel');
    await ask(cancelled === 200 ? 'Annullato' : 'Non annullato',
      cancelled === 200 ? 'Il PC resta acceso.' : 'Lo spegnimento è già iniziato o il PC non risponde.', []);
  } else if (status === 403) {
    if (await ask('Chiave non valida', 'La chiave del PC è cambiata.', ['Abbina di nuovo']) === 0) await pair();
  } else if (status === -1) {
    await ask('Comando non inviato', 'Il PC non ha risposto.', []);
  } else {
    await ask('Windows ha rifiutato', 'Forse uno spegnimento è già programmato.', []);
  }
}

async function turnOn() {
  const choice = await ask('Il PC non risponde', 'È spento, oppure l’iPhone non è sulla rete di casa.', ['Accendi']);
  if (choice === 0) Safari.open(`shortcuts://run-shortcut?name=${encodeURIComponent(WAKE_SHORTCUT)}`);
}

let pc = Keychain.contains(LINK) ? parseLink(Keychain.get(LINK)) : null;
if (config.runsInWidget) {
  Script.setWidget(buildWidget(pc, pc ? await isOn(pc) : false));
} else {
  if (!pc) pc = await pair();
  if (pc) await (await isOn(pc) ? turnOff(pc) : turnOn());
}
Script.complete();
