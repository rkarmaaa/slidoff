// Test della web app in un browser vero (Microsoft Edge senza finestra),
// contro `slidoff run --dry-run`. Nessuna dipendenza: serve solo Node 22+.
//
//   cargo build --release
//   node tests/web.mjs [cartella per le schermate]

import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { strict as assert } from 'node:assert';

const EXE = 'target/x86_64-pc-windows-msvc/release/slidoff.exe';
const EDGE = [process.env['ProgramFiles(x86)'], process.env.ProgramFiles]
  .map(folder => `${folder}\\Microsoft\\Edge\\Application\\msedge.exe`).find(existsSync);
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const wait = ms => new Promise(done => setTimeout(done, ms));
const children = [];

async function until(what, test, limit = 8000) {
  const end = Date.now() + limit;
  for (;;) {
    const value = await test();
    if (value) return value;
    if (Date.now() > end) throw new Error(`tempo scaduto: ${what}`);
    await wait(30);
  }
}

let nextPort = 48000 + process.pid % 1000 * 15;
async function startServer() {
  const port = nextPort++;
  const child = spawn(EXE, ['run', '--dry-run', '--port', port], { stdio: ['ignore', 'pipe', 'inherit'] });
  children.push(child);
  let output = '';
  child.stdout.on('data', data => { output += data; });
  await until('avvio del server', () => output.includes('In ascolto'));
  const key = /#k=([0-9a-f]{64})/.exec(output)[1];
  return { child, key, output: () => output, base: `http://127.0.0.1:${port}/` };
}

// ---------------------------------------------------------- browser via CDP

const profile = mkdtempSync(join(tmpdir(), 'slidoff-edge-'));
const edge = spawn(EDGE, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--disable-extensions', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
children.push(edge);
const socketUrl = await new Promise((done, fail) => {
  let text = '';
  edge.stderr.on('data', data => {
    text += data;
    const found = /DevTools listening on (\S+)/.exec(text);
    if (found) done(found[1]);
  });
  setTimeout(() => fail(new Error('Edge non risponde')), 20000).unref();
});
const socket = new WebSocket(socketUrl);
await new Promise(done => { socket.onopen = done; });
let lastId = 0;
const waiting = new Map();
const listeners = [];
socket.onmessage = ({ data }) => {
  const message = JSON.parse(data);
  if (message.id) {
    const { done, fail } = waiting.get(message.id);
    waiting.delete(message.id);
    message.error ? fail(new Error(message.error.message)) : done(message.result);
  } else listeners.forEach(listener => listener(message));
};
const cdp = (method, params = {}, sessionId) => new Promise((done, fail) => {
  waiting.set(++lastId, { done, fail });
  socket.send(JSON.stringify({ id: lastId, method, params, sessionId }));
});

/* Eseguito prima della pagina: finge la schermata Home, accelera i ping,
   permette di spostare l'orologio e di alterare le risposte del server. */
function prepare(standalone) {
  Object.defineProperty(navigator, 'standalone', { value: standalone });
  window.skew = 0;
  window.fake = {};
  window.requests = [];
  const now = Date.now.bind(Date), every = setInterval, real = fetch;
  Date.now = () => now() + window.skew;
  window.setInterval = (work, ms) => every(work, ms === 5000 ? 250 : ms);
  window.fetch = async (path, options) => {
    if (path !== '/v1/ping') window.requests.push(path.split('/')[2]);
    const answer = window.fake[path.split('/')[2]];
    if (answer === undefined) return real(path, options);
    if (answer === 'drop-after') await real(path, options);
    if (typeof answer === 'string') throw new TypeError('rete');
    return new Response(answer.text ?? '', { status: answer.status });
  };
}

async function open(url, { standalone = true, reduced = false, width = 390, height = 844 } = {}) {
  // Un contesto per pagina: localStorage separato, come app diverse.
  const { browserContextId } = await cdp('Target.createBrowserContext');
  const { targetId } = await cdp('Target.createTarget', { url: 'about:blank', browserContextId });
  const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
  const send = (method, params) => cdp(method, params, sessionId);
  const errors = [];
  listeners.push(message => {
    if (message.sessionId !== sessionId) return;
    if (message.method === 'Runtime.exceptionThrown') errors.push(message.params.exceptionDetails.exception?.description);
    if (message.method === 'Log.entryAdded' && message.params.entry.source === 'security') errors.push(message.params.entry.text);
  });
  await Promise.all([send('Runtime.enable'), send('Log.enable'), send('Page.enable')]);
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 2, mobile: true });
  await send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  await send('Emulation.setFocusEmulationEnabled', { enabled: true });
  if (reduced) await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `(${prepare})(${standalone})` });
  const page = {
    errors, send,
    async run(code) {
      const { result, exceptionDetails } = await send('Runtime.evaluate', { expression: code, awaitPromise: true, returnByValue: true });
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
      return result.value;
    },
    async go(to) {
      await send('Page.navigate', { url: to });
      await until('caricamento', () => page.run('document.readyState === "complete" && typeof start === "function"').catch(() => false));
    },
    async state(name) {
      await until(`stato ${name}`, () => page.run(`document.body.dataset.state === '${name}'`));
      // In ogni stato, tranne durante l'invio, il display deve mostrare qualcosa.
      if (name === 'sending') return;
      await until(`display acceso in ${name}`, () => page.run(`columns.every(column => column.style.opacity === '1') && lights.some(light => light.style.opacity === '1')`));
    },
    seen: text => until(`testo "${text}"`, () => page.run(`document.body.innerText.includes(${JSON.stringify(text)})`)),
    touch: (type, ...points) => send('Input.dispatchTouchEvent', { type, touchPoints: points.map(([x, y, id = 0]) => ({ x, y, id })) }),
    async slide(share, release = true) {
      // Un gesto nuovo parte da un cursore fermo, non da uno che sta tornando indietro.
      await until('cursore fermo', () => page.run('new DOMMatrixReadOnly(getComputedStyle(knob).transform).m41 === 0'));
      const { x, y, travel: length } = await page.run(`(() => { const r = knob.getBoundingClientRect(); return { x: r.x + 32, y: r.y + 32, travel: travel() }; })()`);
      await page.touch('touchStart', [x, y]);
      for (let i = 1; i <= 10; i++) await page.touch('touchMove', [x + length * share * i / 10, y]);
      // Il browser raggruppa i movimenti per fotogramma: si aspetta che arrivino.
      await page.run('new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))');
      if (release) await page.touch('touchEnd');
      return { x, y, length };
    },
    async shot(name) {
      if (!shots) return;
      await wait(900);
      const { data } = await send('Page.captureScreenshot', { format: 'png' });
      writeFileSync(join(shots, `${name}.png`), Buffer.from(data, 'base64'));
    }
  };
  await page.go(url);
  return page;
}

// -------------------------------------------------------------------- prove

const only = process.argv[3];
const tests = {
  async 'vettore di test in JavaScript'(server) {
    const page = await open(server.base + '#k=' + server.key);
    const key = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
    const nonce = '00112233445566778899aabbccddeeff';
    assert.equal(await page.run(`hmac('${key}', 'off:${nonce}')`), '9f7c9356ab7a2fd85b425e822772af9c2c22039137990b2fb78593da67ee4880');
    assert.equal(await page.run(`hmac('${key}', 'cancel:${nonce}')`), '46d52b0e468d5c9da74e9434f3aeb6a8c0aa71d351695e6559d23071441c06b8');
    // SHA-256 su lunghezze che attraversano i confini dei blocchi.
    const { createHash } = await import('node:crypto');
    for (const size of [0, 1, 55, 56, 63, 64, 119, 120, 200]) {
      const expected = createHash('sha256').update(Buffer.alloc(size, 97)).digest('hex');
      assert.equal(await page.run(`Array.from(sha256(new Uint8Array(${size}).fill(97)), b => b.toString(16).padStart(2, '0')).join('')`), expected, `${size} byte`);
    }
    return page;
  },

  async 'pronto, spegnimento, annullamento'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    await page.seen('Acceso');
    assert.equal(await page.run(`lights.filter(light => light.style.opacity === '1').length`), 33, 'ON sul display');
    await page.shot('1-pronto');
    await page.slide(1);
    await page.state('countdown');
    await page.seen('Si spegne tra');
    // Le lettere spente dal gesto non riappaiono mentre entrano le cifre.
    assert.equal(await page.run('drawn'), '10');
    await page.shot('3-conto');
    assert.deepEqual(await page.run('requests'), ['nonce', 'off']);
    assert.match(server.output(), /\[DRY-RUN\] Il PC si spegnerebbe/);
    await page.run(`$('cancel').click()`);
    await page.state('cancelled');
    await page.shot('4-annullato');
    await page.state('ready');
    assert.match(server.output(), /simulato annullato/);
    return page;
  },

  async 'annullato dal PC, risposta persa'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    // Un solo ping perso non deve far sembrare scollegato il PC.
    await page.run(`{ const real = fetch; let lost = 0; window.seenOffline = false;
      new MutationObserver(() => { if (state === 'offline') seenOffline = true; }).observe(document.body, { attributes: true });
      window.fetch = async (path, options) => {
        if (path !== '/v1/ping') return real(path, options);
        if (!lost++) throw new Error('persa');
        const reply = await real(path, options);
        if (!window.stoppedHere) return reply;
        return new Response(await reply.text(), { headers: { 'X-Slidoff-Version': info.version, 'X-Slidoff-Stopped': '1' } });
      }; ping(); }`);
    await wait(1500);
    assert.equal(await page.run('seenOffline'), false, 'resta collegato');
    await page.slide(1);
    await page.state('countdown');
    await page.run('window.stoppedHere = true; 0');
    await page.state('cancelled');
    await page.seen('Fermato dal PC');
    await page.state('ready');
    return page;
  },

  async 'soglia, tocco sul binario, gesto interrotto'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    const place = () => page.run('place / travel()');

    const { x, y, length } = await page.slide(.5, false);
    assert.ok(Math.abs(await place() - .5) < .01, 'segue il dito 1:1');
    assert.equal(await page.run('+label.style.opacity'), 0, 'testo sparito a metà corsa');
    await page.shot('2-trascinamento');
    // Un secondo dito non cambia nulla.
    await page.touch('touchStart', [x + length * .5, y, 0], [x + length * .9, y, 1]);
    await page.touch('touchMove', [x + length * .5, y, 0], [x + length, y, 1]);
    assert.ok(Math.abs(await place() - .5) < .01, 'secondo dito ignorato');
    await page.touch('touchEnd');
    assert.equal(await place(), 0);

    await page.slide(.89);
    await wait(700);
    assert.equal(await place(), 0, 'sotto soglia torna indietro');

    await page.slide(.95, false);
    assert.ok(await page.run(`track.classList.contains('armed')`), 'soglia illuminata');
    await page.shot('2b-soglia');
    await page.touch('touchCancel');
    assert.equal(await place(), 0, 'gesto interrotto');

    // Oltre la soglia e ritorno: conta dove si rilascia.
    await page.slide(1, false);
    await page.touch('touchMove', [x + length * .3, y]);
    await page.touch('touchEnd');
    await wait(700);

    // Oltre i bordi il cursore resta nel binario.
    await page.slide(-1, false);
    assert.equal(await place(), 0);
    await page.touch('touchCancel');
    await page.slide(1.5, false);
    assert.equal(await place(), 1);

    // Pagina nascosta durante il gesto.
    await page.run(`Object.defineProperty(document, 'hidden', { value: true, configurable: true }); document.dispatchEvent(new Event('visibilitychange'))`);
    assert.equal(await place(), 0, 'pagina nascosta');
    await page.touch('touchEnd');
    await page.run(`delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))`);

    // Tocco sul binario, lontano dal cursore.
    await page.touch('touchStart', [x + length * .95, y]);
    await page.touch('touchEnd');
    assert.equal(await place(), 0, 'tocco sul binario');
    await wait(300);
    assert.deepEqual(await page.run('requests'), [], 'nessuna richiesta inviata');
    assert.equal(await page.run('document.body.dataset.state'), 'ready');
    return page;
  },

  async 'il PC si spegne davvero'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    await page.slide(1);
    await page.state('countdown');
    await page.run('skew = 11000');
    await page.state('closing');
    await wait(800);
    assert.equal(await page.run('document.body.dataset.state'), 'closing', 'risponde ancora: non è spento');
    server.child.kill();
    await page.state('off');
    await page.seen('Buonanotte');
    await page.shot('5-spento');
    return page;
  },

  async 'spegnimento bloccato per due minuti'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    await page.slide(1);
    await page.state('countdown');
    await page.run('skew = 100000');
    await page.state('closing');
    await wait(600);
    assert.equal(await page.run('document.body.dataset.state'), 'closing');
    await page.run('skew = 140000');
    await page.state('error');
    await page.seen('Qualcosa sta bloccando lo spegnimento');
    await page.shot('6-bloccato');
    await page.run(`$('again').click()`);
    await page.state('ready');
    return page;
  },

  async 'non raggiungibile e ritorno'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    await page.run(`fake.ping = 'drop'`);
    await page.state('offline');
    await page.shot('7-offline');
    await page.slide(1);
    assert.deepEqual(await page.run('requests'), [], 'slider disattivato');
    await page.run('delete fake.ping');
    await page.state('ready');
    return page;
  },

  async 'errori del comando'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    await page.run(`fake.nonce = 'drop'`);
    await page.slide(1);
    await page.state('error');
    await page.seen('Comando non inviato');
    await page.run(`delete fake.nonce; fake.off = { status: 500, text: 'errore' }; $('again').click()`);
    await page.state('ready');
    await page.slide(1);
    await page.seen('Windows ha rifiutato');

    // Risposta persa dopo che il PC ha eseguito: nessuna ripetizione.
    await page.run(`fake.off = 'drop-after'; requests.length = 0; $('again').click()`);
    await page.state('ready');
    await page.slide(1);
    await page.state('unsure');
    await page.shot('8-incerto');
    await wait(600);
    assert.deepEqual(await page.run('requests'), ['nonce', 'off']);
    await page.run(`$('cancel').click()`);
    await page.state('cancelled');

    await page.run('delete fake.off');
    await page.state('ready');
    await page.slide(1);
    await page.state('countdown');
    await page.run(`fake.cancel = { status: 409, text: 'no' }; $('cancel').click()`);
    await page.seen('Niente da annullare');
    await page.run(`fake.cancel = 'drop'; $('cancel').click()`);
    await page.seen('Annullamento non riuscito');
    return page;
  },

  async 'chiave vecchia, poi incollata'(server) {
    const old = 'ab'.repeat(32);
    const page = await open(server.base + '#k=' + old);
    await page.state('ready');
    await page.slide(1);
    await page.state('error');
    await page.seen('Abbina di nuovo il PC');
    await page.shot('9-chiave');
    await page.run(`$('again').click(); $('key').value = 'sbagliata'; $('form').requestSubmit()`);
    await page.seen('64 caratteri');
    await page.shot('10-abbina');
    await page.run(`$('key').value = ' ${server.base}#k=${server.key.toUpperCase()} '; $('form').requestSubmit()`);
    await page.state('ready');
    // L'icona conserva il vecchio frammento: la chiave nuova deve restare.
    await page.go('about:blank').catch(() => {});
    await page.go(server.base + '#k=' + old);
    await page.state('ready');
    assert.equal(await page.run('key'), server.key);
    await page.slide(1);
    await page.state('countdown');
    return page;
  },

  async 'aggiornamento della pagina'(server) {
    const page = await open(server.base + '#k=' + server.key);
    await page.state('ready');
    const version = await page.run('info.version');
    const reloaded = () => until('ricaricamento', () => page.run(`window.old === undefined && typeof info === 'object' && info.version === '${version}'`).catch(() => false));
    assert.equal(await page.run(`$('update').hidden`), true, 'nessun avviso se la versione è uguale');

    // App in uso: si propone l'aggiornamento e lo slider continua a funzionare.
    await page.run(`window.old = 1; info.version = 'vecchia'`);
    await until('avviso', () => page.run(`!$('update').hidden`));
    await page.shot('14-aggiorna');
    await page.slide(.5);
    assert.equal(await page.run('window.old'), 1, 'non si ricarica durante l’uso');
    await page.run(`$('renew').click()`);
    await reloaded();
    await page.state('ready');
    assert.equal(await page.run('key'), server.key, 'la chiave resta');

    // App che torna in primo piano: si aggiorna da sola, una volta sola.
    const comeBack = `window.old = 1; info.version = 'vecchia';
      Object.defineProperty(document, 'hidden', { value: true, configurable: true }); document.dispatchEvent(new Event('visibilitychange'));
      delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))`;
    await page.run(comeBack);
    await reloaded();
    await page.state('ready');
    await page.run(comeBack);
    await until('avviso', () => page.run(`!$('update').hidden`));
    assert.equal(await page.run('window.old'), 1, 'nessun ciclo di ricaricamenti');
    return page;
  },

  async 'istruzioni in Safari'(server) {
    const page = await open(server.base + '#k=' + server.key, { standalone: false });
    await page.seen('Aggiungi alla schermata Home');
    assert.equal(await page.run('location.hash'), '#k=' + server.key, 'il frammento resta');
    assert.equal(await page.run(`$('app').hidden`), true);
    await page.shot('11-installa');
    await page.run(`$('here').click()`);
    await page.state('ready');
    return page;
  },

  async 'senza chiave'(server) {
    const page = await open(server.base);
    await page.seen('Abbina il PC');
    return page;
  },

  async 'pulsante con conferma e movimento ridotto'(server) {
    const page = await open(server.base + '#k=' + server.key, { reduced: true });
    await page.state('ready');
    assert.equal(await page.run(`getComputedStyle(document.querySelector('.sheen')).display`), 'none');
    await page.run(`$('press').click()`);
    assert.equal(await page.run(`$('ask').open`), true);
    await page.shot('12-conferma');
    await page.run(`$('no').click()`);
    assert.deepEqual(await page.run('requests'), []);
    await page.run(`$('press').click(); $('yes').click()`);
    await page.state('countdown');
    return page;
  },

  async 'schermo piccolo e testo ingrandito'(server) {
    const page = await open(server.base + '#k=' + server.key, { width: 320, height: 568 });
    await page.state('ready');
    await page.run(`document.documentElement.style.fontSize = '32px'`);
    await page.shot('13-testo-grande');
    assert.ok(await page.run('document.documentElement.scrollWidth <= innerWidth'), 'nessuno scorrimento orizzontale');
    const [text, room] = await page.run(`(() => { document.querySelector('.sheen').remove(); return [document.querySelector('#label > div').scrollWidth, $('label').clientWidth]; })()`);
    assert.ok(text <= room, `testo dello slider intero: ${text} su ${room}`);
    return page;
  }
};

let failed = 0;
try {
  // Ogni prova ha il proprio server: si possono eseguire insieme.
  await Promise.all(Object.entries(tests).filter(([name]) => !only || name.includes(only)).map(async ([name, test]) => {
    try {
      const page = await test(await startServer());
      assert.deepEqual(page.errors, [], 'errori nella pagina');
      console.log(`ok      ${name}`);
    } catch (error) {
      failed++;
      console.log(`ERRORE  ${name}\n        ${error.stack}`);
    }
  }));
} finally {
  await cdp('Browser.close').catch(() => {});
  for (const child of children) child.kill();
  await wait(500);
  try { rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); } catch { /* Edge sta ancora uscendo */ }
}
console.log(failed ? `\n${failed} prove non riuscite` : '\nTutte le prove riuscite');
process.exit(failed ? 1 : 0);
