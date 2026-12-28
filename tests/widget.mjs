// Test del widget Scriptable con le API dell'app simulate, contro
// `slidoff run --dry-run`.   node tests/widget.mjs
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';

const source = readFileSync('iphone/slidoff-widget.js', 'utf8');
const port = 47000 + process.pid % 700;
const server = spawn('target/x86_64-pc-windows-msvc/release/slidoff.exe', ['run', '--dry-run', '--port', port]);
let output = '';
await new Promise((done, fail) => {
  server.stdout.on('data', data => { output += data; if (output.includes('In ascolto')) done(); });
  setTimeout(() => fail(new Error('il server non parte')), 8000).unref();
});
const link = `http://127.0.0.1:${port}/#k=${/#k=([0-9a-f]{64})/.exec(output)[1]}`;

/* `answers`: indice scelto in ogni avviso, in ordine (-1 = chiudi). */
async function play({ saved, answers = [], typed = '', inWidget = false }) {
  const seen = { titles: [], opened: null, widget: null, saved, texts: [], lit: 0 };
  class Alert {
    addTextField() {} addAction() {} addDestructiveAction() {} addCancelAction() {}
    textFieldValue() { return typed; }
    async presentSheet() { seen.titles.push(this.title); return answers.length ? answers.shift() : -1; }
    presentAlert() { return this.presentSheet(); }
  }
  class Request {
    constructor(url) { this.url = url; }
    async loadString() {
      const reply = await fetch(this.url, { method: this.method, signal: AbortSignal.timeout(this.timeoutInterval * 1000) });
      this.response = { statusCode: reply.status };
      return reply.text();
    }
  }
  class DrawContext {
    setFillColor(color) { this.color = color.hex; }
    fillEllipse() { if (this.color === '#ffffff') seen.lit++; }
    getImage() { return {}; }
  }
  class ListWidget { addImage() {} addSpacer() {} addText(text) { seen.texts.push(text); return {}; } }
  const api = {
    Alert, Request, DrawContext, ListWidget,
    Color: class { constructor(hex) { this.hex = hex; } }, Size: class {}, Rect: class {},
    Font: { mediumSystemFont() {}, regularMonospacedSystemFont() {} },
    Keychain: { contains: () => !!seen.saved, get: () => seen.saved, set: (_, value) => { seen.saved = value; } },
    Script: { name: () => 'Slidoff', setWidget: widget => { seen.widget = widget; }, complete() {} },
    Safari: { open: url => { seen.opened = url; } },
    config: { runsInWidget: inWidget }
  };
  const Run = (async () => {}).constructor;
  await new Run(...Object.keys(api), source)(...Object.values(api));
  return seen;
}

try {
  let run = await play({ inWidget: true });
  assert.equal(run.texts[0], 'Tocca per abbinare');
  run = await play({ saved: link, inWidget: true });
  assert.equal(run.texts[0], 'PC acceso');
  assert.equal(run.lit, 33, 'ON');
  assert.equal(run.widget.url, 'scriptable:///run/Slidoff');

  run = await play({ typed: 'sbagliato', answers: [0] });
  assert.deepEqual(run.titles, ['Abbina il PC', 'Indirizzo non valido']);
  assert.ok(!run.saved);

  run = await play({ typed: ` ${link} `, answers: [0, -1] });
  assert.equal(run.saved, link);
  assert.deepEqual(run.titles, ['Abbina il PC', 'Spegnere il PC?']);
  assert.ok(!output.includes('si spegnerebbe'), 'senza conferma non parte nulla');

  run = await play({ saved: link, answers: [0, 0] });
  assert.deepEqual(run.titles, ['Spegnere il PC?', 'Spegnimento', 'Annullato']);
  assert.match(output, /si spegnerebbe[^]*annullato/);

  run = await play({ saved: link.slice(0, -64) + 'ab'.repeat(32), answers: [0, -1] });
  assert.deepEqual(run.titles, ['Spegnere il PC?', 'Chiave non valida']);

  server.kill();
  await new Promise(done => server.on('exit', done));
  run = await play({ saved: link, inWidget: true });
  assert.equal(run.texts[0], 'PC non raggiungibile');
  run = await play({ saved: link, answers: [0] });
  assert.equal(run.opened, 'shortcuts://run-shortcut?name=Accendi%20PC');
  console.log('Widget: tutte le prove riuscite');
} finally {
  server.kill();
}
