// End-to-end protocol test against the PrintBridge agent.
//
// Drives the exact sequence public/qz-print.js uses:
//   getVersion (unsigned) -> certificate -> signed calls
// Signatures come from the real Go reference signer over HTTP, so this
// exercises the whole chain rather than a mock of it.

import { createHash } from 'node:crypto';

const AGENT = 'ws://127.0.0.1:8182';
const SIGNER = 'http://127.0.0.1:8099';

let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name}  ${detail}`); }
};

// Mirrors the client: JSON.stringify over exactly these three keys in order.
const signedString = (call, params, timestamp) =>
  JSON.stringify({ call, params: params === undefined ? null : params, timestamp });

async function getSignature(toSign) {
  const hashHex = createHash('sha256').update(toSign, 'utf8').digest('hex');
  const res = await fetch(`${SIGNER}/api/v1/print/sign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ request: hashHex }),
  });
  if (!res.ok) throw new Error(`signer returned ${res.status}`);
  return res.json();
}

async function getCertificate() {
  const res = await fetch(`${SIGNER}/api/v1/print/certificate`);
  if (!res.ok) throw new Error(`signer returned ${res.status}`);
  return (await res.json()).certificate;
}

const pending = new Map();
let uidSeq = 0;
const newUID = () => `t${++uidSeq}`;

function send(ws, msg) {
  return new Promise((resolve, reject) => {
    msg.uid = newUID();
    pending.set(msg.uid, { resolve, reject });
    setTimeout(() => {
      if (pending.delete(msg.uid)) reject(new Error('timeout'));
    }, 5000);
    ws.send(JSON.stringify(msg));
  });
}

async function call(ws, callName, params, { sign = true } = {}) {
  const msg = { call: callName, params: params === undefined ? null : params, timestamp: Date.now() };
  if (sign) {
    const toSign = signedString(msg.call, msg.params, msg.timestamp);
    const s = await getSignature(toSign);
    msg.signature = s.signature;
    msg.signAlgorithm = s.algorithm;
  }
  return send(ws, msg);
}

const ws = new WebSocket(AGENT);

ws.addEventListener('message', (ev) => {
  let m;
  try { m = JSON.parse(ev.data); } catch { return; }
  const p = pending.get(m.uid);
  if (!p) return;
  pending.delete(m.uid);
  if (m.error) p.reject(new Error(m.error));
  else p.resolve(m.result);
});

ws.addEventListener('error', (e) => {
  console.log('socket error:', e.message || e);
  process.exit(1);
});

ws.addEventListener('open', async () => {
  console.log('\nPrintBridge agent end-to-end test\n');
  try {
    // 1. Unsigned handshake call, as the client sends first.
    const version = await call(ws, 'getVersion', null, { sign: false });
    ok('getVersion works unsigned', typeof version === 'string' && version.length > 0, `got ${JSON.stringify(version)}`);

    // 2. A signed call BEFORE presenting a certificate must be refused.
    //    This is the security gate; if it passes, the agent is wide open.
    let refused = false;
    try { await call(ws, 'printers.find', { query: undefined }); }
    catch (e) { refused = true; var refusalMsg = e.message; }
    ok('signed call refused before certificate', refused, refused ? `(${refusalMsg})` : 'IT WAS ALLOWED');

    // 3. Present the certificate.
    const cert = await getCertificate();
    const ack = await send(ws, { certificate: cert, timestamp: Date.now() });
    ok('certificate accepted and trusted', ack && ack.trusted === true, `got ${JSON.stringify(ack)}`);

    // 4. Signed call now succeeds.
    const printers = await call(ws, 'printers.find', { query: undefined });
    ok('printers.find returns an array of names',
       Array.isArray(printers) && printers.length > 0 && typeof printers[0] === 'string',
       `got ${JSON.stringify(printers)}`);

    // 5. Default printer.
    const def = await call(ws, 'printers.getDefault', null);
    ok('printers.getDefault returns a name', typeof def === 'string' && def.length > 0, `got ${JSON.stringify(def)}`);

    // 6. Query filter actually filters.
    const filtered = await call(ws, 'printers.find', { query: 'PDF' });
    ok('printers.find honours the query filter',
       Array.isArray(filtered) && filtered.every(n => n.toLowerCase().includes('pdf')),
       `got ${JSON.stringify(filtered)}`);

    // 7. A TAMPERED signature must be rejected. Signs one payload, sends a
    //    different one - exactly what an attacker replaying a capture does.
    let tamperRejected = false;
    try {
      const ts = Date.now();
      const honest = signedString('printers.find', null, ts);
      const s = await getSignature(honest);
      await send(ws, {
        call: 'print',                       // different call than was signed
        params: { printer: { name: def }, options: {}, data: [] },
        timestamp: ts,
        signature: s.signature,
        signAlgorithm: s.algorithm,
      });
    } catch (e) { tamperRejected = true; var tamperMsg = e.message; }
    ok('tampered signature rejected', tamperRejected, tamperRejected ? `(${tamperMsg})` : 'TAMPERING WAS ACCEPTED');

    // 8. A malformed PDF must fail loudly with a message that points at the
    //    cause. Silently accepting it is the worst outcome: the operator
    //    stands at the bench waiting for a label that is never coming.
    let pdfRejected = false, pdfMsg = '';
    try {
      await call(ws, 'print', {
        printer: { name: def },
        options: { copies: 1 },
        data: [{ type: 'pixel', format: 'pdf', flavor: 'base64', data: 'JVBERi0xLjQK' }],
      });
    } catch (e) { pdfMsg = e.message; pdfRejected = /pdf|corrupt/i.test(e.message); }
    ok('malformed PDF rejected with a useful message', pdfRejected, `got: ${pdfMsg}`);

    // 9. HTML is implemented now, so the honest check is that an empty
    //    document is refused rather than silently producing a blank page.
    //    (A real HTML render is exercised by print-html.mjs, which needs a
    //    file-backed printer so it does not raise a save dialog.)
    let emptyRejected = false, emptyMsg = '';
    try {
      await call(ws, 'print', {
        printer: { name: def },
        options: { copies: 1 },
        data: [{ type: 'pixel', format: 'html', flavor: 'plain', data: '   ' }],
      });
    } catch (e) { emptyMsg = e.message; emptyRejected = /empty/i.test(e.message); }
    ok('empty HTML document rejected', emptyRejected, `got: ${emptyMsg}`);

    // 10. Unknown call names the call.
    let named = false;
    try { await call(ws, 'nonsense.call', null); }
    catch (e) { named = e.message.includes('nonsense.call'); var unkMsg = e.message; }
    ok('unknown call is named in the error', named, `got: ${unkMsg}`);

  } catch (e) {
    console.log(`\n  ERROR: ${e.message}`);
    fail++;
  }

  console.log(`\n${pass} passed, ${fail} failed\n`);
  ws.close();
  process.exit(fail === 0 ? 0 : 1);
});
