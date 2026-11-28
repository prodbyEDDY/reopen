#!/usr/bin/env node
/**
 * Ed25519 signing & verification utility for Reopen catalogs (Section 6.7 & 12).
 * Usage:
 *   node scripts/sign-catalog.mjs keygen <out-dir>
 *   node scripts/sign-catalog.mjs sign <private-key.pem> <catalog.json>
 *   node scripts/sign-catalog.mjs verify <public-key.pem> <catalog.json> <catalog.json.sig>
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [cmd, a, b, c] = process.argv.slice(2);

if (cmd === 'keygen' && a) {
  fs.mkdirSync(a, { recursive: true });
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(
    path.join(a, 'catalog-private.pem'),
    privateKey.export({ type: 'pkcs8', format: 'pem' }),
    { mode: 0o600 }
  );
  fs.writeFileSync(
    path.join(a, 'catalog-public.pem'),
    publicKey.export({ type: 'spki', format: 'pem' })
  );
  const rawPub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  console.log('Generated Ed25519 catalog keypair in', a);
  console.log('Raw 32-byte public key (hex for Rust embed):', rawPub.toString('hex'));
} else if (cmd === 'sign' && a && b) {
  const privPem = fs.readFileSync(a, 'utf8');
  const payload = fs.readFileSync(b);
  const sig = crypto.sign(null, payload, privPem);
  const out = `${b}.sig`;
  fs.writeFileSync(out, `${sig.toString('base64')}\n`, 'utf8');
  console.log('Signed', b, '->', out);
} else if (cmd === 'verify' && a && b && c) {
  const pubPem = fs.readFileSync(a, 'utf8');
  const payload = fs.readFileSync(b);
  const sig = Buffer.from(fs.readFileSync(c, 'utf8').trim(), 'base64');
  const ok = crypto.verify(null, payload, pubPem, sig);
  if (!ok) {
    console.error('Signature verification FAILED for', b);
    process.exit(1);
  }
  console.log('Signature verified OK for', b);
} else {
  console.error('Usage: sign-catalog.mjs <keygen|sign|verify> ...');
  process.exit(1);
}
