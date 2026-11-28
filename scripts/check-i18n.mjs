import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const ruPath = path.join(root, 'locales', 'ru.json');
const enPath = path.join(root, 'locales', 'en.json');

// Main namespace + the help guide namespace (help.*.json) are checked together.
const ru = {
  ...JSON.parse(fs.readFileSync(ruPath, 'utf8')),
  __help: JSON.parse(fs.readFileSync(path.join(root, 'locales', 'help.ru.json'), 'utf8')),
};
const en = {
  ...JSON.parse(fs.readFileSync(enPath, 'utf8')),
  __help: JSON.parse(fs.readFileSync(path.join(root, 'locales', 'help.en.json'), 'utf8')),
};

function flatten(obj, prefix = '') {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object') {
      // Arrays are flattened by index so list items (help steps, FAQ) are checked too.
      Object.assign(out, flatten(v, key));
    } else {
      out[key] = v;
    }
  }
  return out;
}

const ruFlat = flatten(ru);
const enFlat = flatten(en);

const ruKeys = new Set(Object.keys(ruFlat));
const enKeys = new Set(Object.keys(enFlat));

const errors = [];

for (const k of ruKeys) {
  if (!enKeys.has(k)) errors.push(`Missing in en.json: ${k}`);
  if (typeof ruFlat[k] !== 'string' || ruFlat[k].trim() === '') errors.push(`Empty in ru.json: ${k}`);
}
for (const k of enKeys) {
  if (!ruKeys.has(k)) errors.push(`Missing in ru.json: ${k}`);
  if (typeof enFlat[k] !== 'string' || enFlat[k].trim() === '') errors.push(`Empty in en.json: ${k}`);
}

// Check placeholder parity ({{var}})
const placeholderRe = /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g;
for (const k of ruKeys) {
  if (!enKeys.has(k)) continue;
  const ruVars = [...String(ruFlat[k]).matchAll(placeholderRe)].map(m => m[1]).sort();
  const enVars = [...String(enFlat[k]).matchAll(placeholderRe)].map(m => m[1]).sort();
  if (JSON.stringify(ruVars) !== JSON.stringify(enVars)) {
    errors.push(`Placeholder mismatch for "${k}": ru=[${ruVars}] vs en=[${enVars}]`);
  }
}

if (errors.length > 0) {
  console.error('i18n check FAILED:');
  for (const e of errors) console.error('  -', e);
  process.exit(1);
}

console.log(`i18n check OK: ${ruKeys.size} keys verified in ru.json and en.json.`);
