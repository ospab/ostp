// Run with plain node: node ostp-gui/test/commands.test.mjs
//
// Tauri refuses a command the page calls unless it is both registered in
// `generate_handler!` and allowed in `permissions/app-commands.toml`. Tests of
// the page replace `invoke`, so a command missing from the list passes them and
// fails only in the real app (the Rooms page did, in 0.5.1-alpha.1). This
// checks that the two lists are the same.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = p => fileURLToPath(new URL(p, import.meta.url));
const lib = readFileSync(here('../src-tauri/src/lib.rs'), 'utf8');
const toml = readFileSync(here('../src-tauri/permissions/app-commands.toml'), 'utf8');

const handler = lib.match(/generate_handler!\[([^\]]*)\]/);
assert.ok(handler, 'generate_handler! not found in lib.rs');
const registered = handler[1].split(',').map(s => s.trim()).filter(Boolean).map(s => s.split('::').pop()).sort();

const allowBlock = toml.match(/allow\s*=\s*\[([^\]]*)\]/);
assert.ok(allowBlock, 'allow = [...] not found in app-commands.toml');
const allowed = [...allowBlock[1].matchAll(/"([^"]+)"/g)].map(m => m[1]).sort();

assert.deepEqual(allowed, registered, 'every registered command must be allowed, and nothing else');
console.log(`ok  ${registered.length} commands registered and allowed`);
