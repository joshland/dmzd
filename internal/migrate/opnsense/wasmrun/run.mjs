// SPDX-License-Identifier: GPL-2.0-only
// Runs the migrator WebAssembly module under node, as the browser page does: node run.mjs WASM_EXEC_JS MODULE.wasm CONFIG.xml MACS_JSON.
// Prints the result as JSON: {yaml, report, errors, mapped, review, unmapped} or {error}.
import fs from 'node:fs';
import vm from 'node:vm';

const [, , execJS, wasm, xml, macs] = process.argv;
vm.runInThisContext(fs.readFileSync(execJS, 'utf8'));
const go = new Go();
const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasm), go.importObject);
go.run(instance);
const r = globalThis.dmzMigrate(fs.readFileSync(xml, 'utf8'), JSON.parse(macs || '{}'), '');
process.stdout.write(JSON.stringify(r));
process.exit(0);
