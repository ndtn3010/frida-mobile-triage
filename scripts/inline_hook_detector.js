// inline_hook_detector.js
//
// Walks a module's export table and checks each exported function's
// first 4 bytes for an ARM64 unconditional branch — a strong signal
// that something installed an inline hook on top of it.
//
// Usage:
//   frida -U -n <pkg> -l inline_hook_detector.js \
//        --parameters '{"module":"libc.so"}'
//
// If no module parameter is given, defaults to libc.so.
//
// Author:  ndtn3010
// License: MIT

'use strict';

function isAarch64Branch(instrWord) {
  // B  (unconditional):   opcode bits [31:26] = 0b000101  -> 0x14000000 .. 0x17FFFFFF
  // BR / BLR:             encodings start with 0xD61F*/0xD63F*
  const top6 = instrWord >>> 26;
  if (top6 === 0b000101) return 'B';
  const top10 = instrWord >>> 22;
  if (top10 === 0b1101011000 || top10 === 0b1101011001) return 'BR/BLR';
  return null;
}

function scanModule(name) {
  const mod = Process.findModuleByName(name);
  if (!mod) { console.error(`[inline_hook_detector] module not loaded: ${name}`); return; }

  const exports = mod.enumerateExports();
  console.log(`[inline_hook_detector] module=${name} exports=${exports.length}`);

  let flagged = 0;
  for (const e of exports) {
    if (e.type !== 'function') continue;
    try {
      const word = Memory.readU32(e.address);
      const kind = isAarch64Branch(word);
      if (kind) {
        console.log(`  HOOK? ${name}!${e.name}  @ ${e.address}  ` +
                    `first-insn=0x${word.toString(16).padStart(8,'0')}  (${kind})`);
        flagged++;
      }
    } catch (_) { /* unreadable, skip */ }
  }

  console.log(`[inline_hook_detector] done. flagged=${flagged}`);
}

const params = (typeof parameters === 'object' && parameters) || {};
scanModule(params.module || 'libc.so');
