// jni_trace.js
//
// Lightweight JNI boundary tracer. Hooks every exported function in a
// target native library whose name starts with `Java_` and logs the
// calling Java class / method pair.
//
// Usage:
//   frida -U -n <pkg> -l jni_trace.js \
//         --parameters '{"module":"libclient.so"}'
//
// Author:  ndtn3010
// License: MIT

'use strict';

function demangleJniName(sym) {
  // Java_com_example_Class_method  ->  com.example.Class.method
  if (!sym.startsWith('Java_')) return sym;
  return sym.slice(5).replace(/_/g, '.');
}

function hookJniExports(name) {
  const mod = Process.findModuleByName(name);
  if (!mod) { console.error(`[jni_trace] module not loaded: ${name}`); return; }

  let hooked = 0;
  for (const e of mod.enumerateExports()) {
    if (e.type !== 'function') continue;
    if (!e.name.startsWith('Java_')) continue;
    const pretty = demangleJniName(e.name);
    try {
      Interceptor.attach(e.address, {
        onEnter() {
          console.log(`[jni] -> ${pretty}`);
        },
        onLeave(retval) {
          console.log(`[jni] <- ${pretty}  ret=${retval}`);
        },
      });
      hooked++;
    } catch (err) {
      console.warn(`[jni_trace] skip ${e.name}: ${err}`);
    }
  }
  console.log(`[jni_trace] module=${name} hooked=${hooked}`);
}

const params = (typeof parameters === 'object' && parameters) || {};
hookJniExports(params.module || 'libclient.so');
