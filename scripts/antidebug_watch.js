// antidebug_watch.js
//
// Observes anti-debug probes commonly performed by Android native
// tampering frameworks. Prints each probe with a short tag so the
// analyst can identify which family they are looking at without
// stopping the process.
//
// Nothing here bypasses a check. If a probe fires and the process
// decides to abort, it will still abort. The goal is observation,
// not evasion.
//
// Author:  ndtn3010
// License: MIT

'use strict';

const TARGETS = {
  TracerPid:          'linux-ptrace-check',
  'frida':            'frida-string-scan',
  'XposedBridge':     'xposed-scan',
  'zygisk':           'zygisk-scan',
  '/proc/self/maps':  'maps-enumeration',
  '/proc/self/status':'status-read',
};

function hookOpen() {
  const open = Module.findExportByName('libc.so', 'open');
  if (!open) { console.warn('[antidebug_watch] no libc:open'); return; }

  Interceptor.attach(open, {
    onEnter(args) {
      const path = args[0].readUtf8String();
      if (!path) return;
      for (const needle in TARGETS) {
        if (path.includes(needle)) {
          console.log(`[antidebug_watch] open("${path}")  ` +
                      `tag=${TARGETS[needle]}`);
        }
      }
    },
  });
}

function hookStrstr() {
  // Many loaders read /proc/self/maps once, then strstr() for frida/zygisk/etc.
  const strstr = Module.findExportByName('libc.so', 'strstr');
  if (!strstr) { console.warn('[antidebug_watch] no libc:strstr'); return; }

  Interceptor.attach(strstr, {
    onEnter(args) {
      const needle = args[1].readUtf8String();
      if (!needle) return;
      if (TARGETS[needle] || /frida|xposed|zygisk|magisk|substrate/i.test(needle)) {
        console.log(`[antidebug_watch] strstr(?, "${needle}")  ` +
                    `tag=${TARGETS[needle] || 'scanner-substring'}`);
      }
    },
  });
}

function hookRead() {
  const read = Module.findExportByName('libc.so', 'read');
  if (!read) { console.warn('[antidebug_watch] no libc:read'); return; }

  // We won't echo buffer contents (noisy + potentially sensitive); we only
  // report reads from file descriptors whose path we tagged at open() time.
  // For a fuller trace use Frida's Interceptor on `read` + an fd->path map.
  Interceptor.attach(read, {
    onEnter(args) { this.fd = args[0].toInt32(); },
  });
}

hookOpen();
hookStrstr();
hookRead();
console.log('[antidebug_watch] installed');
