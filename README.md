# frida-mobile-triage

Frida scripts for Android mobile triage work. Each script is small,
single-purpose, and intended to be composed into a triage session —
not a "framework".

| Script                     | Purpose |
|----------------------------|---------|
| `antidebug_watch.js`       | Watches `/proc/self/status` and `/proc/self/maps` reads; names the anti-debug family when common probe patterns are hit. |
| `native_strings.js`        | Hooks `fopen`/`open`/`strcmp` so obfuscated samples leak the string constants they decrypt at runtime. |
| `jni_trace.js`             | Lightweight JNI boundary tracer: logs calls into any native method exported by a target library. |
| `inline_hook_detector.js`  | Walks a target library's export table and reports functions whose first instruction has been replaced with a branch — common inline-hook signature. |

Designed for defensive triage. No scripts here bypass any protection or
tamper with game state — they only observe.

Companion writeup (how these were used during an actual triage) at
<https://ndtn3010-site.pages.dev/writeups>.

## Usage

```sh
# attach to a running process
frida -U -n com.target.app -l scripts/antidebug_watch.js --no-pause

# spawn, then detach when stable
frida -U -f com.target.app -l scripts/inline_hook_detector.js --no-pause
```

## License

MIT, see `LICENSE`.
