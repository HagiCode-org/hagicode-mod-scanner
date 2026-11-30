# Built-in rules

The scanner ships one versioned rule pack, `rules/built-in-rules.v1.json` (ruleSetVersion `1.4.0`, schemaVersion `1`). It reads PE metadata and IL only; it never runs the mod. A finding says the code *can* do something, not that it does.

## Report fields

Every finding names its rule, category, assembly, method, IL offset and matched target. Two fields are additive and absent when the pack does not grade a rule:

| Field | Values | Meaning |
| --- | --- | --- |
| `severity` | `notice`, `warning`, `critical` | How much attention the evidence deserves. |
| `tags` | `attack:T1027`, `mbc:C0027.001` | MITRE ATT&CK and Malware Behavior Catalog identifiers the rule is filed under. |
| `source` | `capa-rules: send keystrokes` | The outside library and rule the finding was inherited from. Absent for rules written here. |
| `gameVerdict` | `refused`, `retiring` | What the game's own mod loader does with this evidence. `refused`: it will not enable the mod. `retiring`: allowed today, announced for removal. Absent when the pack records no verdict for the report's game. |

Verdicts are recorded per game (`gameVerdicts` on a rule), and rules may also carry per-game `gameSeverities` overrides. Today only `probably-stolen` has verdicts, taken from that game's in-game mod scanner. `duckov` has none, so its findings carry a severity only.

Callers may set `role: "library"` on bundled third-party dependency entries in `ScanRequest.scope.targets` so those assemblies resolve type/method references without emitting mod findings; omitting `role` defaults to `"mod"`.

## Rule families

| Rules | Category | Reports |
| --- | --- | --- |
| `SD-PROCESS-001..004`, `007` | `process` | `Process.Start`, other `System.Diagnostics.Process` and `ProcessStartInfo` use, read-only current-process inspection (`SD-PROCESS-007`, `notice` by default, `critical` for `probably-stolen`), and `Application.OpenURL`. A literal or `http(s)`-prefixed formatted/concatenated URL is a `notice`; any other argument, including a computed one, is `critical`. |
| `SD-FILE-001/002` | `files` | Destructive and general file access. |
| `SD-NET-001/002` | `network` | Sockets, HTTP and web clients (`System.Net.Mime` excluded), plus `WebSocketSharp` and `LiteNetLib.NetManager`. |
| `SD-DYNLOAD-001..004` | `dynamic-code` | Assembly loading, `System.Reflection.Emit`, expression compilation, `Activator.CreateInstance` by name, native `LoadLibrary`/`dlopen` P/Invokes, and non-`None` `Newtonsoft.Json` `TypeNameHandling`. `Activator.CreateInstance(Type)` is not matched. |
| `SD-PINVOKE-001`, `SD-NATIVE-001..003` | `native` | P/Invoke declarations, `Marshal` calls, `calli`, pointer-typed signatures and fields. |
| `SD-REFLECT-001..003` | `reflection-external` | Reflection that reaches a runtime, engine or patch-library type, and reflection with a computed type name. The member looked up is also run against the call rules, so `typeof(File).GetMethod("Delete")` reads like `File.Delete`. |
| `SD-THREAD-001` | `threads` | New threads and `Task.Run`. |
| `SD-STEAM-001..006` | `steam`, `steam-auth` | Steamworks calls. Read-only use is a `notice`. Account calls, workshop writes, native `steam_api` imports and Steam internals strings are `critical` and `refused` for Probably Stolen. `ModHelper` auth tickets are a `warning`. |
| `SD-CRED-001` | `credential-access` | String constants naming browser or wallet credential stores. |
| `SD-PAYLOAD-001/002` | `payload` | An embedded executable (MZ, ELF, Mach-O), and a bundled Harmony, MonoMod or Cecil. Embedded PE resources whose SHA-256 matches `trustedBundledResourceSha256` (unmodified `0Harmony.dll` builds) report under `SD-PAYLOAD-002` (`notice` by default, `critical`/`refused` for `probably-stolen`) rather than `SD-PAYLOAD-001`. |
| `SD-OBFUSC-001..008` | `obfuscation` | Code the scanner cannot read, packed resource archives (`SD-OBFUSC-007`, `warning` by default) and small static lookup tables (`SD-OBFUSC-008`, `notice`); see below. |
| `SD-CRYPTO-001..006` | `crypto` | Symmetric ciphers (AES, Rijndael, DES, 3DES, RC2, ChaCha20-Poly1305, `CryptoStream`), asymmetric ones (RSA, DSA, ECDSA, ECDH), DPAPI (`ProtectedData`, a `warning` because stealers use it to open browser stores), third-party libraries (BouncyCastle, libsodium wrappers), native crypto imports (`bcrypt`, `crypt32`, `CryptEncrypt`), and cipher tables in static data. Hashing and random numbers are not reported. All `notice` except DPAPI. |
| `SD-ANTI-001..003` | `anti-analysis` | Debugger checks (managed and native) and strings naming VMs, sandboxes and analysis tools. |
| `SD-PERSIST-001` | `persistence` | Strings for Run keys, startup folders, scheduled tasks, autostart and cron. |
| `SD-EXFIL-001` | `exfiltration` | Strings for webhooks, bot APIs and anonymous file hosts. |
| `SD-RECON-001/002` | `recon` | Machine and user identifiers, WMI queries, MAC addresses; public-IP lookup services. |
| `SD-INJECT-001/002` | `injection` | Native process-injection imports (`WriteProcessMemory`, `CreateRemoteThread` and similar); executable-memory imports (`VirtualAlloc`, `VirtualProtect`). |
| `SD-INPUT-001..003` | `input-capture` | Keyboard hooks and polling, clipboard access, screenshots, microphone and camera. |
| `SD-PROCESS-005/006` | `process` | Strings for shells and script hosts (`cmd.exe`, `powershell`, `mshta`, `rundll32`, `certutil`), and native P/Invoke process creation (`CreateProcess`, `ShellExecute`, `WinExec`, `system`, `popen`, `execve`, `posix_spawn`). |
| `SD-CAPA-NNN` | various | Inherited from capa-rules; see below. |

A more specific rule on the same instruction suppresses a less specific one (`suppressedBy`), so a single call is reported once.

## Obfuscation and unscannable code

| Rule | Trigger |
| --- | --- |
| `SD-OBFUSC-001` | A method body that does not decode as valid IL. |
| `SD-OBFUSC-002` | A resource of unknown format, at least 512 bytes, with entropy above 7.5 bits per byte. Text and known media (PNG, JPEG and similar) are not flagged. |
| `SD-OBFUSC-003` | The same test applied to static field data (`FieldRVA`). |
| `SD-OBFUSC-004` | A base64 string constant of 1024 characters or more. |
| `SD-OBFUSC-005` | At least 10 identifiers, a quarter or more unreadable (control, invisible or private-use characters). |
| `SD-OBFUSC-006` | An obfuscator marker type or namespace (ConfuserEx, SmartAssembly, Eazfuscator, Sans_Protector and similar). |
| `SD-OBFUSC-007` | A packed archive resource (ZIP, GZip or Costura `.compressed`), `warning` by default and `critical` (`refused`) for `probably-stolen`. |
| `SD-OBFUSC-008` | Static `<PrivateImplementationDetails>` data under 4 KB with entropy between 7.5 and 7.75 (`notice`, such as compiled lookup tables). |

Any `obfuscation` finding adds the coverage reason `obfuscation-suspected` to its target, with the rule IDs as detail, and the report's coverage becomes `partial`. The thresholds come from the game's own scanner.

## Inherited rules

Part of the pack comes from an outside library instead of being written here. The rule library must be open-source, carry a license that allows redistribution, and describe .NET behaviour in a form that maps onto the Scanner's matchers.

| Library | License | Status |
| --- | --- | --- |
| [capa-rules](https://github.com/mandiant/capa-rules) (Mandiant) | Apache-2.0 | Imported. `scripts/import-capa-rules.py` converts the rules whose whole condition is "any of these .NET APIs". The result is the `SD-CAPA-NNN` rules: 17 at revision `ffd03fc`, each with its capa name, ATT&CK and MBC identifiers, and a `source` block. They are `notice` or `warning` by namespace and are suppressed by every hand-written rule of the same category, so an instruction is reported once. Licence text: `licenses/capa-rules.txt`; attribution: `NOTICE`. |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | Detection Rule License 1.1 | Not imported. YARA byte patterns over whole files, which the Scanner does not evaluate, and the license needs attribution handling per rule. |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | GPL-2.0 | Not imported. Copyleft; it would put the rule pack under GPL. |
| [reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | MIT | Not imported. Malware-family YARA rules; not expressible without a YARA engine. |
| MITRE ATT&CK, Malware Behavior Catalog | Free to reference | Used only as `tags` identifiers. |

To refresh: clone capa-rules, run `python3 scripts/import-capa-rules.py <checkout>`, review the diff, bump `ruleSetVersion`. Ids stay stable by capa rule name. The importer reports what it skipped: of the capa rules it read, 644 are in namespaces the Scanner does not grade, 357 need more than an `or` of APIs (several features together, byte patterns, native APIs), and 17 are native API names or whole-class matches that would be too broad. Most of capa's value is in those native and combined rules, so the import is small by design.

## What it does not check

- Hashing, random numbers and weak-algorithm findings (MD5, SHA-1, DES as a weakness) are not reported.
- Folder-level payload and opaque-file checks. They need the host to stage the files and are not part of the managed scan.
- Harmony attribute analysis, `UnpatchAll` and loader targets.
- Type names written bare, without an assembly, in reflection are not resolved against the game's assemblies.
- A "literal" argument is only reported when the stack analysis can prove it. It gives up at branches, so a computed verdict can be a false positive but a literal verdict is never invented.

## Compatibility

Golden reports are pinned to the frozen `1.0.0` pack in `tests/HagiCode.ModScanner.Tests/golden/rules/`. The engine still reproduces them, so a consumer that ignores `severity` and `gameVerdict` sees the same findings as before.
