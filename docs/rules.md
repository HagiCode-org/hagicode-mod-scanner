# Built-in rules

The scanner ships one versioned rule pack, `rules/built-in-rules.v1.json` (ruleSetVersion `1.9.1`, schemaVersion `1`). It reads PE metadata and IL only; it never runs the mod. A finding says the code *can* do something, not that it does.

## Report fields

Every finding names its rule, category, assembly, method, IL offset and matched target. Two fields are additive and absent when the pack does not grade a rule:

| Field | Values | Meaning |
| --- | --- | --- |
| `severity` | `notice`, `warning`, `critical` | How much attention the evidence deserves. |
| `tags` | `attack:T1027`, `mbc:C0027.001` | MITRE ATT&CK and Malware Behavior Catalog identifiers the rule is filed under. |
| `source` | `capa-rules: send keystrokes` | The outside library and rule the finding was inherited from. Absent for rules written here. |
| `gameVerdict` | `refused`, `retiring` | What the game's own mod loader does with this evidence. `refused`: it will not enable the mod. `retiring`: allowed today, announced for removal (the pack records no `retiring` verdict at the moment; the game's announced removal of `dynamic-code`, `native`, `reflection-external` and `threads` took effect, see below). Absent when the pack records no verdict for the report's game. |
| `occurrences` | integer | How many matches of this rule and matched target in the same assembly the finding stands for. The finding names the first one (lowest method token, then IL offset). Absent when the finding is a single match. See [Folded findings](#folded-findings). |

Verdicts are recorded per game (`gameVerdicts` on a rule), and rules may also carry per-game `gameSeverities` overrides. Today only `probably-stolen` has verdicts, taken from that game's in-game mod scanner. `duckov` has none, so its findings carry a severity only.

Callers may set `role: "library"` on bundled third-party dependency entries in `ScanRequest.scope.targets` so those assemblies resolve type/method references without emitting mod findings; omitting `role` defaults to `"mod"`.

## Rule families

| Rules | Category | Reports |
| --- | --- | --- |
| `SD-PROCESS-001..004`, `007`, `008` | `process` | `Process.Start`, other `System.Diagnostics.Process` and `ProcessStartInfo` use, read-only current-process inspection (`SD-PROCESS-007`, `notice` by default, `critical` for `probably-stolen`), and `Application.OpenURL`. A literal or `http(s)`-prefixed formatted/concatenated URL is a `notice`; any other argument, including a computed one, is `critical`. `SD-PROCESS-008` is the game's own shell-open helpers (`PaperEditorFiles.OpenFolder` / `OpenFile`, `ModUIManager.OpenModFolder`), which the game treats like `Process`. |
| `SD-FILE-001..003` | `files` | Destructive and general file access. `SD-FILE-003` is the game helpers that touch files on the caller's behalf: every `SaveFiles` method, `CsvExport.ExportToFile`, `DseCecil` and `StarphaseTools.Core` `JsonUtils`. |
| `SD-NET-001/002` | `network` | Sockets, HTTP and web clients (`System.Net.Mime` excluded), plus `WebSocketSharp` and `LiteNetLib.NetManager`. |
| `SD-DYNLOAD-001..004` | `dynamic-code` | Assembly loading, `System.Reflection.Emit`, expression compilation, `Activator.CreateInstance` by name, native `LoadLibrary`/`dlopen` P/Invokes, and non-`None` `Newtonsoft.Json` `TypeNameHandling`. `Activator.CreateInstance(Type)` is not matched. |
| `SD-PINVOKE-001`, `SD-NATIVE-001..003` | `native` | P/Invoke declarations, `Marshal` calls, `calli`, pointer-typed signatures and fields. |
| `SD-REFLECT-001..004` | `reflection-external` | Reflection that reaches a runtime, engine or patch-library type, and reflection with a computed type name. The member looked up is also run against the call rules, so `typeof(File).GetMethod("Delete")` reads like `File.Delete`. `SD-REFLECT-004` is any call into the developer console (`QFSW.QC`), whose `InvokeCommand` runs a string; showing, hiding and logging to the console (`QuantumConsole.Instance`, `Activate`, `Deactivate`, `Toggle`, `LogToConsole`, `ClearConsole`) is not reported. |
| `SD-THREAD-001` | `threads` | New threads, timers, `Parallel.*`, `Task.Run`, `new Task`, `Task.Start`, `Task.Delay`, `ContinueWith` and `TaskFactory.StartNew`: code the game cannot stop when it stops the mod. `StartCoroutine`, `Invoke` and `InvokeRepeating` on a `MonoBehaviour` that is not the mod's own are also threads for the game, but the scanner does not see the receiver and does not report them. |
| `SD-STEAM-001..007` | `steam`, `steam-auth` | Steamworks calls. Read-only use is a `notice`. Account calls, workshop writes, native `steam_api` imports and Steam internals strings are `critical` and `refused` for Probably Stolen. Voice capture (`SD-STEAM-007`: `StartVoiceRecording`, `GetVoice`, `GetAvailableVoice`) is a `warning`, and `critical`/`refused` for Probably Stolen as before. `ModHelper` auth tickets are a `warning`. |
| `SD-LOADER-001` | `loader-target` | Calls to the game's trust-layer write methods (`ModLoader.SetModEnabled`, `ReorderMods`, `ForgetMod`, `ApproveAndEnable`, `SetDeveloperMode`; `ModTrust.Approve`, `Refresh`, `Revoke`, `MarkStopped`, `SetDeveloperMode`, `StoreFolderHash`; `ModTrustList.LoadUnsigned`, `TryFetchBlocking`; `ModWorkshop.Unsubscribe`). `critical`, `refused` for `probably-stolen`. Reading the loader (`ModLoader.Mods`, `IsModEnabled`, `ModTrust.Get`, `ModTrustList.Check`) is not reported. |
| `SD-CRED-001` | `credential-access` | String constants naming browser or wallet credential stores. A name counts in full only as a whole path word (`wordBoundary`): `/Cookies` does, `/CookieSpirit` does not. A match inside a longer word is still reported, as a `notice` with no game verdict. |
| `SD-PAYLOAD-001/002` | `payload` | An embedded executable (MZ, ELF, Mach-O), and a bundled Harmony, MonoMod or Cecil. An embedded executable or a scanned assembly that is on the [allowlist](#allowlist) (unmodified official builds) is not an unknown payload: it reports once under `SD-PAYLOAD-002` (`notice` by default, `critical`/`refused` for `probably-stolen`). |
| `SD-OBFUSC-001..010` | `obfuscation` | Code the scanner cannot read, packed resource archives (`SD-OBFUSC-007`, `warning` by default), small static lookup tables (`SD-OBFUSC-008`, `notice`), machine-renamed identifiers (`SD-OBFUSC-009`) and control-flow flattening (`SD-OBFUSC-010`); see below. |
| `SD-CRYPTO-001..006` | `crypto` | Symmetric ciphers (AES, Rijndael, DES, 3DES, RC2, ChaCha20-Poly1305, `CryptoStream`), asymmetric ones (RSA, DSA, ECDSA, ECDH), DPAPI (`ProtectedData`, a `warning` because stealers use it to open browser stores), third-party libraries (BouncyCastle, libsodium wrappers), native crypto imports (`bcrypt`, `crypt32`, `CryptEncrypt`), and cipher tables in static data. Hashing and random numbers are not reported. All `notice` except DPAPI. |
| `SD-ANTI-001..003` | `anti-analysis` | Debugger checks (managed and native) and strings naming VMs, sandboxes and analysis tools. |
| `SD-PERSIST-001` | `persistence` | Strings for Run keys, startup folders, scheduled tasks, autostart and cron. |
| `SD-EXFIL-001` | `exfiltration` | Strings for webhooks, bot APIs and anonymous file hosts. An address counts in full only when it is not cut out of a longer word (`wordBoundary`): `https://transfer.sh/x` does, the key `broker.ivy.transfer.short` does not. A match inside a longer word is still reported, as a `notice`. |
| `SD-RECON-001/002` | `recon` | Machine and user identifiers, WMI queries, MAC addresses; public-IP lookup services. |
| `SD-INJECT-001/002` | `injection` | Native process-injection imports (`WriteProcessMemory`, `CreateRemoteThread` and similar); executable-memory imports (`VirtualAlloc`, `VirtualProtect`). |
| `SD-INPUT-001..003` | `input-capture` | Keyboard hooks and polling, clipboard access, screenshots, microphone and camera. |
| `SD-PROCESS-005/006` | `process` | Strings for shells and script hosts (`cmd.exe`, `powershell`, `mshta`, `rundll32`, `certutil`), and native P/Invoke process creation (`CreateProcess`, `ShellExecute`, `WinExec`, `system`, `popen`, `execve`, `posix_spawn`). |
| `SD-CAPA-NNN` | various | Inherited from capa-rules; see below. |

A more specific rule on the same instruction suppresses a less specific one (`suppressedBy`), so a single call is reported once.

### Folded findings

Four rules that match many harmless calls are marked `foldPerTarget` in the pack: `SD-FILE-002` (read-only file access), `SD-NET-002` (other network calls), `SD-DYNLOAD-002` (dynamic code) and `SD-REFLECT-003` (computed reflection). Within one assembly, matches of one of these rules with the same `matchedTarget` become one finding at the first location, with `occurrences` giving the count. Different targets stay separate findings, so `File.Exists` and `File.ReadAllText` are still two lines. Destructive and write calls (`SD-FILE-001`) and every other rule are never folded. The number of matches is unchanged; only the repetition is. On 1,114 real Workshop mods the four rules went from 15,703 findings to 4,446, and the whole report set from 19,599 findings to 7,845 together with the Costura and `SD-CAPA-017` changes below.

`SD-CAPA-017` (capa's "generate method via reflection") matches the call that creates a dynamic method. It no longer matches each `ILGenerator.Emit*` call, which `SD-DYNLOAD-002` already leaves out because a dynamic method writes hundreds of them. `scripts/import-capa-rules.py` drops `System.Reflection.Emit.ILGenerator` for the same reason, so a refresh does not bring them back.

## Obfuscation and unscannable code

| Rule | Trigger |
| --- | --- |
| `SD-OBFUSC-001` | A method body that does not decode as valid IL. |
| `SD-OBFUSC-002` | A resource of unknown format, at least 512 bytes, with entropy above 7.5 bits per byte. Text and known media (PNG, JPEG and similar) are not flagged. `critical` for a game whose loader refuses it (`probably-stolen`), and where the same assembly also has another concealment finding (`SD-OBFUSC-003`, `-004`, `-006`), a structural one (`SD-OBFUSC-009`, `-010`) or a way to load code (`SD-DYNLOAD-001`, `-003`, `SD-PAYLOAD-001`). On its own, for a game with no verdict, it is a `warning` (`standaloneSeverity`): mods also ship their own binary formats, such as mesh and motion data, which look like ciphertext by entropy. |
| `SD-OBFUSC-003` | The same test applied to static field data (`FieldRVA`). |
| `SD-OBFUSC-004` | A base64 string constant of 1024 characters or more. |
| `SD-OBFUSC-005` | At least 10 identifiers, a quarter or more unreadable (control, invisible or private-use characters). |
| `SD-OBFUSC-006` | An obfuscator marker type or namespace (ConfuserEx, SmartAssembly, Eazfuscator, Sans_Protector and similar). |
| `SD-OBFUSC-007` | A packed archive resource (ZIP, GZip or Costura `.compressed`), `warning` by default and `critical` (`refused`) for `probably-stolen`. A GZip resource whose unpacked start is known media or plain text (a `.json.gz`, audio) is not reported. A Costura archive is unpacked in memory (see below). |
| `SD-OBFUSC-008` | Static `<PrivateImplementationDetails>` data under 4 KB with entropy between 7.5 and 7.75 (`notice`, such as compiled lookup tables). |
| `SD-OBFUSC-009` | At least 50 identifiers, and one of three renaming patterns is common: sequential names (`Class12`, `Struct3`, `method_7`, `smethod_2`, `int_5`) in 25% or more; random-looking names (`wI0WeGLh8V`, `m_` plus a 32-digit hex GUID) in 20% or more; two- or three-letter mixed-case names (`aBM`, `Vy`) in 20% or more. Compiler data holders (`<PrivateImplementationDetails>`, `__StaticArrayInitTypeSize`), names starting with `<`, special-name and overriding methods are not counted. `warning`, one finding per assembly. |
| `SD-OBFUSC-010` | A method with a dispatcher: a `switch` that at least four unconditional jumps return to, where most of those jumps end in a state update (a constant, a store, or arithmetic on the state). This is how ConfuserEx and similar obfuscators flatten a method's control flow so a decompiler shows one big loop. `warning`, one finding per assembly that names the first method and how many were flattened. |

`SD-OBFUSC-009` and `SD-OBFUSC-010` are `warning` on their own. They become `critical` when the same assembly also has a concealment finding (`SD-OBFUSC-002`, `-003`, `-004` or `-006`: packed data, an overlong base64 string or an obfuscator marker) or when both of them match. A name pattern or a dispatcher alone can be an author's habit; two independent signs cannot. The finding's `matchedTarget` then ends with `[corroborated by <rule ids>]`. Only the severity changes: no game verdict is added.

**Costura.** Costura.Fody embeds libraries in a mod as deflate-compressed resources named `costura.<name>.dll.compressed`. The Scanner unpacks each one in memory (at most 64 MB packed and 256 MB unpacked) and judges it by what it is: a library whose unpacked SHA-256 is on the [allowlist](#allowlist) is trusted like a loose copy (silent, or reported once under its `reportAs` rule, so a bundled Harmony still leaves `SD-PAYLOAD-002`); debug symbols are ignored; a library that is not on the allowlist is not scanned, and all of them in one assembly are reported as **one** `SD-OBFUSC-007` finding that gives the count and the first five names. A resource that does not unpack to a library is reported on its own, as before. An embedded library is never given a name-based pass: only its digest counts.

Any `obfuscation` finding adds the coverage reason `obfuscation-suspected` to its target, with the rule IDs as detail, and the report's coverage becomes `partial`. The thresholds of `SD-OBFUSC-001..008` come from the game's own scanner. The thresholds of `SD-OBFUSC-009` and `SD-OBFUSC-010` were set against about 1,400 assemblies from Steam Workshop mods for Escape from Duckov and Probably Stolen: the highest value among mods with readable code is 17% for random-looking names (in a 30-name assembly), 8% for short names and 0% for sequential names, and none of those mods has a flattened method.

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

## Libraries the mod does not ship

`knownLibraryReferences` in the pack lists well-known libraries a mod may reference without shipping them; today `0Harmony`. A reference to one that nothing in the scan supplies is listed in the report's `coverage.knownLibraryReferences` (assembly and referencing file) and does not add the `reference-unresolved` reason, so it no longer makes coverage `partial` by itself. The mod's own calls into the library are matched by name as before. Any other unresolved reference still makes coverage partial. On the same 1,114 mods, 90 reports that were partial only because of `0Harmony` became complete.

## Coverage reasons for unreadable code

An assembly the Scanner can open but not read in full stays `analyzed` and the report says what was skipped. Each reason is one entry per assembly, with a count in `detail`:

| Reason | Meaning |
| --- | --- |
| `method-il-undecodable` | An IL method body that does not decode (also reported as `SD-OBFUSC-001`). |
| `method-native-body` | Methods whose body is native machine code, as in a mixed-mode C++/CLI assembly. They are not IL, so they are neither analyzed nor reported as obfuscation. |
| `pinvoke-import-unreadable` | P/Invoke declarations whose import points outside the metadata tables. The rest of the assembly was still read. |

## Allowlist

The `allowlist` block at the end of the rule pack lists binaries that were checked byte for byte against their publisher's build. It keeps well-known libraries, mainly Harmony and MonoMod, from burying a mod's own code under thousands of findings and from being reported as unknown payloads (the native `exhelper_*` helpers inside `0Harmony.dll` are one example).

An entry matches by **SHA-256 of the whole file** (or of the unpacked bytes of a Costura resource) and by nothing else: not the file name, the assembly name or the version string. A copy with one changed byte is a different file and is scanned like any other.

| Field | Meaning |
| --- | --- |
| `id` | `AL-` and the first 12 hex digits of the digest in capitals, so a report line leads back to its entry. |
| `sha256`, `name`, `version` | The digest, the component and the publisher's version. |
| `origin` | Where the digest was checked, such as `nuget:Lib.Harmony/2.4.1/lib/net472/0Harmony.dll`. Required. |
| `reason`, `added` | Why the file is trusted and the date it was added (`yyyy-mm-dd`). |
| `reportAs` | Optional rule id. Set to `SD-PAYLOAD-002` for bundled patch frameworks, which still leave one finding so each game's own verdict applies (Probably Stolen refuses a bundled Harmony). Without it the match is silent. |

What a match does:

- A **scanned target** (a file in the report's scope) is not read again. Its target entry shows `status: analyzed` with `reason: allowlisted:AL-…`, and the `reportAs` rule, if any, adds one finding with `matchedTarget: allowlisted assembly AL-…: <name> <version>`. Coverage is not made partial by the match.
- An **embedded resource** that is an executable is reported once under `reportAs`, or not at all.
- A target with `role: "library"` is only resolved for references, as before.

Trust comes from a checked origin, not from how many mods ship a file. Maintain the list with `scripts/allowlist.py`:

```bash
python3 scripts/allowlist.py check                                   # validate the block
python3 scripts/allowlist.py candidates <workshop content dir>... \
    --nuget Lib.Harmony --nuget MonoMod.Core [--apply]               # hash downloaded mods, verify against NuGet
python3 scripts/allowlist.py add-nuget Lib.Harmony --file 0Harmony.dll --min-version 2.2.0 --apply
python3 scripts/allowlist.py add path/to/file.dll --name Lib --version 1.2 --origin <url> --reason "<why>"
```

`candidates` lists the digests found in downloaded mods that are not on the allowlist. With `--nuget` it adds, under `--apply`, only those that equal a build in the official package; the rest are listed as `unverified` and need a person to find the publisher's build and use `add`. After changing the allowlist, raise `ruleSetVersion` (here and in `RulePackTests`) and run the tests.

## What it does not check

- Hashing, random numbers and weak-algorithm findings (MD5, SHA-1, DES as a weakness) are not reported.
- Folder-level payload and opaque-file checks. They need the host to stage the files and are not part of the managed scan.
- Harmony attribute analysis (patch targets named in `[HarmonyPatch]`, including patches on `GunModPlacements`, the loader and trust types, libraries the game ships such as `Newtonsoft.Json`), `UnpatchAll` with a null or `"*"` id, and `ES3` writes to the player's approval keys. Only calls to the trust-layer write methods are reported (`SD-LOADER-001`).
- Type names written bare, without an assembly, in reflection are not resolved against the game's assemblies.
- A "literal" argument is only reported when the stack analysis can prove it. It gives up at branches, so a computed verdict can be a false positive but a literal verdict is never invented.

## Compatibility

Golden reports are pinned to the frozen `1.0.0` pack in `tests/HagiCode.ModScanner.Tests/golden/rules/`. The engine still reproduces them, so a consumer that ignores `severity` and `gameVerdict` sees the same findings as before.
