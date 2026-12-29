# apkripper

Rust command for REMnux. Reads hostile APKs and prints facts and locations: no explanations, no score, no family name.

## Existing tools on REMnux
These are not rebuilt.
- DroidLysis: about 100 behaviour patterns (SMS, accessibility, emulator checks) and SDK filtering. It takes its code and manifest from apktool, or its code from baksmali if apktool fails. It flags an APK as packed only from its main activity.
- APKiD: packers, obfuscators, compilers.

## Measurements
Taken on 2026-12-28 on 102 APKs: TrickMo, SpyNote, TeaBot, Hook, Konfety, Godfather and two published BadPack-style samples. They do not describe Android malware in general.
- Hidden code: 55 APKs have a dex and name manifest classes that no dex contains. In 50 of them exactly one manifest class is present. In every one at least half are missing.
- DroidLysis flags 26 of those 55 as packed and misses 28. It gave no report for one. It flagged none of the 40 it reported on where every class is present.
- Manifest readable without repair: apk-info 101, apkInspector 100, jadx 99, apktool 47.
- apktool after repair: 77 with MalFixer, 71 with `apk-info repack`, 90 with either.
- The 12 left: 8 made-up resource type names, 2 duplicate manifest attributes, 2 other damage.
- Native code in `lib/`: 6 APKs, 1 of them ARM-only.

## Parser crate
`apkscope` 0.3.0 (Apache-2.0), pinned to the exact version, for the zip, manifest, resource table, signatures and dex. apk-info is not a dependency.

On the 102 APKs, measured on 2026-12-28:
- It reads the same 101 manifests as apk-info, and finds the same 55 APKs with hidden code as the measurement above.
- It took 8 seconds for all 102, with no panics.
- Each of the 54 APKs that apk-info calls tampered gets at least one note from it. It has no note for three things apk-info names: an entry path that runs through a file, a wrong resource package header size, and a wrong string count. `apkripper` checks those three itself.
- Its `GapBetweenEntries` and `PrefixData` notes also appear on 6 APKs that apk-info calls clean, so neither counts as tampering alone.
- The manifest must be read with `Zip::read_as`, which reads an entry as Android does. `Zip::read` returned no bytes or cut the manifest short on 12 of the 102.

Dex parsing compared on harmless files:

| crate | valid files | damaged files | result |
|---|---|---|---|
| `apkscope` | same counts as baksmali | no panics, slowest 50 ms, 85% of classes kept | chosen |
| `asc-dex` | same counts as baksmali | stalls for 27 s on one file, in its exception handler parser | rejected |
| `libpokedex` | same classes, methods, strings and calls | refuses 85% of them | rejected |

- `apkscope` stalled for 70 s on one damaged file until the caller limited the work per file. `loader` therefore reads at most 8 times the size of a dex, counting code and names, and reports when it stops.
- `apkscope` refuses a dex with an unknown version number. `apkripper` reports that as a finding.
- Risk: the crate was first published on 2026-12-01 and has one author. If it is abandoned, fork it.

## v1: code locations
- `pkg`: from `apkscope`
- `signer`: SHA-256 and owner of each signing certificate, the schemes that use it, and whether it is one of Android's public test keys. Newest scheme first, because Android checks only the newest one that its version supports. Where that is v2 or v3, the v1 certificate is not checked, so it need not belong to the signer. Signatures are not verified because, as of 2026-12-28, all 100 signed APKs in the 102 samples had valid ones. Instead, the hash in the v2 or v3 signature is compared with the file, to show edits made after signing. An editor who also replaces the hash is not caught. v1-only APKs are `not checked`. v1 follows Android's `StrictJarVerifier`, which ignores the case of file names and compares issuer names by text. Not read: v1 signatures with BER indefinite lengths, which are reported as a problem.
- `tamper`: what is wrong in each damaged file, with the bad value. The manifest and the resource table get their own line. Dex files with the same damage share one, and so do other files. No verdict. Offsets go in `--json`. The zip checks use `apkscope`. The manifest and the resource table get their own chunk walk, because `apkscope` 0.3.0 alone gives no note on 17 of the 41 malformed APKs in `tests/fixtures/`. With the chunk walk, `tamper` names the damage in 40 of them. `apkripper` fails to open the last one, `zip-central-directory-shifted`. Not covered: damage inside a dex. Android's own framework package is flagged for repeated package IDs because it has them.
- `entry`: components in start order, each with its dex or `MISSING`. When only a few are present, they are listed first as the likely unpacker. An `activity-alias` has no class of its own, so its target activity is checked instead. In the screen layout, an app with no class missing shows the startup components, any component with a duplicate attribute, and a count of the rest. Also reports when there is no launcher activity, marks an activity that only other apps can open (`info`, no icon), and marks which of any duplicate attributes Android uses.
- `payload`: files that hold code outside the usual places, or that could be hiding it. The module doc in `src/sections/payload/mod.rs` lists the rules. They come from the 55 packed samples, measured on 2026-12-28. In 30 of them, the hidden file was opened and defined every missing class. In 15 more, the unpacker names the file. All 45 files are in `assets/`. The smallest is 200 KB. The other 10 have no confirmed file. At commit `1fdd88a`, on all 102 samples, `payload` lists all 45 files and opens the 27 encrypted with RC4. In each of the 10 samples with no confirmed file, it also lists an encrypted-looking file. None of these is confirmed as the payload. At v0.1.1, on 100 random F-Droid apps, `payload` lists two files, a dex and an APK. Both hold code. A dex that can be read is searched for the missing classes. As of 2026-12-28, 27 of the 30 opened files are encrypted with RC4 under a key that is a string in the app's dex. `payload` tries every string there as a key. `--extract` saves what it opened.
- `loader`: methods that load a dex, open a `PackageInstaller` session or name a file from `payload`. If at least half of the manifest classes are missing, calls are also followed from the startup classes that are present. Each reached method that has one of the `Action`s in `loader.rs` or names a payload is listed with them. Those calls are followed because, as of 2026-12-29, only 5 of the 55 packed samples call a dex loader directly outside common libraries. The module doc in `src/sections/loader.rs` has the rules and what they miss. At commit `9f70e26`, on all 102 samples, `loader` lists code in each of the 55 packed ones, 3 classes in the median and 15 at most. That code names 32 of the 45 known payload files. In the 10 samples with no confirmed file, it names no likely payload: only `ddabe599` names files, and those are native libraries used by a login SDK. In `9aadd8fb` it finds only dex loads in classes named like Android's support library. In 35 of the 47 samples outside those 55, `loader` lists code that loads a dex or installs an app.
- `--json`

## v2: more decryption and bot analysis
- More decryption in `payload`: XOR and AES, besides RC4. Tries keys from string constants, small files in the APK, SHA-1 or SHA-256 of asset names, and the signing certificate. A result counts only if it is a valid dex, zip or ELF; triage then runs on it.
- `cmds`: methods with at least 10 `String.equals` or `HashMap.put` calls on constant strings, most strings first, with their strings. Known libraries are skipped. Outside those, `equals` matches 53 of the 102 APKs and `HashMap.put` 7. Many `equals` matches are `onAccessibilityEvent`, which may be screen text and not commands. The paper's other three rules (string arrays, static fields, instance fields) are left out: on the clean F-Droid app they match 66, 111 and 9 methods, and `equals` matches 1. Rules from JunWei Song, "Hunting potential C2 commands in Android malware via Smali string comparison and control flow analysis", Virus Bulletin 2025: <https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/Hunting-potential-C2-commands-in-Android-malware-via-Smali-string-comparison-and-control-flow-analysis.pdf>
- `strdec`: likely string decoders, being methods that take a string or bytes, return a string and have many callers
- `net` and `tags`: URLs, WebSocket hosts, Telegram dead drops, build and campaign tags
- `diff a.apk b.apk`: classes, commands, assets, signer, servers

## Runtime analysis
For code that `loader` cannot follow and payloads that `payload` cannot open. Not built yet. Without `--run`, `apkripper` never runs a sample.
- `apkripper setup`: checks that the machine can run an Android emulator, installs one pinned emulator and Android version, and saves a clean snapshot. It needs internet.
- `apkripper --run sample.apk`: starts the emulator from the clean snapshot, runs the sample, collects each dex that Android loads, and discards the changes to the emulator. The dex files are listed in `payload` and searched for the missing classes. `--extract` saves them. Without `setup`, it stops with an error that says to run it.
- `--run` uses only the emulator that `setup` installed, so it cannot install a sample on a connected phone.
- It is an option and not a separate program, because it fills in the same report.
- Platform: Linux x86-64 with hardware virtualization, at first.
- The machine is the user's part: disposable, and offline during `--run`. malware-lab provides one, calls both commands and copies out the results. REMnux never runs samples.
- Trial, before any of this is built: run three packed samples by hand on the Android emulator, on an x86 instance with nested virtualization, and destroy the instance afterwards. Choose them from the 25 whose payload `apkripper` does not open. If no dex comes out, `--run` is dropped, and XOR and AES decryption come next.
- Fallback: Redroid on a Graviton instance, if the hidden payloads turn out to need ARM. Redroid runs ARM code natively but shares the host's kernel.
- Unknown until the trial: how many samples detect the emulator, how many payloads contain ARM code, and which Android version to pin.
- Out of reach offline: payloads that are downloaded, and server replies.
- Later: keys, decoded strings and network capture. For the network, the machine routes to INetSim on REMnux, which shows C2 hosts and the first message sent.

## Later
- Damage inside a dex, in `tamper`
- `--fix out.apk`: repair zip, manifest and resource table, then decode the result again. MalFixer and `apk-info repack` already cover most files. Test apktool 3.0.3 on the 8 with made-up type names first.
- Run the sample's own string and payload decoders in a small Dalvik interpreter. Dropped if the runtime trial dumps the payloads.
- `native`: JNI methods matched to `.so` exports
- `framework`: Flutter, Hermes, Unity or MAUI, and the file that holds the code
- `xref`, `--jadx`, `--yara`, `--frida`

## Releases
- This repository is public on GitHub. Each tagged release has a static `x86_64-unknown-linux-musl` binary and its SHA-256.
- malware-lab downloads a pinned release and checks the hash, as planned for `ps-format`. `lab tools` installs it until `lab sync` exists.
- No samples in the repository. Test APKs are harmless ones.

## Checks
- apk-info's 42 anomaly test APKs run on the Mac. Real samples run only on REMnux.
- v1 finds the same 55 APKs with hidden code as the measurement above, and is compared with DroidLysis on all 102.

## To decide
- Bugs found in `apkscope`, apk-info or MalFixer: report upstream, and fix them there where that is less work.
