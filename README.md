<p align="center">
  <img src="docs/images/logo.svg" alt="apkripper logo: an app icon unzipped to show the code inside" width="112">
</p>

<h1 align="center">apkripper</h1>

<p align="center">
  A triage tool for Android malware.
</p>

<p align="center">
  <a href="https://github.com/AlvinKuruvilla/apkripper/actions/workflows/ci.yml"><img src="https://github.com/AlvinKuruvilla/apkripper/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.89%2B-blue.svg" alt="Rust 1.89 or later"></a>
</p>

![apkripper on a packed APK: the launcher class is missing, and an RC4-encrypted asset that defines it is decrypted and saved](docs/images/packed.png)

The APK in this screenshot is a harmless one, packed for the example.

## Installing

```sh
cargo install --locked --git https://github.com/AlvinKuruvilla/apkripper
```

You need Rust 1.89 or later. You do not need the Android SDK or a device:
apkripper reads the APK without running it.

## Usage

```sh
apkripper sample.apk                 # print the report
apkripper --all sample.apk           # list every component and ELF file
apkripper --extract sample.apk       # save payloads to sample.extracted/
apkripper -e -d payloads sample.apk  # save them to payloads/
apkripper sample.apk | grep ^payload # one tab-separated line per finding
```

## Reading the report

| section | shows |
|---|---|
| first line | package name, label, version and SDK levels |
| `signer` | signing certificates, signature formats, and whether the file changed after signing |
| `entry` | the components Android can start, each with the dex that defines it, or `MISSING` |
| `payload` | files that hold code outside the usual places, or that could be hiding it |
| `tamper` | what is wrong in each damaged file |

A packed app names classes in its manifest that its dex files do not define,
because it loads them later from another file. `entry` lists those classes.
`payload` counts how many of them each file defines.

An app that is not packed looks like this:

![apkripper on the F-Droid app: every component is in a dex file, with no payload and no tampering](docs/images/fdroid.png)

- `looks encrypted` means that the content looks random. Compressed data of a
  type apkripper does not know looks the same.
- `unchanged` means that the file matches the hash in its v2 or v3 signature.
  apkripper does not verify the signature itself.

## Saving payloads

`--extract` saves decrypted payloads, hidden dex files, and hidden zip and APK
files that contain a dex. A zip that holds only dex files is saved as separate
dex files, ready for `jadx`.

Saved files are not executable. Files that already exist are never changed.

> [!WARNING]
> Treat the saved files as malware. Use `--extract` only on a machine meant for
> it.

## Roadmap

- [x] Find the classes missing from a packed app
- [x] Find files that hold or could be hiding code
- [x] Decrypt RC4 payloads with keys from the app's strings
- [x] Report damage in the zip, manifest and resource table
- [ ] Prebuilt Linux binaries
- [ ] Show the code that loads each payload
- [ ] JSON output
- [ ] Decrypt XOR and AES payloads
- [ ] Report damage inside dex files
- [ ] List bot commands, server addresses and string decoders
- [ ] Compare two samples
- [ ] Repair a damaged APK so that other tools can open it

[`PLAN.md`](PLAN.md) has the details, and the measurements behind them.

## Development

```sh
cargo fmt --check && cargo clippy --all-targets && cargo test
```

Do not add malware to this repository. The APKs in `tests/fixtures` are harmless
files from [apk-info](https://github.com/delvinru/apk-info).

## License

[MIT](LICENSE). The APKs in `tests/fixtures` are under
[Apache-2.0](tests/fixtures/LICENSE).
