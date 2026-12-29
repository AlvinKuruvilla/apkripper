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

On x86-64 Linux, download the latest [release](https://github.com/AlvinKuruvilla/apkripper/releases).
The binary is static, so it runs on any distribution:

```sh
base=https://github.com/AlvinKuruvilla/apkripper/releases/latest/download
file=apkripper-x86_64-unknown-linux-musl.tar.gz
curl -fLO "$base/$file" -fLO "$base/$file.sha256"
sha256sum -c "$file.sha256" && tar xzf "$file"
```

Elsewhere, build it with Rust 1.89 or later:

```sh
cargo install --locked --git https://github.com/AlvinKuruvilla/apkripper
```

You do not need the Android SDK or a device: apkripper reads the APK without
running it.

## Usage

```sh
apkripper sample.apk                 # print the report
apkripper --all sample.apk           # list every component, ELF file and loader method
apkripper --extract sample.apk       # save payloads to sample.extracted/
apkripper -e -d payloads sample.apk  # save them to payloads/
apkripper sample.apk | grep ^payload # one tab-separated line per finding
```

## Reading the report

| section | shows |
|---|---|
| first line | package name, label, version and SDK levels |
| `signer` | signing certificates, signature formats, and whether the file changed after signing |
| `entry` | the components Android can start, each with the dex that defines it, `framework` for Android's own classes, or `MISSING` |
| `payload` | files that hold code outside the usual places, or that could be hiding it |
| `loader` | the classes that load a dex, open a `PackageInstaller` session or name a file from `payload`, and in a packed app what the unpacker's code does |
| `tamper` | what is wrong in each damaged file |

A packed app names classes in its manifest that its dex files do not define,
because it loads them later from another file. `entry` lists those classes.
`payload` counts how many of them each file defines.

An app that is not packed looks like this:

![apkripper on the F-Droid app: every component is in a dex file, with no payload and no tampering](docs/images/fdroid.png)

- `looks encrypted` means that the content looks random. Compressed data of a
  type apkripper does not know looks the same.
- `scrambled` means that the file held a gzip stream whose bytes were changed with
  XOR and addition, as the RatHat family does. The row shows the calculation that
  undoes it. A `holds` row below it is a file found inside.
- `unchanged` means that the file matches the hash in its v2 or v3 signature.
  apkripper does not verify the signature itself.

- `loader` does not follow code that is reached only through reflection or native
  code. It also does not find a file name that the app decrypts at run time.

## Saving payloads

`--extract` saves decrypted payloads, hidden dex files, and hidden zip and APK
files that contain a dex. From a scrambled file or its bundle, it saves only dex
files, and zip and APK files that contain a dex. A zip that holds only dex files is saved as separate
dex files, ready for `jadx`.

Saved files are not executable. Files that already exist are never changed.

> [!WARNING]
> Treat the saved files as malware. Use `--extract` only on a machine meant for
> it.

## Roadmap

- [x] Find the classes missing from a packed app
- [x] Find files that hold or could be hiding code
- [x] Decrypt RC4 payloads with keys from the app's strings
- [x] Open gzip payloads scrambled with XOR and addition
- [x] Report damage in the zip, manifest and resource table
- [x] Prebuilt Linux binaries
- [x] Show the code that loads each payload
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

To release, set the version in `Cargo.toml` and run `cargo check` to update
`Cargo.lock`. Commit both files and push the commit. Then push a tag whose
message is the release notes:

```sh
git tag -a v0.2.0 && git push origin v0.2.0
```

The release workflow tests and builds the tagged commit, then publishes the
GitHub release. Before 1.0, a change to the piped output or the options raises
the second number, because scripts depend on both. Any other change raises the
third.

Do not add malware to this repository. The APKs in `tests/fixtures` are harmless
files from [apk-info](https://github.com/delvinru/apk-info).

## License

[MIT](LICENSE). The APKs in `tests/fixtures` are under
[Apache-2.0](tests/fixtures/LICENSE).
