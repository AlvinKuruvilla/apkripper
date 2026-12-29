#!/usr/bin/env bash
# Takes the README screenshots. Needs vhs, ttyd and the JetBrainsMono Nerd Font.
set -euo pipefail

cd "$(dirname "$0")/../.."
images=$PWD/docs/images
cargo build --quiet --release
PATH=$PWD/target/release:$PATH

# A new directory each time, because apkripper prints "already saved" when the
# payloads are there from an earlier run.
mkdir -p tmp
work=$(mktemp -d "$PWD/tmp/images.XXXXXX")
cd "$work"

python3 "$images/sample.py" ../../tests/fixtures/manifest-attribute-layout.apk sample.apk
curl -fsSL -o fdroid.apk https://f-droid.org/repo/org.fdroid.fdroid_2000053.apk
echo "dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959  fdroid.apk" | shasum -a 256 -c - >/dev/null

# Usage: screenshot NAME HEIGHT COMMAND
screenshot() {
  # `tamper` is the last section, so the report is complete once it is there.
  cat >"$1.tape" <<TAPE
Output $1.gif
Set Shell "bash"
Set FontFamily "JetBrainsMono Nerd Font Mono"
Set FontSize 24
Set Width 1450
Set Height $2
Set Padding 36
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 12
Set TypingSpeed 10ms
Hide
Type "PS1='\\[\\e[32m\\]$\\[\\e[0m\\] '; clear"
Enter
Sleep 500ms
Show
Type "$3"
Enter
Wait+Screen@20s /tamper +[a-z0-9]+/
Sleep 500ms
Screenshot $1.png
Sleep 500ms
TAPE
  vhs "$1.tape" </dev/null >"$1.log"
  cp "$1.png" "$images/"
}

screenshot packed 650 "apkripper --extract sample.apk" &
packed=$!
screenshot fdroid 830 "apkripper fdroid.apk" &
wait $!
wait "$packed"
