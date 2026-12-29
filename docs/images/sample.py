"""Builds the harmless packed APK for the README screenshot.

This script renames the test app's launcher class in classes.dex, so the class
that the manifest names is missing. The original dex goes into an RC4-encrypted
asset.
"""

import io
import random
import sys
import zipfile
from pathlib import Path

LAUNCHER = b"tinyapp/MainActivity;"
# The same length as LAUNCHER, so every offset in the dex stays valid.
RENAMED = b"tinyapp/LoadActivity;"
# apkripper tries the strings in the app's dex as keys, so the key has to be one
# of them.
KEY = b"attr"


def rc4(key: bytes, data: bytes) -> bytes:
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) % 256
        state[i], state[j] = state[j], state[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) % 256])
    return bytes(out)


def main(source: Path, target: Path) -> None:
    noise = random.Random(1)
    with zipfile.ZipFile(source) as apk:
        files = {name: apk.read(name) for name in apk.namelist()}
    dex = files["classes.dex"]
    assert dex.count(LAUNCHER) == 1

    # The three noise sizes are arbitrary, but a file under 100 KB is not listed
    # as encrypted.
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as inner:
        inner.writestr("classes.dex", dex + noise.randbytes(1_400_000))
        inner.writestr("classes2.dex", dex + noise.randbytes(400_000))

    files["classes.dex"] = dex.replace(LAUNCHER, RENAMED)
    files["assets/config.json"] = rc4(KEY, payload.getvalue())
    files["assets/fonts.bin"] = noise.randbytes(312_000)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as apk:
        for name, data in files.items():
            apk.writestr(name, data)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
