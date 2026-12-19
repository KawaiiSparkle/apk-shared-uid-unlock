# apk-shared-uid-unlock

A pre-processing step for unpacking Android apps that declare
`android:sharedUserId="android.uid.system"`.

English | [简体中文](README.zh-CN.md)

Many OEM apps set `android:sharedUserId="android.uid.system"` in their manifest.
Android only lets packages signed with the platform key join that shared UID, so a
re-signed copy is rejected at install time with
`INSTALL_FAILED_SHARED_USER_INCOMPATIBLE`. Nothing runs, so there is nothing to
unpack yet.

This tool rewrites the string in the binary `AndroidManifest.xml` (AXML) to an
equal-length alias, `android.uid.sysadm`. Offsets and lengths in the string pool do
not change, so no resource rebuild is needed. The APK installs, starts under its own
UID, and `--dump` pulls the decrypted dex out of memory with Frida.

## Requirements

- Android SDK build-tools (`zipalign`, `apksigner`) and a JDK (`keytool`)
- Python 3; `frida` only for `--dump`
- An `adb` device; frida-server for `--dump`

## Usage

```bash
pip install -r requirements.txt
export ANDROID_HOME=/path/to/android-sdk

# patch manifest -> repack -> zipalign -> sign -> verify -> install
python src/priv_unlock.py app.apk --install

# same, then dump every self-validating dex from memory
python src/priv_unlock.py app.apk --install --dump

# dump later, from an installed app
adb forward tcp:27042 tcp:27042
python src/dex_dump.py --package com.example.app --out dumps

# batch
python src/priv_unlock.py incoming/*.apk --out out/
```

## Output

| File | |
| --- | --- |
| `<name>_unlocked.apk` | manifest patched, signed with v1+v2+v3 |
| `<name>_dumps/classesN.dex` | dex that passed the checks |
| `<name>_dumps/manifest.json` | version, string/class counts, SHA-1 per dex |

A dumped dex is written only if all four checks pass: `header_size == 0x70`,
`endian_tag == 0x12345678`, adler32 and SHA-1 match the header.

## Limits

- Code that actually needs system identity fails with `SecurityException`; that is
  expected.
- The app no longer shares data with system apps under the shared UID.
- If the same shared user already exists with a different certificate, the install
  fails; pass a matching key with `--keystore`.
- Strong integrity checks, anti-debugging and runtime signature checks are out of
  scope.

## Docs

- [docs/field-notes.md](docs/field-notes.md) - observed errors and how to read them
- [docs/technique.md](docs/technique.md) - AXML string pool and the equal-length condition

## Alternative

- [onfrie/android-signature-bypass](https://github.com/onfrie/android-signature-bypass)
  patches `services.jar` to skip the signature checks. It needs a userdebug or eng
  build with adb root; this tool leaves the device untouched.

## License

MIT
