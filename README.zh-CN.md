# apk-shared-uid-unlock

对声明了 `android:sharedUserId="android.uid.system"` 的 Android 应用做脱壳前置处理。

[English](README.md) | 简体中文

很多厂商应用会在 Manifest 里写 `android:sharedUserId="android.uid.system"`。Android
只允许平台签名的包加入这个共享 UID，所以重签过的副本在安装阶段就会被拒绝：
`INSTALL_FAILED_SHARED_USER_INCOMPATIBLE`。进程起不来，也就无从脱壳。

这个工具把二进制 `AndroidManifest.xml`（AXML）里的字符串做等长替换，改成
`android.uid.sysadm`。字符串池里的偏移和长度都不变，因此不需要重建资源。改完后 APK
可以安装，以独立 UID 启动；`--dump` 会用 Frida 从内存里取出解密后的 dex。

## 依赖

- Android SDK build-tools（`zipalign`、`apksigner`）和 JDK（`keytool`）
- Python 3；只有 `--dump` 需要 `frida`
- 可 adb 的设备；`--dump` 需要 frida-server

## 用法

```bash
pip install -r requirements.txt
export ANDROID_HOME=/path/to/android-sdk

# 改 Manifest -> 重打包 -> zipalign -> 签名 -> 验签 -> 安装
python src/priv_unlock.py app.apk --install

# 安装后顺便从内存里取出所有通过自校验的 dex
python src/priv_unlock.py app.apk --install --dump

# 已安装的应用单独 dump
adb forward tcp:27042 tcp:27042
python src/dex_dump.py --package com.example.app --out dumps

# 批量处理
python src/priv_unlock.py incoming/*.apk --out out/
```

## 产物

| 文件 | 说明 |
| --- | --- |
| `<name>_unlocked.apk` | 改过 Manifest，v1+v2+v3 签名 |
| `<name>_dumps/classesN.dex` | 通过自校验的 dex |
| `<name>_dumps/manifest.json` | 每个 dex 的版本、string 数和 class 数、SHA-1 |

dex 必须同时满足四项才会落盘：`header_size == 0x70`、`endian_tag == 0x12345678`、
adler32 和 SHA-1 与文件头一致。

## 限制

- 真正依赖系统身份的功能会抛 `SecurityException`，属于预期结果。
- 改了 sharedUserId 之后不再与系统应用共享数据目录。
- 设备上已有同名 shared user 且证书不同时，安装会失败；用 `--keystore` 传入对应证书。
- 强完整性校验、反调试和运行期签名自检不在处理范围内。

## 文档

- [docs/field-notes.md](docs/field-notes.md)：实战中遇到的报错与判断依据
- [docs/technique.md](docs/technique.md)：AXML 字符串池与等长替换的条件

## 另一种做法

- [onfrie/android-signature-bypass](https://github.com/onfrie/android-signature-bypass)
  改 `services.jar` 跳过签名校验，需要 userdebug 或 eng 系统并开 adb root；本工具不改动设备。

## 许可证

MIT
