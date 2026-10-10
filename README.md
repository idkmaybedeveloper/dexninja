# dexninja

binary ninja plugin adding support for android dex files

provides:
- **dex** binary view - parses the dex, lays out one function per method with a
  smali-ish symbol name, maps try/catch blocks as comments
- **smali** architecture - disassembles dalvik bytecode

instruction decoding, lengths and control flow come from the
[`dalvik2`](https://github.com/idkmaybedeveloper/dalvik2) crate; strings are
decoded as mutf8 (not plain utf-8); a core subset of opcodes is lifted to LLIL

## build

```
cargo build --release
```

then copy `target/release/libdexninja.dylib` (`.so` / `.dll`) to binjas user
plugins dir:
- macos: `~/Library/Application Support/Binary Ninja/plugins/`
- linux: `~/.binaryninja/plugins/`
- windows: `%APPDATA%\Binary Ninja\plugins\`

## thanks

[banjo](https://github.com/ivision-research/banjo)