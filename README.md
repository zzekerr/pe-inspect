# pe-inspect

Small CLI tool to look inside Windows `.exe` / `.dll` files: architecture, image base, entry point, sections, imports (by name or ordinal, including delay-load) and exports. Works with PE32 and PE32+ and only uses the Rust standard library, no crates.

I got tired of opening the Developer Command Prompt every time I wanted to check what an exe imports, so I made my own. It's a single small exe and it doesn't choke on broken or weird files (there's a bunch of tests for that). `dumpbin` does way more, but this is what I actually use.

## Usage

Grab `pe-inspect.exe` from [Releases](https://github.com/zzekerr/pe-inspect/releases), open a terminal in the folder where you saved it and run:

```bat
pe-inspect.exe -i "C:\Windows\System32\where.exe"
pe-inspect.exe -s -i "C:\Windows\System32\where.exe"
```

(Remember the quotes if the path has spaces.)

You can pass more than one file. Reports come out in the same order as the arguments:

```bat
pe-inspect.exe -i "%SystemRoot%\System32\where.exe" "%SystemRoot%\System32\kernel32.dll"
```

If one of the files fails, the error goes to stderr, the rest keeps going and the exit code is `1` at the end.

If just the imports or exports are broken, it still prints the rest, and the error goes to stderr.

### Options

| Option | What it shows |
| --- | --- |
| `-a`, `--all` | Everything (default if you don't pass any report option) |
| `-H`, `--headers` | Format, architecture, image base, entry point |
| `-s`, `--sections` | Section table (RVA, offsets, sizes, R/W/X) |
| `-i`, `--imports` | Imports and delay-load imports |
| `-e`, `--exports` | Exported functions (ordinal, RVA, name, forwarder) |
| `-j <n>`, `--jobs <n>` | Number of threads for batches |
| `-h`, `--help` | Help |
| `-V`, `--version` | Version |
| `--` | Everything after this is a path |

### Threads

With a lot of files the tool splits the work between threads. By default it only does that when it's worth it: 8+ files with `-i` or `-e` (up to 4 threads, or 8 threads with 20+ files), or 32+ files otherwise. `-j 1` forces it to run sequentially.

Quick numbers on my machine (20 logical CPUs, `-i`, output to `NUL`, median of a bunch of runs):

| Files | `-j 1` | auto |
| ---: | ---: | ---: |
| 10 | 7.6 ms | 7.2 ms |
| 20 | 9.0 ms | 7.8 ms |
| 80 | 15.3 ms | 11.6 ms |

So for a handful of files it barely matters.

## Building

Needs Rust 1.88+.

```bat
cargo build --release --locked
target\release\pe-inspect.exe -a "C:\Windows\System32\where.exe"
```

Tests:

```bat
cargo test --locked
```

## Demo in C

There are two tiny C programs in `demo/` to compare the output against `dumpbin`. Build them from the Visual Studio **Developer Command Prompt**:

```bat
cl /nologo /W4 /MT demo\hello.c /Fodemo\hello.obj /Fedemo\hello.exe
cargo run --release -- -a demo\hello.exe
dumpbin /headers /imports demo\hello.exe
```

Output looks something like this (x64):

```text
Format     PE32+ (image)
Machine    x64 (0x8664)
Image base 0x140000000
Entry RVA  0x00001338

Sections (6)
  Name         RVA        Virt size  Raw offset Raw size   Flags
  .text        0x00001000 0x00014da0 0x00000400 0x00014e00 R-X
  .rdata       0x00016000 0x0000a7b2 0x00015200 0x0000a800 R--
  ...

Imports (1)
  KERNEL32.dll
    GetCurrentProcessId
    ...
```

`demo/delay.c` is for testing delay-load imports (`USER32.dll` / `MessageBoxW` should show up under `Delay-load imports`):

```bat
cl /nologo /W4 /MT demo\delay.c /Fodemo\delay.obj /Fedemo\delay.exe /link /DELAYLOAD:user32.dll delayimp.lib user32.lib
cargo run --release -- -i demo\delay.exe
```

## Notes

Most of the parsing is just converting RVAs into file offsets. Using the demo above: `.text` starts at RVA `0x1000` and is stored at file offset `0x400`, so the entry point at RVA `0x1338` is at `0x400 + (0x1338 - 0x1000) = 0x738` in the file. You also have to check that the address isn't in the part of the section that only exists in memory (virtual size bigger than raw size), otherwise you end up reading garbage.

Since the input can be any random file, there are some limits so a broken or malicious exe can't make it read forever: 256 MiB max file size, 4096 DLLs, 65536 imported symbols and 4096 bytes per name.

Reference: [Microsoft PE format docs](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
