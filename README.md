# RAZOR-ASM — Zero-Libc x86-64 Assembly ELF64 Auditor, 256-Bit AVX2 Gadget Scanner & `ptrace(2)` Syscall Firewall

[![CI](https://github.com/jdishongh3/razor-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/razor-asm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Language: 100% x86-64 Assembly](https://img.shields.io/badge/x86--64%20Assembly-100%25-00d4ff.svg)](src/main.s)
[![Binary Size: 16.3 KB](https://img.shields.io/badge/Static%20ELF64-16.3%20KB%20(0%20libc)-22c55e.svg)](Makefile)

**Live Interactive Pages:**
- **Project Overview:** [https://jdishongh3.github.io/razor-asm/](https://jdishongh3.github.io/razor-asm/)
- **Interactive ELF64, AVX2 & `ptrace` Workbench:** [https://jdishongh3.github.io/razor-asm/lab.html](https://jdishongh3.github.io/razor-asm/lab.html)
- **Empirical Verification & SIMD Benchmark Report:** [https://jdishongh3.github.io/razor-asm/report.html](https://jdishongh3.github.io/razor-asm/report.html)

---

## Executive Summary

**`razor-asm`** is a **`16,328`-byte (`15.9 KB`)** stripped static Linux x86-64 binary written **100% in hand-assembled Intel-syntax x86-64 assembly** (`3,162` LOC across 6 modules, **0 libc, 0 C/C++, 0 external dependencies, 0 RWX segments, NX stack**).

It combines three hardware-level Linux binary & runtime defense subsystems inside a single standalone executable:

1. **Section-Header-Independent ELF64 Hardening Auditor (`src/elf_audit.s`)** — Maps any real Linux ELF64 executable (`mmap(PROT_READ)`), walks `PT_LOAD`, `PT_DYNAMIC`, `PT_GNU_STACK`, `PT_GNU_RELRO`, and `PT_GNU_PROPERTY` program headers, resolves `.dynstr` directly from `DT_STRTAB` virtual addresses via enclosing `PT_LOAD` (`p_vaddr -> p_offset` — works even on `sstrip`ped binaries with section headers removed!), and computes an exact `0–100` hardening posture score (`PIE`, `NX`, `0 RWX`, `RELRO`, `Stack Canary`, `FORTIFY_SOURCE`, `DT_RPATH/RUNPATH`, `Intel CET/IBT`).
2. **`CPUID` + `XGETBV`-Dispatched Multi-ISA SIMD Gadget-Surface Scanner & SSE4.2 `CRC32C` Integrity Engine (`src/simd_scan.s`)** — Scans executable segments across **Scalar (`1B/iter`)**, **128-bit SSE2 (`16B/iter`)**, and **256-bit AVX2 (`32B/iter` `vpcmpeqb`/`vpmovmskb`/`popcnt`)** with bit-for-bit identical output across non-aligned buffers and SIMD boundary-straddling instructions (`ret`, `syscall`, `syscall;ret` SROP, `int 0x80`/`sysenter`, indirect JOP `call/jmp reg`, Intel CET `endbr64`), reaching **`11,011–11,184 MiB/s` (`0.32 cycles/byte`, `21.1x` over scalar)** alongside hardware `crc32` integrity verification.
3. **Unprivileged Linux `ptrace(2)` Argument-Inspecting Syscall Firewall & Hardware `DR0`/`DR7` Zero-Patch Breakpoint Engine (`src/tracer.s`)** — Forks a controlled tracee, intercepts syscalls via `PTRACE_O_TRACESYSGOOD`, peeks remote process strings & `sockaddr_in` structs via raw kernel `SYS_ptrace(PTRACE_PEEKDATA)` (`r10` output pointer ABI), surgically neutralizes unauthorized `openat("/etc/shadow")`, `openat("/root/.ssh/id_rsa")`, `connect(169.254.169.254:80)` AWS IMDS SSRF, and `execve("/bin/sh")` by rewriting `orig_rax = -1` and injecting exact `-EACCES`/`-EPERM` return codes *without killing the tracee* (benign `/proc/version` still succeeds), and proves **zero-patch (`0xCC`-free)** execution trapping via CPU hardware debug registers **`DR0`/`DR7`** verified with SSE4.2 `CRC32C`.

---

## Verified Architecture & Measured Telemetry

| Metric | Measured Result | Verification Method |
|---|---|---|
| **Source Composition** | `3,162` LOC — **100.0% Pure x86-64 Assembly** (`6` `.s` files) | `as --64` + `ld -static -nostdlib` |
| **Stripped Binary Size** | **`16,328 bytes` (`15.9 KB`)** (`7,926 B` `.text`, `3,684 B` `.rodata`) | `stat -c '%s'` & `readelf -SW razor` |
| **Runtime Dependencies** | **`0` libc / `0` dynamic deps / `0` RWX / NX stack** | `make verify-elf` (`readelf -d/-lW`) |
| **256-Bit AVX2 Throughput** | **`11,011–11,184 MiB/s` (`0.32 cyc/B`)** | `./razor bench` (`32 MiB`, `rdtsc` + `CLOCK_MONOTONIC`) |
| **AVX2 vs Scalar Speedup** | **`21.07x–21.21x`** (`12.37x–13.15x` SSE2 vs Scalar) | Bit-exact parity across all 3 ISAs |
| **Live Verification Suite** | **`10 / 10 PASSED` (`RZR-01` .. `RZR-10`)** | `./razor chaos` (unprivileged) |
| **Hardware `DR0`/`DR7` Trap** | **`SIGTRAP` at exact `RIP = 0x401e70`, `0` bytes patched** | `CRC32C = 0x6d92c5b8` before & after |

---

## Multi-ISA SIMD Benchmark (`./razor bench` — 32 MiB = 512 × 64 KiB)

| Scanner ISA | Lane Width | Measured Throughput | Cycles / Byte | Speedup vs Scalar | Parity (`ret` / `srop` / `endbr64`) |
|---|---:|---:|---:|---:|---|
| **Scalar Reference** | `1 B / iter` | `522 MiB/s` | `6.92 cyc/B` | `1.00x` | `393,216` / `131,072` / `131,072` |
| **128-Bit SSE2** | `16 B / iter` | `6,466–6,876 MiB/s` | `0.52–0.55 cyc/B` | **`12.37x–13.15x`** | `393,216` / `131,072` / `131,072` (exact) |
| **256-Bit AVX2 + `POPCNT`** | `32 B / iter` | **`10,702–11,184 MiB/s`** | **`0.32–0.33 cyc/B`** | **`20.47x–21.21x`** | `393,216` / `131,072` / `131,072` (exact) |

---

## Real ELF64 Hardening Audits (`./razor audit <path>`)

| Target Binary | Size | Exec Bytes | PIE | NX | RWX | RELRO | Canary | FORTIFY | RPATH | CET/IBT | `ret` / `srop` / `endbr64` | Score |
|---|---:|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|---:|
| **Hostile ELF64 (`RZR-02`)** | `296 B` | `32 B` | NO | NO | **1** | NONE | NO | NO | **YES** | NO | `3` / **`1`** / `0` | **`0 / 100` (F)** |
| **`./razor` (Self-Audit)** | `16,328 B` | `7,926 B` | NO | YES | `0` | Static 0-GOT | NO | NO | NONE | NO | `125` / `17` / `0` | **`85 / 100` (B)** |
| **`/bin/sh` (`dash`)** | `133,832 B` | `84,625 B` | YES | YES | `0` | FULL | YES | YES | NONE | YES | `692` / `0` / `187` | **`100 / 100` (A)** |
| **`/usr/bin/ls`** | `179,080 B` | `107,065 B` | YES | YES | `0` | FULL | YES | YES | NONE | YES | `975` / `0` / `258` | **`100 / 100` (A)** |

> **Why `./razor` scores `85/100` instead of a self-congratulatory `100/100`:** `src/elf_audit.s` resolves `.dynstr` exclusively through `PT_DYNAMIC` `DT_STRTAB -> PT_LOAD` virtual-to-file translation rather than naive whole-file substring search, eliminating false positives from `.rodata` search literals. It accurately credits `./razor` for static zero-GOT posture, NX stack, `0` RWX segments, `0` RPATH, and `0` legacy `int 0x80` traps while truthfully deducting for non-PIE static base, absent glibc stack canary, and absent CET `endbr64`.

---

## Live 10-Scenario Verification Suite (`./razor chaos`)

```text
=== RAZOR-ASM LIVE 10-SCENARIO VERIFICATION SUITE ===
[PASS] RZR-01  Multi-ISA SIMD Bit-Exact Parity (Scalar == SSE2 == AVX2 on 4117B boundary corpus)
[PASS] RZR-02  Hostile Synthetic ELF64 Audit (RWX=1, ExecStack, RPATH, SROP, Score=0/100 Grade F)
[PASS] RZR-03  Self-Audit /proc/self/exe (Static 0-libc, NX Stack, 0 RWX, Score>=80)
[PASS] RZR-04  Real System Binary Audit /bin/sh (PIE, NX, 0 RWX, RELRO, AVX2 gadget telemetry)
[PASS] RZR-05  ptrace Syscall Firewall: BLOCK openat("/etc/shadow") -> injected -EACCES (-13)
[PASS] RZR-06  ptrace Syscall Firewall: BLOCK openat("/root/.ssh/id_rsa") -> injected -EACCES (-13)
[PASS] RZR-07  ptrace Syscall Firewall: BLOCK connect(169.254.169.254:80 IMDS) -> injected -EACCES (-13)
[PASS] RZR-08  ptrace Syscall Firewall: BLOCK execve("/bin/sh") -> injected -EPERM (-1)
[PASS] RZR-09  ptrace Syscall Firewall: ALLOW benign openat("/proc/version") -> valid fd without kill
[PASS] RZR-10  Hardware DR0/DR7 Zero-Patch Breakpoint: SIGTRAP at exact RIP & 0xCC-free CRC32C match

VERIFICATION SUMMARY: 10 / 10 PASSED  (ptrace syscalls inspected: 9, DR0 RIP=0x0000000000401e70, CRC32C=0x6d92c5b8)
```

---

## Quick Start (Linux x86-64, Zero Dependencies Beyond `binutils`)

```bash
git clone https://github.com/jdishongh3/razor-asm.git
cd razor-asm
make razor          # Assembles 16.3 KB static zero-libc ./razor binary
make verify-elf     # Verifies 0 libc, NX stack, 0 RWX, and self-audits ./razor
./razor cpuid       # Inspects CPUID SSE2 / SSE4.2+CRC32C / AVX2+OSXSAVE dispatch
./razor audit /bin/sh
./razor chaos       # Runs all 10 live verification scenarios (RZR-01..RZR-10)
./razor bench       # Benchmarks Scalar vs 128-bit SSE2 vs 256-bit AVX2 (32 MiB)
```

---

## Repository Layout

| File | LOC | Responsibility |
|---|---:|---|
| [`src/sys.s`](src/sys.s) | `391` | Raw x86-64 Linux syscalls (`openat`, `fstat`, `mmap`, `fork`, `wait4`, `ptrace`, `socket`, `connect`, `execve`, `clock_gettime`), `CPUID`+`XGETBV` ISA detection, serialized `rdtsc`, string/memory & decimal/hex I/O |
| [`src/simd_scan.s`](src/simd_scan.s) | `407` | Bit-exact Scalar, 128-bit SSE2, and 256-bit AVX2 (`vpcmpeqb`/`vpmovmskb`/`popcnt`/`vzeroupper`) gadget-surface scanners + SSE4.2 hardware `crc32` integrity engine |
| [`src/elf_audit.s`](src/elf_audit.s) | `752` | Section-header-independent ELF64 program-header & `PT_DYNAMIC` parser, `DT_STRTAB -> PT_LOAD` virtual-to-file translation, deterministic `0–100` posture scorer & formatter |
| [`src/tracer.s`](src/tracer.s) | `730` | Unprivileged `ptrace(2)` syscall firewall (`PTRACE_O_TRACESYSGOOD`, raw `PTRACE_PEEKDATA`, `orig_rax = -1` surgical deny + `-EACCES`/`-EPERM` injection) & hardware `DR0`/`DR7` zero-patch breakpoint engine |
| [`src/chaos.s`](src/chaos.s) | `721` | Embedded `296`-byte hostile ELF64 test fixture, `10`-scenario live verification suite (`RZR-01`..`RZR-10`), `CPUID` reporter, and `32 MiB` Multi-ISA SIMD benchmark |
| [`src/main.s`](src/main.s) | `161` | Zero-libc `_start` CLI dispatcher (`audit`, `chaos`, `selftest`, `bench`, `cpuid`, `help`) |

---

## Author & Portfolio Context

Created by **Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Systems Security Engineer, and author of *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`).

Part of the **15-Layer Vertical Security Architecture** at [github.com/jdishongh3](https://github.com/jdishongh3), complementing [`sigil-asm`](https://github.com/jdishongh3/sigil-asm) (Layer 0 cryptographic microkernel) and [`anvil-asm`](https://github.com/jdishongh3/anvil-asm) (Layer 1 W^X native JIT compiler) as **Layer 2: Bare-Metal Binary Inspection, SIMD Telemetry & Kernel `ptrace` Enforcement**.
