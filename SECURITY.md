# Security Policy & Responsible Research Scope

## Defensive Scope

`razor-asm` (`https://github.com/jdishongh3/razor-asm`) is a 100% pure x86-64 assembly, zero-libc defensive binary-security auditor and runtime containment research engine implementing:
- Zero-libc ELF64 hardening posture auditing (`PIE`, `NX`, `0 RWX`, `RELRO`, `Canary`, `FORTIFY`, `RPATH`, `Intel CET/IBT`)
- `CPUID`-dispatched 256-bit AVX2 / 128-bit SSE2 vectorized ROP/JOP/Syscall/SROP gadget scanning
- Live unprivileged `ptrace(2)` argument-inspecting syscall firewall (inspecting remote paths & IPv4 `sockaddr_in` structures to block `/etc/shadow`, `~/.ssh/id_rsa`, `169.254.169.254` IMDS SSRF, and unauthorized `execve`)
- Hardware `DR0`/`DR7` execute-breakpoint trapping with SSE4.2 hardware `CRC32C` zero-patch `.text` integrity verification

All probes in `src/chaos.s` and `src/tracer.s` operate strictly against synthetic in-memory ELF buffers and locally forked test child processes.

## Reporting a Vulnerability

If you discover an ELF64 parser bounds bug, AVX2 boundary defect, or `ptrace` policy bypass in `razor-asm`, please report it privately via GitHub Security Advisories at:
`https://github.com/jdishongh3/razor-asm/security/advisories/new`
