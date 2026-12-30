.intel_syntax noprefix

# ==============================================================================
# src/main.s — RAZOR-ASM Zero-Libc ELF64 CLI Entrypoint (_start)
# ==============================================================================
# Commands:
#   ./razor audit <elf_path>   Zero-libc ELF64 hardening & AVX2 gadget audit
#   ./razor chaos              Run all 10 live verification scenarios (RZR-01..10)
#   ./razor selftest           Alias for chaos
#   ./razor bench              Benchmark Scalar vs 128-bit SSE2 vs 256-bit AVX2
#   ./razor cpuid              Display CPUID ISA capabilities & CRC32C self-hash
#   ./razor help               Show usage
# ==============================================================================

.section .rodata
cmd_audit:       .asciz "audit"
cmd_chaos:       .asciz "chaos"
cmd_selftest:    .asciz "selftest"
cmd_bench:       .asciz "bench"
cmd_cpuid:       .asciz "cpuid"
cmd_help:        .asciz "help"
cmd_h:           .asciz "-h"
cmd_help2:       .asciz "--help"

msg_usage:
    .ascii "RAZOR-ASM v1.0.0 — Pure x86-64 Assembly ELF64 Auditor, AVX2 SIMD Gadget Scanner & ptrace Syscall Firewall\n"
    .ascii "Author: Jacob William Dishongh (@jdishongh3) | Zero libc | Static ELF64\n\n"
    .ascii "Usage:\n"
    .ascii "  ./razor audit <path>   Audit any Linux ELF64 binary (PIE/NX/RWX/RELRO/Canary/FORTIFY/CET + AVX2 gadgets)\n"
    .ascii "  ./razor chaos          Run all 10 live verification scenarios (RZR-01..RZR-10)\n"
    .ascii "  ./razor selftest       Alias for chaos\n"
    .ascii "  ./razor bench          Benchmark Scalar vs 128-bit SSE2 vs 256-bit AVX2 over 32 MiB\n"
    .ascii "  ./razor cpuid          Inspect CPUID SIMD/CRC32C features & live .text CRC32C\n"
    .asciz "  ./razor help           Show this help\n"

msg_audit_err:   .asciz "ERROR: Failed to open or parse valid x86-64 ELF64 binary.\n"
msg_missing_arg: .asciz "ERROR: 'audit' requires a path argument. Example: ./razor audit /bin/sh\n"
msg_unknown_cmd: .asciz "ERROR: Unknown command. Run './razor help' for usage.\n"

.section .text

.global _start
_start:
    # Linux x86-64 initial stack layout at _start:
    #   [rsp + 0]  = argc
    #   [rsp + 8]  = argv[0]
    #   [rsp + 16] = argv[1]
    #   [rsp + 24] = argv[2]
    mov r12, qword ptr [rsp + 0]    # r12 = argc
    lea r13, [rsp + 8]              # r13 = argv
    and rsp, -16                    # align stack to 16 bytes
    sub rsp, 160                    # 144B ElfAuditResult + alignment

    cmp r12, 2
    jb .Lrun_chaos                  # default command: chaos

    mov r14, qword ptr [r13 + 8]    # r14 = argv[1]

    # Check "audit"
    mov rdi, r14
    lea rsi, [rip + cmd_audit]
    call cstr_eq
    test eax, eax
    jnz .Ldo_audit

    # Check "chaos"
    mov rdi, r14
    lea rsi, [rip + cmd_chaos]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    # Check "selftest"
    mov rdi, r14
    lea rsi, [rip + cmd_selftest]
    call cstr_eq
    test eax, eax
    jnz .Lrun_chaos

    # Check "bench"
    mov rdi, r14
    lea rsi, [rip + cmd_bench]
    call cstr_eq
    test eax, eax
    jnz .Lrun_bench

    # Check "cpuid"
    mov rdi, r14
    lea rsi, [rip + cmd_cpuid]
    call cstr_eq
    test eax, eax
    jnz .Lrun_cpuid

    # Check help flags
    mov rdi, r14
    lea rsi, [rip + cmd_help]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_h]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    mov rdi, r14
    lea rsi, [rip + cmd_help2]
    call cstr_eq
    test eax, eax
    jnz .Lshow_help

    # Unrecognized subcommand -> fail closed with exit code 2!
    lea rdi, [rip + msg_unknown_cmd]
    call print_err_cstr
    mov edi, 2
    call sys_exit_group

.Lshow_help:
    lea rdi, [rip + msg_usage]
    call print_cstr
    xor edi, edi
    call sys_exit_group

.Ldo_audit:
    cmp r12, 3
    jae .Ldo_audit_path
    lea rdi, [rip + msg_missing_arg]
    call print_err_cstr
    mov edi, 2
    call sys_exit_group

.Ldo_audit_path:
    mov r15, qword ptr [r13 + 16]   # argv[2] = file path
    mov rdi, r15
    mov rsi, rsp
    call razor_audit_elf_file
    test eax, eax
    js .Ldo_audit_fail

    mov rdi, r15
    mov rsi, rsp
    call razor_print_audit_report
    xor edi, edi
    call sys_exit_group

.Ldo_audit_fail:
    lea rdi, [rip + msg_audit_err]
    call print_err_cstr
    mov edi, 1
    call sys_exit_group

.Lrun_chaos:
    call razor_run_chaos
    mov rdi, rax
    call sys_exit_group

.Lrun_bench:
    call razor_run_bench
    mov rdi, rax
    call sys_exit_group

.Lrun_cpuid:
    call razor_print_cpuid
    xor edi, edi
    call sys_exit_group

.section .note.GNU-stack,"",@progbits
