.intel_syntax noprefix

# ==============================================================================
# src/chaos.s — 10-Scenario Live Verification Suite (RZR-01..RZR-10),
#               CPUID ISA Reporter & Multi-ISA (Scalar / SSE2 / AVX2) Benchmark
# ==============================================================================

.section .rodata

# ==============================================================================
# Embedded Synthetic Hostile Unhardened ELF64 Binary (296 bytes) for RZR-02:
#   - ET_EXEC (non-PIE), EM_X86_64
#   - PT_LOAD with PF_R|PF_W|PF_X (RWX segment!) containing:
#       syscall;ret (0F 05 C3), int 0x80 (CD 80), sysenter (0F 34),
#       jmp rax (FF E0), call rdx (FF D2), ret (C3), ret 8 (C2 08 00)
#   - PT_GNU_STACK with PF_R|PF_W|PF_X (Executable stack!)
#   - PT_DYNAMIC with DT_RPATH (Library hijack vector!), 0 RELRO, 0 Canary
# Expected audit score: 0 / 100 (Grade F - CRITICAL EXPOSURE)
# ==============================================================================
.balign 8
hostile_elf64_image:
    # --- Elf64_Ehdr (64 bytes, offset 0x000..0x03F) ---
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0                         # e_ident padding (8 bytes)
    .word 2                         # e_type = ET_EXEC (non-PIE)
    .word 62                        # e_machine = EM_X86_64
    .long 1                         # e_version
    .quad 0x401000                  # e_entry
    .quad 64                        # e_phoff
    .quad 0                         # e_shoff
    .long 0                         # e_flags
    .word 64                        # e_ehsize
    .word 56                        # e_phentsize
    .word 3                         # e_phnum
    .word 0                         # e_shentsize
    .word 0                         # e_shnum
    .word 0                         # e_shstrndx

    # --- Phdr 0: PT_LOAD RWX (56 bytes, offset 0x040..0x077) ---
    .long 1                         # p_type = PT_LOAD
    .long 7                         # p_flags = PF_R|PF_W|PF_X (RWX!)
    .quad 232                       # p_offset = 0x0E8
    .quad 0x401000                  # p_vaddr
    .quad 0x401000                  # p_paddr
    .quad 32                        # p_filesz
    .quad 32                        # p_memsz
    .quad 0x1000                    # p_align

    # --- Phdr 1: PT_GNU_STACK RWE (56 bytes, offset 0x078..0x0AF) ---
    .long 0x6474e551                # p_type = PT_GNU_STACK
    .long 7                         # p_flags = PF_R|PF_W|PF_X (Exec Stack!)
    .quad 0                         # p_offset
    .quad 0                         # p_vaddr
    .quad 0                         # p_paddr
    .quad 0                         # p_filesz
    .quad 0                         # p_memsz
    .quad 16                        # p_align

    # --- Phdr 2: PT_DYNAMIC (56 bytes, offset 0x0B0..0x0E7) ---
    .long 2                         # p_type = PT_DYNAMIC
    .long 6                         # p_flags = PF_R|PF_W
    .quad 264                       # p_offset = 0x108
    .quad 0x402000                  # p_vaddr
    .quad 0x402000                  # p_paddr
    .quad 32                        # p_filesz
    .quad 32                        # p_memsz
    .quad 8                         # p_align

    # --- Hostile .text payload (32 bytes, offset 0x0E8..0x107) ---
    .byte 0x0F, 0x05, 0xC3          # syscall; ret (SROP)
    .byte 0xCD, 0x80                # int 0x80 (legacy trap)
    .byte 0x0F, 0x34                # sysenter (legacy trap)
    .byte 0xFF, 0xE0                # jmp rax (indirect JOP)
    .byte 0xFF, 0xD2                # call rdx (indirect JOP)
    .byte 0xC3                      # ret
    .byte 0xC2, 0x08, 0x00          # ret 8
    .fill 17, 1, 0x90               # nop padding to 32 bytes

    # --- Dynamic section (32 bytes, offset 0x108..0x127) ---
    .quad 15, 1                     # DT_RPATH (library hijack!)
    .quad 0, 0                      # DT_NULL
.set HOSTILE_ELF_LEN, 296

# ==============================================================================
# Adversarial ELF64 Regression Fixtures (verified inside RZR-02):
#   1. adv_elf_phoff_wrap: e_phoff = -56 (UINT64 wraparound -> must reject -1!)
#   2. adv_elf_dup_stack:  PT_GNU_STACK(RW) followed by PT_GNU_STACK(RWE) -> NX=0!
#   3. adv_elf_non_cet:    PT_GNU_PROPERTY with ISA-only note -> has_cet_prop=0!
#   4. adv_elf_true_cet:   PT_GNU_PROPERTY with X86_FEATURE_1_IBT -> has_cet_prop=1!
#   5. adv_elf_et_rel:     ET_REL object file (e_type=1) -> must reject -1!
#   6. adv_elf_str_wrap:   DT_STRTAB with wrapping p_offset=-0x400 -> no spoof!
# ==============================================================================
.balign 8
adv_elf_phoff_wrap:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62
    .long 1
    .quad 0x401000, -56, 0          # e_phoff = 0xFFFFFFFFFFFFFFC8 (-56)!
    .long 0
    .word 64, 56, 1, 0, 0, 0
.set ADV_PHOFF_WRAP_LEN, 64

.balign 8
adv_elf_dup_stack:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62
    .long 1
    .quad 0x401000, 64, 0
    .long 0
    .word 64, 56, 2, 0, 0, 0
    # Phdr 0: PT_GNU_STACK RW (NX)
    .long 0x6474e551, 6
    .quad 0, 0, 0, 0, 0, 16
    # Phdr 1: PT_GNU_STACK RWE (EXEC — must override to NX=0!)
    .long 0x6474e551, 7
    .quad 0, 0, 0, 0, 0, 16
.set ADV_DUP_STACK_LEN, 176

.balign 8
adv_elf_non_cet:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62
    .long 1
    .quad 0x401000, 64, 0
    .long 0
    .word 64, 56, 1, 0, 0, 0
    .long 0x6474e553, 4             # PT_GNU_PROPERTY
    .quad 120, 0x401000, 0x401000, 32, 32, 8
    .long 4, 16, 5                  # NT_GNU_PROPERTY_TYPE_0
    .ascii "GNU\0"
    .long 0xC0008002, 4, 1, 0       # GNU_PROPERTY_X86_ISA_1_NEEDED (NOT CET!)
.set ADV_NON_CET_LEN, 152

.balign 8
adv_elf_true_cet:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62
    .long 1
    .quad 0x401000, 64, 0
    .long 0
    .word 64, 56, 1, 0, 0, 0
    .long 0x6474e553, 4             # PT_GNU_PROPERTY
    .quad 120, 0x401000, 0x401000, 32, 32, 8
    .long 4, 16, 5                  # NT_GNU_PROPERTY_TYPE_0
    .ascii "GNU\0"
    .long 0xC0000002, 4, 3, 0       # GNU_PROPERTY_X86_FEATURE_1_AND (IBT|SHSTK!)
.set ADV_TRUE_CET_LEN, 152

.balign 8
adv_elf_et_rel:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 1, 62                     # e_type = ET_REL (1) -> must reject!
    .long 1
    .quad 0, 0, 0
    .long 0
    .word 64, 0, 0, 0, 0, 0
.set ADV_ET_REL_LEN, 64

.balign 8
adv_elf_str_wrap:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62
    .long 1
    .quad 0x400000, 64, 0
    .long 0
    .word 64, 56, 2, 0, 0, 0
    # Phdr 0: PT_LOAD with wrapping p_offset = -0x400
    .long 1, 4
    .quad -0x400, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000
    # Phdr 1: PT_DYNAMIC at 0xC0
    .long 2, 6
    .quad 176, 0x4000B0, 0x4000B0, 48, 48, 8
    # Dyn entries at 176..223
    .quad 5, 0x400500               # DT_STRTAB (0x500 + -0x400 would wrap to 0x100!)
    .quad 10, 64                    # DT_STRSZ
    .quad 0, 0
    .fill 32, 1, 0                  # pad to offset 256 (0x100)
    .asciz ""
    .asciz "__stack_chk_fail"
    .asciz "__printf_chk"
    .fill 32, 1, 0
.set ADV_STR_WRAP_LEN, 320

# 7. adv_elf_exec_df1pie: ET_EXEC with spoofed DF_1_PIE -> must keep is_pie == 0!
.balign 8
adv_elf_exec_df1pie:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 2, 62                     # e_type = ET_EXEC (non-PIE!)
    .long 1
    .quad 0x401000, 64, 0
    .long 0
    .word 64, 56, 1, 0, 0, 0
    .long 2, 6                      # PT_DYNAMIC at offset 120
    .quad 120, 0x402000, 0x402000, 32, 32, 8
    .quad 0x6ffffffb, 0x08000000    # DT_FLAGS_1 = DF_1_PIE (spoofed on ET_EXEC!)
    .quad 0, 0
.set ADV_EXEC_DF1PIE_LEN, 152

# 8. adv_elf_empty_relro: PT_GNU_RELRO with p_memsz == 0 + DT_BIND_NOW -> relro == 0!
.balign 8
adv_elf_empty_relro:
    .byte 0x7F, 'E', 'L', 'F', 2, 1, 1, 0
    .quad 0
    .word 3, 62                     # ET_DYN
    .long 1
    .quad 0x1000, 64, 0
    .long 0
    .word 64, 56, 2, 0, 0, 0
    .long 0x6474e552, 4             # PT_GNU_RELRO with p_memsz = 0 (no-op!)
    .quad 0, 0, 0, 0, 0, 1
    .long 2, 6                      # PT_DYNAMIC at offset 176
    .quad 176, 0x2000, 0x2000, 32, 32, 8
    .quad 24, 0                     # DT_BIND_NOW
    .quad 0, 0
.set ADV_EMPTY_RELRO_LEN, 208

crc_rfc3720_vec: .ascii "123456789"
.set CRC_RFC3720_LEN, 9
.set CRC_RFC3720_EXP, 0xE3069283

# Edge lengths for misaligned SIMD parity sweep
simd_edge_lens:
    .quad 0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 97, 131
.set SIMD_EDGE_COUNT, 15

path_self_exe:   .asciz "/proc/self/exe"
path_sys_sh:     .asciz "/bin/sh"

# --- Strings for CPUID, Chaos, and Benchmark output ---
s_cpuid_hdr:     .asciz "\n=== RAZOR-ASM HARDWARE CPUID & ISA DISPATCH ===\n"
s_isa_sse2:      .asciz "  128-bit SSE2:              "
s_isa_sse42:     .asciz "  SSE4.2 + CRC32C + POPCNT:  "
s_isa_avx2:      .asciz "  256-bit AVX2 + OSXSAVE:    "
s_isa_active:    .asciz "  Active SIMD Scanner Path:  "
s_isa_on:        .asciz "SUPPORTED\n"
s_isa_off:       .asciz "UNAVAILABLE (auto-fallback)\n"
s_path_avx2:     .asciz "256-bit AVX2 (32B/iter branchless VPSADBW)\n"
s_path_sse2:     .asciz "128-bit SSE2 (32B/iter + PSADBW)\n"
s_self_crc:      .asciz "  dr0_target_fn CRC32C:      "
s_nl:            .asciz "\n"

s_chaos_hdr:     .asciz "\n=== RAZOR-ASM LIVE 10-SCENARIO VERIFICATION SUITE ===\n"
s_pass:          .asciz "[PASS] "
s_fail:          .asciz "[FAIL] "
s_rzr01:         .asciz "RZR-01  Multi-ISA SIMD Bit-Exact Parity (Scalar == SSE2 == AVX2 on 4117B boundary corpus)\n"
s_rzr02:         .asciz "RZR-02  Hostile Synthetic ELF64 Audit (RWX=1, ExecStack, RPATH, SROP, Score=0/100 Grade F)\n"
s_rzr03:         .asciz "RZR-03  Self-Audit /proc/self/exe (Static 0-libc, NX Stack, 0 RWX, Score>=80)\n"
s_rzr04:         .asciz "RZR-04  Real System Binary Audit /bin/sh (PIE, NX, 0 RWX, RELRO, AVX2 gadget telemetry)\n"
s_rzr05:         .asciz "RZR-05  ptrace Syscall Firewall: BLOCK openat(\"/etc/shadow\") -> injected -EACCES (-13)\n"
s_rzr06:         .asciz "RZR-06  ptrace Syscall Firewall: BLOCK openat(\"/root/.ssh/id_rsa\") -> injected -EACCES (-13)\n"
s_rzr07:         .asciz "RZR-07  ptrace Syscall Firewall: BLOCK connect(169.254.169.254:80 IMDS) -> injected -EACCES (-13)\n"
s_rzr08:         .asciz "RZR-08  ptrace Syscall Firewall: BLOCK execve(\"/bin/sh\") -> injected -EPERM (-1)\n"
s_rzr09:         .asciz "RZR-09  ptrace Syscall Firewall: ALLOW benign openat(\"/proc/version\") -> valid fd without kill\n"
s_rzr10:         .asciz "RZR-10  Hardware DR0/DR7 Zero-Patch Breakpoint: SIGTRAP at exact RIP & 0xCC-free CRC32C match\n"
s_chaos_sum:     .asciz "\nVERIFICATION SUMMARY: "
s_of_10:         .asciz " / 10 PASSED"
s_syscalls_seen: .asciz "  (ptrace syscalls inspected: "
s_dr0_meta:      .asciz ", DR0 RIP="
s_crc_meta:      .asciz ", CRC32C="
s_rparen_nl:     .asciz ")\n"

s_bench_hdr:     .asciz "\n=== RAZOR-ASM MULTI-ISA SIMD BENCHMARK (32 MiB = 512 x 64 KiB) ===\n"
s_b_scalar:      .asciz "  Scalar (1B/iter):      "
s_b_sse2:        .asciz "  SSE2   (32B/iter):     "
s_b_avx2:        .asciz "  AVX2   (32B/iter):     "
s_b_mibs:        .asciz " MiB/s  |  "
s_b_cycb:        .asciz " cyc/B  |  gadgets(ret="
s_b_srop:        .asciz ", srop="
s_b_cet:         .asciz ", endbr64="
s_b_end:         .asciz ")\n"
s_b_speedup_sse: .asciz "  SSE2 vs Scalar Speedup: "
s_b_speedup_avx: .asciz "  AVX2 vs Scalar Speedup: "
s_b_x:           .asciz "x  (bit-exact parity verified)\n"
s_b_mismatch:    .asciz "  [FAIL] SIMD PARITY MISMATCH DETECTED!\n"
s_dot:           .asciz "."
s_zero:          .asciz "0"

.section .bss
.balign 64
bench_buf:       .skip 65536        # 64 KiB synthetic x86-64 code buffer

.section .text

# Helper: print fixed-point value (val_x100 / 100).(val_x100 % 100) with 2 decimals
print_fixed2:
    push rbx
    mov rax, rdi
    xor edx, edx
    mov ecx, 100
    div rcx                         # rax = int part, rdx = frac (0..99)
    mov rbx, rdx
    mov rdi, rax
    call print_u64
    lea rdi, [rip + s_dot]
    call print_cstr
    cmp rbx, 10
    jae .Lpf2_frac
    lea rdi, [rip + s_zero]
    call print_cstr
.Lpf2_frac:
    mov rdi, rbx
    call print_u64
    pop rbx
    ret

# Helper: populate 64 KiB bench_buf deterministically with realistic x86-64 opcodes
# including boundary-straddling gadgets at offsets 15, 31, 63, 127, etc.
populate_bench_buf:
    lea rdi, [rip + bench_buf]
    xor ecx, ecx
    mov r8d, 0x13579BDF             # deterministic LCG seed
.Lpb_fill:
    cmp ecx, 65536
    jae .Lpb_inject
    imul r8d, r8d, 1664525
    add r8d, 1013904223
    mov eax, r8d
    shr eax, 24
    # Keep random fill free of accidental target bytes so counts are crisp & structured
    cmp al, 0xC3
    je .Lpb_nop
    cmp al, 0xC2
    je .Lpb_nop
    cmp al, 0x0F
    je .Lpb_nop
    cmp al, 0xCD
    je .Lpb_nop
    cmp al, 0xFF
    je .Lpb_nop
    mov byte ptr [rdi + rcx], al
    inc ecx
    jmp .Lpb_fill
.Lpb_nop:
    mov byte ptr [rdi + rcx], 0x90
    inc ecx
    jmp .Lpb_fill

.Lpb_inject:
    # Plant periodic structured x86-64 gadgets every 256 bytes (256 blocks across 64 KiB)
    # Deliberately straddling 16-byte & 32-byte SIMD lane boundaries!
    xor ecx, ecx
.Lpb_blk:
    cmp ecx, 65536
    jae .Lpb_done
    # Offset +15 (straddles 16B SSE2 boundary): 0F 05 C3 (syscall; ret)
    mov byte ptr [rdi + rcx + 15], 0x0F
    mov byte ptr [rdi + rcx + 16], 0x05
    mov byte ptr [rdi + rcx + 17], 0xC3
    # Offset +30 (straddles 32B AVX2 boundary): F3 0F 1E FA (endbr64!)
    mov byte ptr [rdi + rcx + 30], 0xF3
    mov byte ptr [rdi + rcx + 31], 0x0F
    mov byte ptr [rdi + rcx + 32], 0x1E
    mov byte ptr [rdi + rcx + 33], 0xFA
    # Offset +63 (straddles 32B boundary): CD 80 (int 0x80)
    mov byte ptr [rdi + rcx + 63], 0xCD
    mov byte ptr [rdi + rcx + 64], 0x80
    # Offset +95 (straddles 32B boundary): FF E0 (jmp rax)
    mov byte ptr [rdi + rcx + 95], 0xFF
    mov byte ptr [rdi + rcx + 96], 0xE0
    # Offset +127 (straddles 32B boundary): 0F 34 (sysenter)
    mov byte ptr [rdi + rcx + 127], 0x0F
    mov byte ptr [rdi + rcx + 128], 0x34
    # Offset +160: C3 (ret) & +200: C2 08 00 (ret 8) & +240: FF D7 (call rdi)
    mov byte ptr [rdi + rcx + 160], 0xC3
    mov byte ptr [rdi + rcx + 200], 0xC2
    mov byte ptr [rdi + rcx + 240], 0xFF
    mov byte ptr [rdi + rcx + 241], 0xD7
    add ecx, 256
    jmp .Lpb_blk
.Lpb_done:
    ret

# Helper: print [PASS] or [FAIL] + label; increments r15 on pass
print_case_result:
    # rdi = passed (0/1), rsi = label cstr
    push rsi
    test edi, edi
    jz .Lpcr_fail
    inc r15
    lea rdi, [rip + s_pass]
    call print_cstr
    jmp .Lpcr_lbl
.Lpcr_fail:
    lea rdi, [rip + s_fail]
    call print_cstr
.Lpcr_lbl:
    pop rdi
    jmp print_cstr                  # tail call keeps 16-byte stack alignment!

# ==============================================================================
# void razor_print_cpuid(void)
# ==============================================================================
.global razor_print_cpuid
razor_print_cpuid:
    push rbx
    call cpuid_detect_isa
    mov rbx, rax

    lea rdi, [rip + s_cpuid_hdr]
    call print_cstr

    lea rdi, [rip + s_isa_sse2]
    call print_cstr
    lea rdi, [rip + s_isa_on]
    test rbx, 1
    jnz .Lcp_1
    lea rdi, [rip + s_isa_off]
.Lcp_1:
    call print_cstr

    lea rdi, [rip + s_isa_sse42]
    call print_cstr
    lea rdi, [rip + s_isa_on]
    test rbx, 2
    jnz .Lcp_2
    lea rdi, [rip + s_isa_off]
.Lcp_2:
    call print_cstr

    lea rdi, [rip + s_isa_avx2]
    call print_cstr
    lea rdi, [rip + s_isa_on]
    test rbx, 4
    jnz .Lcp_3
    lea rdi, [rip + s_isa_off]
.Lcp_3:
    call print_cstr

    lea rdi, [rip + s_isa_active]
    call print_cstr
    lea rdi, [rip + s_path_avx2]
    test rbx, 4
    jnz .Lcp_4
    lea rdi, [rip + s_path_sse2]
.Lcp_4:
    call print_cstr

    lea rdi, [rip + s_self_crc]
    call print_cstr
    lea rdi, [rip + dr0_target_fn]
    mov esi, 16
    call razor_crc32c
    mov edi, eax
    call print_hex32
    lea rdi, [rip + s_nl]
    call print_cstr

    pop rbx
    ret

# ==============================================================================
# int razor_run_chaos(void) -> Runs all 10 live verification scenarios (RZR-01..10)
# Returns 0 iff 10/10 pass, 1 otherwise.
# ==============================================================================
.global razor_run_chaos
razor_run_chaos:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 424
    # Stack allocations:
    #   [rsp +   0 ..  47]: GadgetStats scalar (48B)
    #   [rsp +  48 ..  95]: GadgetStats sse2   (48B)
    #   [rsp +  96 .. 143]: GadgetStats avx2   (48B)
    #   [rsp + 144 .. 287]: ElfAuditResult     (144B)
    #   [rsp + 288 .. 351]: FirewallResult     (64B)
    #   [rsp + 352 .. 399]: Dr0Result          (48B)

    xor r15d, r15d                  # pass_count = 0

    lea rdi, [rip + s_chaos_hdr]
    call print_cstr

    # --- RZR-01: Multi-ISA Bit-Exact Parity on 4117B non-aligned boundary corpus ---
    call populate_bench_buf

    # Zero all three 48-byte GadgetStats (18 qwords = 144 bytes)
    xor eax, eax
    mov ecx, 18
    mov rdi, rsp
    rep stosq

    lea rdi, [rip + bench_buf]
    mov esi, 4117                   # non-multiple of 16 & 32 -> tests SIMD + tail + boundaries!
    lea rdx, [rsp + 0]
    call razor_scan_scalar

    lea rdi, [rip + bench_buf]
    mov esi, 4117
    lea rdx, [rsp + 48]
    call razor_scan_sse2

    call cpuid_detect_isa
    mov r12, rax
    test r12, 4
    jz .Lrzr01_no_avx2
    lea rdi, [rip + bench_buf]
    mov esi, 4117
    lea rdx, [rsp + 96]
    call razor_scan_avx2
    jmp .Lrzr01_cmp
.Lrzr01_no_avx2:
    # Mirror SSE2 into AVX2 slot on non-AVX2 CPUs
    lea rsi, [rsp + 48]
    lea rdi, [rsp + 96]
    mov ecx, 6
    rep movsq

.Lrzr01_cmp:
    # Verify scalar == sse2 == avx2 across all 6 uint64_t fields AND ret > 0 && endbr64 > 0
    mov edi, 1
    cmp qword ptr [rsp + 0], 0
    je .Lrzr01_bad
    cmp qword ptr [rsp + 40], 0
    je .Lrzr01_bad
    xor ecx, ecx
.Lrzr01_eq:
    cmp ecx, 6
    jae .Lrzr01_edges
    mov rax, qword ptr [rsp + rcx*8]
    cmp rax, qword ptr [rsp + 48 + rcx*8]
    jne .Lrzr01_bad
    cmp rax, qword ptr [rsp + 96 + rcx*8]
    jne .Lrzr01_bad
    inc ecx
    jmp .Lrzr01_eq

.Lrzr01_edges:
    # Sweep misaligned starts (+1, +7, +15, +31) across edge lengths (0..131)
    # verifying bit-exact Scalar == SSE2 == AVX2 on unaligned & short tails!
    xor r13d, r13d                  # edge index 0..SIMD_EDGE_COUNT-1
.Lrzr01_edge_loop:
    cmp r13, SIMD_EDGE_COUNT
    jae .Lrzr01_crc

    lea rax, [rip + simd_edge_lens]
    mov r14, qword ptr [rax + r13*8] # edge len
    # Misaligned base = &bench_buf[0] + (r13 & 31) + 1
    mov rbx, r13
    and rbx, 31
    inc rbx
    lea rbp, [rip + bench_buf]
    add rbp, rbx

    xor eax, eax
    mov ecx, 18
    mov rdi, rsp
    rep stosq

    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rsp + 0]
    call razor_scan_scalar

    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rsp + 48]
    call razor_scan_sse2

    test r12, 4
    jz .Lrzr01_edge_noavx
    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rsp + 96]
    call razor_scan_avx2
    jmp .Lrzr01_edge_cmp
.Lrzr01_edge_noavx:
    lea rsi, [rsp + 48]
    lea rdi, [rsp + 96]
    mov ecx, 6
    rep movsq

.Lrzr01_edge_cmp:
    xor ecx, ecx
.Lrzr01_edge_eq:
    cmp ecx, 6
    jae .Lrzr01_edge_next
    mov rax, qword ptr [rsp + rcx*8]
    cmp rax, qword ptr [rsp + 48 + rcx*8]
    jne .Lrzr01_bad
    cmp rax, qword ptr [rsp + 96 + rcx*8]
    jne .Lrzr01_bad
    inc ecx
    jmp .Lrzr01_edge_eq
.Lrzr01_edge_next:
    inc r13
    jmp .Lrzr01_edge_loop

.Lrzr01_crc:
    # Saturation test: 8,501 bytes of 100% 0xC3 (exceeds 120-iter SSE2/AVX2 flush bounds!)
    # Guarantees uint8_t vpsubb/psubb lane counters NEVER overflow!
    lea rdi, [rip + bench_buf]
    mov al, 0xC3
    mov ecx, 8501
    rep stosb

    xor eax, eax
    mov ecx, 18
    mov rdi, rsp
    rep stosq

    lea rdi, [rip + bench_buf]
    mov esi, 8501
    lea rdx, [rsp + 0]
    call razor_scan_scalar

    lea rdi, [rip + bench_buf]
    mov esi, 8501
    lea rdx, [rsp + 48]
    call razor_scan_sse2

    test r12, 4
    jz .Lrzr01_sat_noavx
    lea rdi, [rip + bench_buf]
    mov esi, 8501
    lea rdx, [rsp + 96]
    call razor_scan_avx2
    jmp .Lrzr01_sat_cmp
.Lrzr01_sat_noavx:
    lea rsi, [rsp + 48]
    lea rdi, [rsp + 96]
    mov ecx, 6
    rep movsq
.Lrzr01_sat_cmp:
    cmp qword ptr [rsp + 0], 8501
    jne .Lrzr01_bad
    cmp qword ptr [rsp + 48], 8501
    jne .Lrzr01_bad
    cmp qword ptr [rsp + 96], 8501
    jne .Lrzr01_bad

    # Dense 6-class overlap saturation test (8,503B > 250*32B AVX2 flush boundary):
    # Pattern (16B): F3 F3 0F 1E FA | 0F 0F 05 C3 | FF FF D0 FF E7 CD 80
    # Plus trailing 0F 34 to stress all 6 branchless accumulators & overlaps!
    lea rdi, [rip + bench_buf]
    xor ecx, ecx
.Lrzr01_dense_fill:
    cmp ecx, 8512
    jae .Lrzr01_dense_run
    mov byte ptr [rdi + rcx + 0], 0xF3
    mov byte ptr [rdi + rcx + 1], 0xF3
    mov byte ptr [rdi + rcx + 2], 0x0F
    mov byte ptr [rdi + rcx + 3], 0x1E
    mov byte ptr [rdi + rcx + 4], 0xFA
    mov byte ptr [rdi + rcx + 5], 0x0F
    mov byte ptr [rdi + rcx + 6], 0x0F
    mov byte ptr [rdi + rcx + 7], 0x05
    mov byte ptr [rdi + rcx + 8], 0xC3
    mov byte ptr [rdi + rcx + 9], 0xFF
    mov byte ptr [rdi + rcx + 10], 0xFF
    mov byte ptr [rdi + rcx + 11], 0xD0
    mov byte ptr [rdi + rcx + 12], 0xFF
    mov byte ptr [rdi + rcx + 13], 0xE7
    mov byte ptr [rdi + rcx + 14], 0xCD
    mov byte ptr [rdi + rcx + 15], 0x80
    add ecx, 16
    jmp .Lrzr01_dense_fill

.Lrzr01_dense_run:
    mov byte ptr [rdi + 8501], 0x0F
    mov byte ptr [rdi + 8502], 0x34

    xor eax, eax
    mov ecx, 18
    mov rdi, rsp
    rep stosq

    lea rdi, [rip + bench_buf]
    mov esi, 8503
    lea rdx, [rsp + 0]
    call razor_scan_scalar

    lea rdi, [rip + bench_buf]
    mov esi, 8503
    lea rdx, [rsp + 48]
    call razor_scan_sse2

    test r12, 4
    jz .Lrzr01_dense_noavx
    lea rdi, [rip + bench_buf]
    mov esi, 8503
    lea rdx, [rsp + 96]
    call razor_scan_avx2
    jmp .Lrzr01_dense_cmp
.Lrzr01_dense_noavx:
    lea rsi, [rsp + 48]
    lea rdi, [rsp + 96]
    mov ecx, 6
    rep movsq
.Lrzr01_dense_cmp:
    xor ecx, ecx
.Lrzr01_dense_eq:
    cmp ecx, 6
    jae .Lrzr01_crc_chk
    mov rax, qword ptr [rsp + rcx*8]
    test rax, rax
    jz .Lrzr01_bad                  # every one of the 6 classes must be > 0!
    cmp rax, qword ptr [rsp + 48 + rcx*8]
    jne .Lrzr01_bad
    cmp rax, qword ptr [rsp + 96 + rcx*8]
    jne .Lrzr01_bad
    inc ecx
    jmp .Lrzr01_dense_eq

.Lrzr01_crc_chk:
    # Verify RFC 3720 CRC32C("123456789") == 0xE3069283 on BOTH HW and scalar paths!
    lea rdi, [rip + crc_rfc3720_vec]
    mov esi, CRC_RFC3720_LEN
    call razor_crc32c
    cmp eax, CRC_RFC3720_EXP
    jne .Lrzr01_bad

    lea rdi, [rip + crc_rfc3720_vec]
    mov esi, CRC_RFC3720_LEN
    call razor_crc32c_scalar
    cmp eax, CRC_RFC3720_EXP
    jne .Lrzr01_bad

    # Verify HW == scalar CRC32C on 16-byte dr0_target_fn
    lea rdi, [rip + dr0_target_fn]
    mov esi, 16
    call razor_crc32c
    mov ebx, eax
    lea rdi, [rip + dr0_target_fn]
    mov esi, 16
    call razor_crc32c_scalar
    cmp eax, ebx
    jne .Lrzr01_bad

    mov edi, 1
    jmp .Lrzr01_report
.Lrzr01_bad:
    xor edi, edi
.Lrzr01_report:
    lea rsi, [rip + s_rzr01]
    call print_case_result

    # --- RZR-02: Hostile Synthetic ELF64 Audit + Adversarial Parser Regression Checks ---
    lea rdi, [rip + hostile_elf64_image]
    mov esi, HOSTILE_ELF_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    xor edi, edi
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 32], 1   # rwx_segments == 1
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 24], 0   # has_nx_stack == 0
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 64], 1   # has_rpath == 1
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 88], 0   # score == 0
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 112], 1  # srop_syscall_ret == 1
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 120], 2  # legacy_traps == 2
    jne .Lrzr02_report

    # Adversarial check 2a: e_phoff = -56 wraparound -> must reject (-1) without SIGSEGV!
    lea rdi, [rip + adv_elf_phoff_wrap]
    mov esi, ADV_PHOFF_WRAP_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jns .Lrzr02_report

    # Adversarial check 2b: dup PT_GNU_STACK (RW then RWE) -> fail-closed has_nx_stack == 0!
    lea rdi, [rip + adv_elf_dup_stack]
    mov esi, ADV_DUP_STACK_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 24], 0
    jne .Lrzr02_report

    # Adversarial check 2c: ISA-only PT_GNU_PROPERTY -> has_cet_prop == 0 (no false positive!)
    lea rdi, [rip + adv_elf_non_cet]
    mov esi, ADV_NON_CET_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 72], 0
    jne .Lrzr02_report

    # Adversarial check 2d: genuine IBT|SHSTK PT_GNU_PROPERTY -> has_cet_prop == 1!
    lea rdi, [rip + adv_elf_true_cet]
    mov esi, ADV_TRUE_CET_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 72], 1
    jne .Lrzr02_report

    # Adversarial check 2e: ET_REL object file -> must reject (-1)!
    lea rdi, [rip + adv_elf_et_rel]
    mov esi, ADV_ET_REL_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jns .Lrzr02_report

    # Adversarial check 2f: DT_STRTAB p_offset wraparound -> must NOT spoof canary/fortify!
    lea rdi, [rip + adv_elf_str_wrap]
    mov esi, ADV_STR_WRAP_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 48], 0   # has_canary == 0
    jne .Lrzr02_report
    cmp qword ptr [rsp + 144 + 56], 0   # has_fortify == 0
    jne .Lrzr02_report

    # Adversarial check 2g: ET_EXEC with spoofed DF_1_PIE -> must keep is_pie == 0!
    lea rdi, [rip + adv_elf_exec_df1pie]
    mov esi, ADV_EXEC_DF1PIE_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 16], 0   # is_pie == 0
    jne .Lrzr02_report

    # Adversarial check 2h: empty PT_GNU_RELRO (p_memsz == 0) -> must keep relro == 0!
    lea rdi, [rip + adv_elf_empty_relro]
    mov esi, ADV_EMPTY_RELRO_LEN
    lea rdx, [rsp + 144]
    call razor_audit_elf_mem
    test eax, eax
    jnz .Lrzr02_report
    cmp qword ptr [rsp + 144 + 40], 0   # relro_level == 0 (NONE)
    jne .Lrzr02_report

    mov edi, 1
.Lrzr02_report:
    lea rsi, [rip + s_rzr02]
    call print_case_result

    # --- RZR-03: Self-Audit /proc/self/exe ---
    lea rdi, [rip + path_self_exe]
    lea rsi, [rsp + 144]
    call razor_audit_elf_file
    xor edi, edi
    test eax, eax
    jnz .Lrzr03_report
    cmp qword ptr [rsp + 144 + 80], 1   # is_static == 1
    jne .Lrzr03_report
    cmp qword ptr [rsp + 144 + 24], 1   # has_nx_stack == 1
    jne .Lrzr03_report
    cmp qword ptr [rsp + 144 + 32], 0   # rwx_segments == 0
    jne .Lrzr03_report
    cmp qword ptr [rsp + 144 + 88], 80  # score >= 80
    jb .Lrzr03_report
    mov edi, 1
.Lrzr03_report:
    lea rsi, [rip + s_rzr03]
    call print_case_result

    # --- RZR-04: Real System Binary Audit /bin/sh ---
    lea rdi, [rip + path_sys_sh]
    lea rsi, [rsp + 144]
    call razor_audit_elf_file
    xor edi, edi
    test eax, eax
    jnz .Lrzr04_report
    cmp qword ptr [rsp + 144 + 24], 1   # has_nx_stack == 1
    jne .Lrzr04_report
    cmp qword ptr [rsp + 144 + 32], 0   # rwx_segments == 0
    jne .Lrzr04_report
    cmp qword ptr [rsp + 144 + 8], 1024 # exec_bytes > 1024
    jb .Lrzr04_report
    cmp qword ptr [rsp + 144 + 88], 75  # score >= 75
    jb .Lrzr04_report
    mov edi, 1
.Lrzr04_report:
    lea rsi, [rip + s_rzr04]
    call print_case_result

    # --- RZR-05 .. RZR-09: Live ptrace(2) Argument-Inspecting Syscall Firewall ---
    lea rdi, [rsp + 288]
    call razor_run_ptrace_firewall

    mov edi, dword ptr [rsp + 288 + 0]
    lea rsi, [rip + s_rzr05]
    call print_case_result

    mov edi, dword ptr [rsp + 288 + 8]
    lea rsi, [rip + s_rzr06]
    call print_case_result

    mov edi, dword ptr [rsp + 288 + 16]
    lea rsi, [rip + s_rzr07]
    call print_case_result

    mov edi, dword ptr [rsp + 288 + 24]
    lea rsi, [rip + s_rzr08]
    call print_case_result

    mov edi, dword ptr [rsp + 288 + 32]
    lea rsi, [rip + s_rzr09]
    call print_case_result

    # --- RZR-10: Hardware DR0/DR7 Zero-Patch Execution Breakpoint + CRC32C ---
    lea rdi, [rsp + 352]
    call razor_run_dr0_breakpoint
    mov edi, dword ptr [rsp + 352 + 40]
    lea rsi, [rip + s_rzr10]
    call print_case_result

    # Print summary line with live telemetry
    lea rdi, [rip + s_chaos_sum]
    call print_cstr
    mov rdi, r15
    call print_u64
    lea rdi, [rip + s_of_10]
    call print_cstr
    lea rdi, [rip + s_syscalls_seen]
    call print_cstr
    mov rdi, qword ptr [rsp + 288 + 40]
    call print_u64
    lea rdi, [rip + s_dr0_meta]
    call print_cstr
    mov rdi, qword ptr [rsp + 352 + 8]
    call print_hex64
    lea rdi, [rip + s_crc_meta]
    call print_cstr
    mov edi, dword ptr [rsp + 352 + 24]
    call print_hex32
    lea rdi, [rip + s_rparen_nl]
    call print_cstr

    # Return 0 iff 10/10 passed
    xor eax, eax
    cmp r15, 10
    je .Lch_ret
    mov eax, 1
.Lch_ret:
    add rsp, 424
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# Helper: run one ISA scanner 512 x 64 KiB (32 MiB) & print MiB/s + cyc/B
# uint64_t bench_one_isa(fn_ptr /*rdi*/, label /*rsi*/, GadgetStats *out /*rdx*/)
# Returns elapsed cycles.
# ==============================================================================
bench_one_isa:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    # [rsp+0..15]  = timespec t0
    # [rsp+16..31] = timespec t1
    # [rsp+32]     = rdtsc t0
    # [rsp+40]     = elapsed_cycles

    mov r12, rdi                    # scanner fn
    mov r13, rsi                    # label
    mov r14, rdx                    # GadgetStats *out

    # Zero 48-byte out
    xor eax, eax
    mov ecx, 6
    mov rdi, r14
    rep stosq

    # Start CLOCK_MONOTONIC + serialized RDTSC
    mov edi, 1
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov qword ptr [rsp + 32], rax

    # 512 iterations x 65536 bytes = 33,554,432 bytes (32 MiB)
    mov ebx, 512
.Lboi_loop:
    lea rdi, [rip + bench_buf]
    mov esi, 65536
    mov rdx, r14
    call r12
    dec ebx
    jnz .Lboi_loop

    call rdtsc_serialized
    sub rax, qword ptr [rsp + 32]
    cmp rax, 1
    jge .Lboi_cyc_ok
    mov eax, 1
.Lboi_cyc_ok:
    mov qword ptr [rsp + 40], rax   # elapsed_cycles

    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime

    # elapsed_ns = (t1.sec - t0.sec) * 1e9 + (t1.nsec - t0.nsec)
    mov rax, qword ptr [rsp + 16]
    sub rax, qword ptr [rsp + 0]
    imul rax, rax, 1000000000
    add rax, qword ptr [rsp + 24]
    sub rax, qword ptr [rsp + 8]
    cmp rax, 1
    jge .Lboi_ns_ok
    mov eax, 1
.Lboi_ns_ok:
    mov r15, rax                    # r15 = elapsed_ns

    # Print label
    mov rdi, r13
    call print_cstr

    # MiB/s = 32,000,000,000 / elapsed_ns
    mov rax, 32000000000
    xor edx, edx
    div r15
    mov rdi, rax
    call print_u64

    lea rdi, [rip + s_b_mibs]
    call print_cstr

    # cyc/B * 100 = (elapsed_cycles * 100) / 33554432
    mov rax, qword ptr [rsp + 40]
    imul rax, rax, 100
    shr rax, 25                     # divide by 2^25 = 33,554,432!
    mov rdi, rax
    call print_fixed2

    lea rdi, [rip + s_b_cycb]
    call print_cstr
    mov rdi, qword ptr [r14 + 0]    # ret_gadgets
    call print_u64
    lea rdi, [rip + s_b_srop]
    call print_cstr
    mov rdi, qword ptr [r14 + 16]   # srop
    call print_u64
    lea rdi, [rip + s_b_cet]
    call print_cstr
    mov rdi, qword ptr [r14 + 40]   # endbr64
    call print_u64
    lea rdi, [rip + s_b_end]
    call print_cstr

    mov rax, qword ptr [rsp + 40]   # return elapsed_cycles
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# int razor_run_bench(void)
# ==============================================================================
.global razor_run_bench
razor_run_bench:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 160                    # 3 x 48B GadgetStats = 144B + align

    call populate_bench_buf

    lea rdi, [rip + s_bench_hdr]
    call print_cstr

    # 1. Scalar
    lea rdi, [rip + razor_scan_scalar]
    lea rsi, [rip + s_b_scalar]
    lea rdx, [rsp + 0]
    call bench_one_isa
    mov r12, rax                    # scalar_cycles

    # 2. SSE2
    lea rdi, [rip + razor_scan_sse2]
    lea rsi, [rip + s_b_sse2]
    lea rdx, [rsp + 48]
    call bench_one_isa
    mov r13, rax                    # sse2_cycles

    # Verify bit-exact parity: SSE2 == Scalar across all 6 GadgetStats qwords!
    xor ecx, ecx
.Lbn_cmp_sse:
    cmp ecx, 6
    jae .Lbn_sse_ok
    mov rax, qword ptr [rsp + rcx*8]
    cmp rax, qword ptr [rsp + 48 + rcx*8]
    jne .Lbn_mismatch
    inc ecx
    jmp .Lbn_cmp_sse
.Lbn_sse_ok:
    # Speedup SSE2 vs Scalar (cycles_scalar * 100 / cycles_sse2)
    lea rdi, [rip + s_b_speedup_sse]
    call print_cstr
    mov rax, r12
    imul rax, rax, 100
    xor edx, edx
    cmp r13, 1
    jae .Lbn_div1
    mov r13d, 1
.Lbn_div1:
    div r13
    mov rdi, rax
    call print_fixed2
    lea rdi, [rip + s_b_x]
    call print_cstr

    # 3. AVX2 (gated by CPUID + POPCNT + OSXSAVE)
    call cpuid_detect_isa
    test eax, 4
    jz .Lbn_done

    lea rdi, [rip + razor_scan_avx2]
    lea rsi, [rip + s_b_avx2]
    lea rdx, [rsp + 96]
    call bench_one_isa
    mov r14, rax                    # avx2_cycles

    # Verify bit-exact parity: AVX2 == Scalar across all 6 GadgetStats qwords!
    xor ecx, ecx
.Lbn_cmp_avx:
    cmp ecx, 6
    jae .Lbn_avx_ok
    mov rax, qword ptr [rsp + rcx*8]
    cmp rax, qword ptr [rsp + 96 + rcx*8]
    jne .Lbn_mismatch
    inc ecx
    jmp .Lbn_cmp_avx
.Lbn_avx_ok:
    lea rdi, [rip + s_b_speedup_avx]
    call print_cstr
    mov rax, r12
    imul rax, rax, 100
    xor edx, edx
    cmp r14, 1
    jae .Lbn_div2
    mov r14d, 1
.Lbn_div2:
    div r14
    mov rdi, rax
    call print_fixed2
    lea rdi, [rip + s_b_x]
    call print_cstr

.Lbn_done:
    xor eax, eax
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Lbn_mismatch:
    lea rdi, [rip + s_b_mismatch]
    call print_err_cstr
    mov eax, 1
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
