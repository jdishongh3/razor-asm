.intel_syntax noprefix

# ==============================================================================
# src/simd_scan.s — Multi-ISA x86-64 SIMD Gadget Scanner (Scalar / SSE2 / AVX2)
#                   & Hardware SSE4.2 CRC32C Self-Code Integrity Engine
# ==============================================================================
# struct GadgetStats (48 bytes = 6 x uint64_t):
#   +0  ret_gadgets          (0xC3 / 0xC2)
#   +8  syscall_insns        (0F 05)
#   +16 srop_syscall_ret     (0F 05 C3 — direct SROP/ROP chaining killer gadget)
#   +24 legacy_traps         (CD 80 int 0x80 | 0F 34 sysenter)
#   +32 indirect_jop         (FF D0..D7 call reg | FF E0..E7 jmp reg)
#   +40 cet_endbr64          (F3 0F 1E FA — Intel CET IBT landing pad)
#
# All three scanners (scalar, 128-bit SSE2, 256-bit AVX2) produce bit-for-bit
# identical GadgetStats across arbitrary buffer lengths and alignments!
# ==============================================================================

.section .text

# Internal helper: inspect rare lead byte at buf[r10] (r10 < rsi, rdi=buf, rdx=stats)
# Handles 0x0F (syscall/srop/sysenter/endbr64), 0xCD (int 0x80), and 0xFF (call/jmp reg).
# Preserves rdi, rsi, rdx, rcx, r8, r9; clobbers r11, rax.
inspect_lead_byte:
    movzx eax, byte ptr [rdi + r10]
    cmp al, 0x0F
    je .Lil_0f
    cmp al, 0xCD
    je .Lil_cd
    cmp al, 0xFF
    je .Lil_ff
    ret

.Lil_0f:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lil_ret
    movzx eax, byte ptr [rdi + r11]
    cmp al, 0x05                # 0F 05 -> syscall
    je .Lil_syscall
    cmp al, 0x34                # 0F 34 -> sysenter
    je .Lil_sysenter
    cmp al, 0x1E                # F3 0F 1E FA -> endbr64 (anchored on 0F!)
    jne .Lil_ret
    test r10, r10
    jz .Lil_ret
    cmp byte ptr [rdi + r10 - 1], 0xF3
    jne .Lil_ret
    lea r11, [r10 + 2]
    cmp r11, rsi
    jae .Lil_ret
    cmp byte ptr [rdi + r11], 0xFA
    jne .Lil_ret
    inc qword ptr [rdx + 40]    # cet_endbr64++
    ret

.Lil_syscall:
    inc qword ptr [rdx + 8]     # syscall_insns++
    lea r11, [r10 + 2]
    cmp r11, rsi
    jae .Lil_ret
    cmp byte ptr [rdi + r11], 0xC3
    jne .Lil_ret
    inc qword ptr [rdx + 16]    # srop_syscall_ret++
    ret

.Lil_sysenter:
    inc qword ptr [rdx + 24]    # legacy_traps++
    ret

.Lil_cd:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lil_ret
    cmp byte ptr [rdi + r11], 0x80
    jne .Lil_ret
    inc qword ptr [rdx + 24]    # legacy_traps++
    ret

.Lil_ff:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lil_ret
    movzx eax, byte ptr [rdi + r11]
    # FF D0..D7 (call r64) or FF E0..E7 (jmp r64)
    cmp al, 0xD0
    jb .Lil_ret
    cmp al, 0xD7
    jbe .Lil_jop_hit
    cmp al, 0xE0
    jb .Lil_ret
    cmp al, 0xE7
    ja .Lil_ret
.Lil_jop_hit:
    inc qword ptr [rdx + 32]    # indirect_jop++
.Lil_ret:
    ret

# ==============================================================================
# 1. Pure Scalar Byte-by-Byte Scanner (Reference Oracle & Tail Handler)
# void razor_scan_scalar(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# Note: ACCUMULATES into *out (caller zeroes *out beforehand if starting fresh).
# ==============================================================================
.global razor_scan_scalar
razor_scan_scalar:
    xor r10, r10
.Lsc_loop:
    cmp r10, rsi
    jae .Lsc_done
    movzx eax, byte ptr [rdi + r10]
    cmp al, 0xC3
    je .Lsc_ret_hit
    cmp al, 0xC2
    je .Lsc_ret_hit
    cmp al, 0x0F
    je .Lsc_lead
    cmp al, 0xCD
    je .Lsc_lead
    cmp al, 0xFF
    je .Lsc_lead
    inc r10
    jmp .Lsc_loop
.Lsc_ret_hit:
    inc qword ptr [rdx + 0]
    inc r10
    jmp .Lsc_loop
.Lsc_lead:
    call inspect_lead_byte
    inc r10
    jmp .Lsc_loop
.Lsc_done:
    ret

# ==============================================================================
# 2. 128-Bit SSE2 Vectorized Scanner (16 bytes/iteration, 100% x86-64 Baseline)
# void razor_scan_sse2(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# ==============================================================================
.global razor_scan_sse2
razor_scan_sse2:
    xor rcx, rcx                # offset = 0
    cmp rsi, 16
    jb .Lsse_tail

    # Broadcast 5 target bytes across xmm0..xmm4
    mov eax, 0xC3C3C3C3
    movd xmm0, eax
    pshufd xmm0, xmm0, 0
    mov eax, 0xC2C2C2C2
    movd xmm1, eax
    pshufd xmm1, xmm1, 0
    mov eax, 0x0F0F0F0F
    movd xmm2, eax
    pshufd xmm2, xmm2, 0
    mov eax, 0xCDCDCDCD
    movd xmm3, eax
    pshufd xmm3, xmm3, 0
    mov eax, 0xFFFFFFFF
    movd xmm4, eax
    pshufd xmm4, xmm4, 0

    mov r8, rsi
    sub r8, 16                  # last valid 16-byte start offset

.Lsse_loop:
    cmp rcx, r8
    ja .Lsse_tail

    movdqu xmm5, xmmword ptr [rdi + rcx]

    # Count 0xC3 and 0xC2 ret gadgets in 16 bytes
    movdqa xmm6, xmm5
    pcmpeqb xmm6, xmm0
    movdqa xmm7, xmm5
    pcmpeqb xmm7, xmm1
    por xmm6, xmm7
    pmovmskb eax, xmm6
    test eax, eax
    jz .Lsse_leads
.Lsse_ret_cnt:
    inc qword ptr [rdx + 0]
    lea r9d, [eax - 1]
    and eax, r9d
    jnz .Lsse_ret_cnt

.Lsse_leads:
    # Detect any 0x0F, 0xCD, or 0xFF lead bytes in 16 bytes
    movdqa xmm6, xmm5
    pcmpeqb xmm6, xmm2
    movdqa xmm7, xmm5
    pcmpeqb xmm7, xmm3
    por xmm6, xmm7
    movdqa xmm7, xmm5
    pcmpeqb xmm7, xmm4
    por xmm6, xmm7
    pmovmskb eax, xmm6
    test eax, eax
    jz .Lsse_next

    mov r9d, eax                # bitmask of matching lanes
.Lsse_bit_loop:
    bsf eax, r9d
    lea r10, [rcx + rax]
    call inspect_lead_byte
    lea eax, [r9d - 1]
    and r9d, eax
    jnz .Lsse_bit_loop

.Lsse_next:
    add rcx, 16
    jmp .Lsse_loop

.Lsse_tail:
    mov r10, rcx
.Lsse_tail_loop:
    cmp r10, rsi
    jae .Lsse_done
    movzx eax, byte ptr [rdi + r10]
    cmp al, 0xC3
    je .Lsse_t_ret
    cmp al, 0xC2
    je .Lsse_t_ret
    cmp al, 0x0F
    je .Lsse_t_lead
    cmp al, 0xCD
    je .Lsse_t_lead
    cmp al, 0xFF
    je .Lsse_t_lead
    inc r10
    jmp .Lsse_tail_loop
.Lsse_t_ret:
    inc qword ptr [rdx + 0]
    inc r10
    jmp .Lsse_tail_loop
.Lsse_t_lead:
    call inspect_lead_byte
    inc r10
    jmp .Lsse_tail_loop
.Lsse_done:
    ret

# ==============================================================================
# 3. 256-Bit AVX2 Vectorized Scanner (32 bytes/iteration, POPCNT ret counting)
# void razor_scan_avx2(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# Caller MUST gate via cpuid_detect_isa() bit 2 (AVX2 + OSXSAVE)!
# ==============================================================================
.global razor_scan_avx2
razor_scan_avx2:
    xor rcx, rcx
    cmp rsi, 32
    jb .Lavx_tail

    mov eax, 0xC3C3C3C3
    vmovd xmm0, eax
    vpbroadcastb ymm0, xmm0
    mov eax, 0xC2C2C2C2
    vmovd xmm1, eax
    vpbroadcastb ymm1, xmm1
    mov eax, 0x0F0F0F0F
    vmovd xmm2, eax
    vpbroadcastb ymm2, xmm2
    mov eax, 0xCDCDCDCD
    vmovd xmm3, eax
    vpbroadcastb ymm3, xmm3
    mov eax, 0xFFFFFFFF
    vmovd xmm4, eax
    vpbroadcastb ymm4, xmm4

    mov r8, rsi
    sub r8, 32                  # last valid 32-byte start offset

.Lavx_loop:
    cmp rcx, r8
    ja .Lavx_vzero

    vmovdqu ymm5, ymmword ptr [rdi + rcx]

    # Count all 0xC3 / 0xC2 ret gadgets in 32 bytes in a single POPCNT!
    vpcmpeqb ymm6, ymm5, ymm0
    vpcmpeqb ymm7, ymm5, ymm1
    vpor ymm6, ymm6, ymm7
    vpmovmskb eax, ymm6
    popcnt eax, eax
    add qword ptr [rdx + 0], rax

    # Filter rare lead bytes {0x0F, 0xCD, 0xFF} across 32 bytes
    vpcmpeqb ymm6, ymm5, ymm2
    vpcmpeqb ymm7, ymm5, ymm3
    vpor ymm6, ymm6, ymm7
    vpcmpeqb ymm7, ymm5, ymm4
    vpor ymm6, ymm6, ymm7
    vpmovmskb r9d, ymm6
    test r9d, r9d
    jz .Lavx_next

.Lavx_bit_loop:
    bsf eax, r9d
    lea r10, [rcx + rax]
    call inspect_lead_byte
    lea eax, [r9d - 1]
    and r9d, eax
    jnz .Lavx_bit_loop

.Lavx_next:
    add rcx, 32
    jmp .Lavx_loop

.Lavx_vzero:
    vzeroupper
.Lavx_tail:
    mov r10, rcx
.Lavx_tail_loop:
    cmp r10, rsi
    jae .Lavx_done
    movzx eax, byte ptr [rdi + r10]
    cmp al, 0xC3
    je .Lavx_t_ret
    cmp al, 0xC2
    je .Lavx_t_ret
    cmp al, 0x0F
    je .Lavx_t_lead
    cmp al, 0xCD
    je .Lavx_t_lead
    cmp al, 0xFF
    je .Lavx_t_lead
    inc r10
    jmp .Lavx_tail_loop
.Lavx_t_ret:
    inc qword ptr [rdx + 0]
    inc r10
    jmp .Lavx_tail_loop
.Lavx_t_lead:
    call inspect_lead_byte
    inc r10
    jmp .Lavx_tail_loop
.Lavx_done:
    ret

# CPUID-dispatched best scanner (AVX2 if CPU+OS support it, else SSE2)
.global razor_scan_best
razor_scan_best:
    push rdi
    push rsi
    push rdx
    call cpuid_detect_isa
    pop rdx
    pop rsi
    pop rdi
    test eax, 4
    jnz razor_scan_avx2
    jmp razor_scan_sse2

# ==============================================================================
# Hardware SSE4.2 CRC32C (Castagnoli) Self-Code Integrity Hasher
# uint32_t razor_crc32c(const uint8_t *buf /*rdi*/, size_t len /*rsi*/)
# Uses hardware `crc32` instructions when SSE4.2 is present, scalar fallback else.
# ==============================================================================
.global razor_crc32c
razor_crc32c:
    push rdi
    push rsi
    call cpuid_detect_isa
    pop rsi
    pop rdi
    test eax, 2
    jz .Lcrc_scalar

    mov eax, 0xFFFFFFFF
    xor rcx, rcx
.Lcrc_hw8:
    lea r8, [rcx + 8]
    cmp r8, rsi
    ja .Lcrc_hw1
    crc32 rax, qword ptr [rdi + rcx]
    add rcx, 8
    jmp .Lcrc_hw8
.Lcrc_hw1:
    cmp rcx, rsi
    jae .Lcrc_fin
    crc32 eax, byte ptr [rdi + rcx]
    inc rcx
    jmp .Lcrc_hw1
.Lcrc_fin:
    not eax
    ret

.Lcrc_scalar:
    mov eax, 0xFFFFFFFF
    xor rcx, rcx
.Lcs_byte:
    cmp rcx, rsi
    jae .Lcrc_fin
    movzx edx, byte ptr [rdi + rcx]
    xor eax, edx
    mov r8d, 8
.Lcs_bit:
    mov r9d, eax
    and r9d, 1
    shr eax, 1
    neg r9d
    and r9d, 0x82F63B78         # Castagnoli reversed polynomial
    xor eax, r9d
    dec r8d
    jnz .Lcs_bit
    inc rcx
    jmp .Lcs_byte

.section .note.GNU-stack,"",@progbits
