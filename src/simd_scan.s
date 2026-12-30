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
# All three scanners (Scalar, 128-bit SSE2, 256-bit AVX2) produce bit-for-bit
# identical GadgetStats across arbitrary buffer lengths, alignments, and densities!
# Algebraic byte-class identities:
#   - ret {C2, C3}:           (b & 0xFE) == 0xC2
#   - jop {D0..D7, E0..E7}:   ((b + 0x30) & 0xE8) == 0x00
# ==============================================================================

.section .rodata
.balign 32
v_fe: .fill 32, 1, 0xFE
v_c2: .fill 32, 1, 0xC2
v_0f: .fill 32, 1, 0x0F
v_05: .fill 32, 1, 0x05
v_c3: .fill 32, 1, 0xC3
v_34: .fill 32, 1, 0x34
v_cd: .fill 32, 1, 0xCD
v_80: .fill 32, 1, 0x80
v_ff: .fill 32, 1, 0xFF
v_30: .fill 32, 1, 0x30
v_e8: .fill 32, 1, 0xE8
v_f3: .fill 32, 1, 0xF3
v_1e: .fill 32, 1, 0x1E
v_fa: .fill 32, 1, 0xFA

.section .text

# Internal helper (Scalar + SSE2): inspect rare lead byte at buf[r10] (r10 < rsi)
# Anchors endbr64 on 0x0F so SSE2 only needs to filter 3 bytes {0x0F, 0xCD, 0xFF}.
# Preserves rdi, rsi, rdx, rcx, r8, r9, r10, rbx, rbp; clobbers rax, r11.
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
    je .Lil_legacy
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

.Lil_cd:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lil_ret
    cmp byte ptr [rdi + r11], 0x80
    jne .Lil_ret
.Lil_legacy:
    inc qword ptr [rdx + 24]    # legacy_traps++
    ret

.Lil_ff:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lil_ret
    movzx eax, byte ptr [rdi + r11]
    add al, 0x30                # exact bijection: D0..D7 | E0..E7 <-> ((b+0x30)&0xE8)==0
    test al, 0xE8
    jnz .Lil_ret
    inc qword ptr [rdx + 32]    # indirect_jop++
.Lil_ret:
    ret

# Internal helper (AVX2 tail): inspect multi-byte gadget anchored on FIRST byte
# at buf[r10], strictly partitioning [0, vec_end) and [vec_end, rsi) without overlap.
inspect_start_byte:
    movzx eax, byte ptr [rdi + r10]
    cmp al, 0x0F
    je .Lis_0f
    cmp al, 0xCD
    je .Lil_cd
    cmp al, 0xFF
    je .Lil_ff
    cmp al, 0xF3
    je .Lis_f3
    ret

.Lis_0f:
    lea r11, [r10 + 1]
    cmp r11, rsi
    jae .Lis_ret
    movzx eax, byte ptr [rdi + r11]
    cmp al, 0x05
    je .Lil_syscall
    cmp al, 0x34
    je .Lil_legacy
    ret

.Lis_f3:
    lea r11, [r10 + 3]
    cmp r11, rsi
    jae .Lis_ret
    cmp byte ptr [rdi + r10 + 1], 0x0F
    jne .Lis_ret
    cmp byte ptr [rdi + r10 + 2], 0x1E
    jne .Lis_ret
    cmp byte ptr [rdi + r10 + 3], 0xFA
    jne .Lis_ret
    inc qword ptr [rdx + 40]
.Lis_ret:
    ret

# ==============================================================================
# 1. Pure Scalar Byte-by-Byte Scanner (Reference Oracle)
# void razor_scan_scalar(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# Note: ACCUMULATES into *out (caller zeroes *out beforehand if starting fresh).
# ==============================================================================
.global razor_scan_scalar
.balign 32
razor_scan_scalar:
    xor r10, r10
.balign 16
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
# 2. 128-Bit SSE2 Vectorized Scanner (32B/iter + PSUBB/PSADBW Ret Accumulator)
# void razor_scan_sse2(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# Zero pmovmskb on ret lanes (flushed via psadbw every 120 iters = 240 <= 255),
# 3-byte {0x0F, 0xCD, 0xFF} lead filter, 100% baseline x86-64 SSE2 compatible.
# ==============================================================================
.global razor_scan_sse2
.balign 32
razor_scan_sse2:
    push rbx
    push rbp
    sub rsp, 8                  # 8 + 16 + 8 = 32 (16B aligned before call!)
    xor ebx, ebx
    xor rcx, rcx
    cmp rsi, 16
    jb .Lsse_tail

    movdqa xmm0, xmmword ptr [rip + v_c2]
    movdqa xmm1, xmmword ptr [rip + v_fe]
    movdqa xmm2, xmmword ptr [rip + v_0f]
    movdqa xmm3, xmmword ptr [rip + v_cd]
    movdqa xmm4, xmmword ptr [rip + v_ff]
    pxor xmm12, xmm12           # 16 x uint8_t ret accumulator
    pxor xmm13, xmm13           # 2 x uint64_t ret total
    pxor xmm15, xmm15           # zero vector for psadbw

    cmp rsi, 32
    jb .Lsse_rem16

    mov r8, rsi
    sub r8, 32

.Lsse32_outer:
    cmp rcx, r8
    ja .Lsse32_flush_end
    mov ebp, 120                # max 120 * 2 = 240 <= 255 per uint8_t lane!

.balign 32
.Lsse32_loop:
    movdqu xmm5, xmmword ptr [rdi + rcx]
    movdqu xmm8, xmmword ptr [rdi + rcx + 16]

    # Accumulate {0xC2, 0xC3} across 32 bytes (single dependency hop on xmm12!)
    movdqa xmm6, xmm5
    pand xmm6, xmm1
    pcmpeqb xmm6, xmm0
    movdqa xmm7, xmm8
    pand xmm7, xmm1
    pcmpeqb xmm7, xmm0
    paddb xmm6, xmm7
    psubb xmm12, xmm6

    # Detect {0x0F, 0xCD, 0xFF} in both 16B halves
    movdqa xmm9, xmm5
    pcmpeqb xmm9, xmm2
    movdqa xmm6, xmm5
    pcmpeqb xmm6, xmm3
    por xmm9, xmm6
    movdqa xmm6, xmm5
    pcmpeqb xmm6, xmm4
    por xmm9, xmm6

    movdqa xmm10, xmm8
    pcmpeqb xmm10, xmm2
    movdqa xmm7, xmm8
    pcmpeqb xmm7, xmm3
    por xmm10, xmm7
    movdqa xmm7, xmm8
    pcmpeqb xmm7, xmm4
    por xmm10, xmm7

    pmovmskb r9d, xmm9
    pmovmskb r11d, xmm10
    shl r11d, 16
    or r9d, r11d
    test r9d, r9d
    jz .Lsse32_next

.Lsse32_bit_loop:
    bsf eax, r9d
    lea r10, [rcx + rax]
    call inspect_lead_byte
    lea eax, [r9d - 1]
    and r9d, eax
    jnz .Lsse32_bit_loop

.Lsse32_next:
    add rcx, 32
    cmp rcx, r8
    ja .Lsse32_flush_end
    dec ebp
    jnz .Lsse32_loop

    psadbw xmm12, xmm15
    paddq xmm13, xmm12
    pxor xmm12, xmm12
    jmp .Lsse32_outer

.Lsse32_flush_end:
    psadbw xmm12, xmm15
    paddq xmm13, xmm12
    pxor xmm12, xmm12

.Lsse_rem16:
    mov r8, rsi
    sub r8, 16
    cmp rcx, r8
    ja .Lsse_hsum

    movdqu xmm5, xmmword ptr [rdi + rcx]
    movdqa xmm6, xmm5
    pand xmm6, xmm1
    pcmpeqb xmm6, xmm0
    psubb xmm12, xmm6
    psadbw xmm12, xmm15
    paddq xmm13, xmm12

    movdqa xmm6, xmm5
    pcmpeqb xmm6, xmm2
    movdqa xmm7, xmm5
    pcmpeqb xmm7, xmm3
    por xmm6, xmm7
    movdqa xmm7, xmm5
    pcmpeqb xmm7, xmm4
    por xmm6, xmm7
    pmovmskb r9d, xmm6
    test r9d, r9d
    jz .Lsse16_adv

.Lsse16_bit_loop:
    bsf eax, r9d
    lea r10, [rcx + rax]
    call inspect_lead_byte
    lea eax, [r9d - 1]
    and r9d, eax
    jnz .Lsse16_bit_loop

.Lsse16_adv:
    add rcx, 16

.Lsse_hsum:
    movhlps xmm6, xmm13
    paddq xmm13, xmm6
    movq rax, xmm13
    add rbx, rax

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
    inc rbx
    inc r10
    jmp .Lsse_tail_loop
.Lsse_t_lead:
    call inspect_lead_byte
    inc r10
    jmp .Lsse_tail_loop
.Lsse_done:
    add qword ptr [rdx + 0], rbx
    add rsp, 8
    pop rbp
    pop rbx
    ret

# ==============================================================================
# 3. 256-Bit AVX2 Branchless Full-6-Gadget Scanner (32B/iter + VPSADBW Flush)
# void razor_scan_avx2(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, GadgetStats *out /*rdx*/)
# 100% branchless across all 6 gadget classes: zero vpmovmskb, zero popcnt,
# zero bsf, zero scalar callbacks in hot loop! Constant data-independent speed
# even on dense real-world x86-64 binaries or 100% gadget-saturated inputs.
# Caller MUST gate via cpuid_detect_isa() bit 2 (AVX2 + OSXSAVE)!
# ==============================================================================
.global razor_scan_avx2
.balign 32
razor_scan_avx2:
    push rbp
    xor rcx, rcx
    cmp rsi, 35                 # need rcx + 34 < rsi (32B window + 3B lookahead)
    jb .Lavx_tail

    mov r8, rsi
    sub r8, 35                  # last valid 32B start offset with 3B lookahead

    vmovdqa ymm14, ymmword ptr [rip + v_0f]
    vpxor ymm15, ymm15, ymm15   # zero vector

.Lavx_outer:
    cmp rcx, r8
    ja .Lavx_vzero

    vpxor ymm4, ymm4, ymm4      # acc_ret
    vpxor ymm5, ymm5, ymm5      # acc_syscall
    vpxor ymm6, ymm6, ymm6      # acc_srop
    vpxor ymm7, ymm7, ymm7      # acc_legacy
    vpxor ymm8, ymm8, ymm8      # acc_jop
    vpxor ymm9, ymm9, ymm9      # acc_endbr64
    mov ebp, 250                # max 250 <= 255 per uint8_t lane!

.balign 32
.Lavx_loop:
    vmovdqu ymm0, ymmword ptr [rdi + rcx]
    vmovdqu ymm1, ymmword ptr [rdi + rcx + 1]
    vmovdqu ymm2, ymmword ptr [rdi + rcx + 2]
    vmovdqu ymm3, ymmword ptr [rdi + rcx + 3]

    # 1. ret (C2 | C3): (v0 & 0xFE) == 0xC2
    vpand ymm10, ymm0, ymmword ptr [rip + v_fe]
    vpcmpeqb ymm10, ymm10, ymmword ptr [rip + v_c2]
    vpsubb ymm4, ymm4, ymm10

    # Precompute m_0f = (v0 == 0x0F)
    vpcmpeqb ymm10, ymm0, ymm14

    # 2. syscall (0F 05) & 3. srop (0F 05 C3)
    vpcmpeqb ymm11, ymm1, ymmword ptr [rip + v_05]
    vpand ymm11, ymm10, ymm11
    vpsubb ymm5, ymm5, ymm11
    vpcmpeqb ymm12, ymm2, ymmword ptr [rip + v_c3]
    vpand ymm12, ymm11, ymm12
    vpsubb ymm6, ymm6, ymm12

    # 4. legacy_traps (0F 34 | CD 80)
    vpcmpeqb ymm11, ymm1, ymmword ptr [rip + v_34]
    vpand ymm11, ymm10, ymm11
    vpcmpeqb ymm12, ymm0, ymmword ptr [rip + v_cd]
    vpcmpeqb ymm13, ymm1, ymmword ptr [rip + v_80]
    vpand ymm12, ymm12, ymm13
    vpor ymm11, ymm11, ymm12
    vpsubb ymm7, ymm7, ymm11

    # 5. indirect_jop (FF D0..D7 | FF E0..E7): (v0==FF) & (((v1+0x30)&0xE8)==0)
    vpcmpeqb ymm11, ymm0, ymmword ptr [rip + v_ff]
    vpaddb ymm12, ymm1, ymmword ptr [rip + v_30]
    vpand ymm12, ymm12, ymmword ptr [rip + v_e8]
    vpcmpeqb ymm12, ymm12, ymm15
    vpand ymm11, ymm11, ymm12
    vpsubb ymm8, ymm8, ymm11

    # 6. cet_endbr64 (F3 0F 1E FA)
    vpcmpeqb ymm10, ymm0, ymmword ptr [rip + v_f3]
    vpcmpeqb ymm11, ymm1, ymm14
    vpand ymm10, ymm10, ymm11
    vpcmpeqb ymm12, ymm2, ymmword ptr [rip + v_1e]
    vpcmpeqb ymm13, ymm3, ymmword ptr [rip + v_fa]
    vpand ymm12, ymm12, ymm13
    vpand ymm10, ymm10, ymm12
    vpsubb ymm9, ymm9, ymm10

    add rcx, 32
    cmp rcx, r8
    ja .Lavx_flush
    dec ebp
    jnz .Lavx_loop

.Lavx_flush:
    # Horizontally sum all 6 YMM accumulators into *out (rdx) via vpsadbw
    vpsadbw ymm4, ymm4, ymm15
    vextracti128 xmm10, ymm4, 1
    vpaddq xmm4, xmm4, xmm10
    vpshufd xmm10, xmm4, 0xEE
    vpaddq xmm4, xmm4, xmm10
    vmovq rax, xmm4
    add qword ptr [rdx + 0], rax

    vpsadbw ymm5, ymm5, ymm15
    vextracti128 xmm10, ymm5, 1
    vpaddq xmm5, xmm5, xmm10
    vpshufd xmm10, xmm5, 0xEE
    vpaddq xmm5, xmm5, xmm10
    vmovq rax, xmm5
    add qword ptr [rdx + 8], rax

    vpsadbw ymm6, ymm6, ymm15
    vextracti128 xmm10, ymm6, 1
    vpaddq xmm6, xmm6, xmm10
    vpshufd xmm10, xmm6, 0xEE
    vpaddq xmm6, xmm6, xmm10
    vmovq rax, xmm6
    add qword ptr [rdx + 16], rax

    vpsadbw ymm7, ymm7, ymm15
    vextracti128 xmm10, ymm7, 1
    vpaddq xmm7, xmm7, xmm10
    vpshufd xmm10, xmm7, 0xEE
    vpaddq xmm7, xmm7, xmm10
    vmovq rax, xmm7
    add qword ptr [rdx + 24], rax

    vpsadbw ymm8, ymm8, ymm15
    vextracti128 xmm10, ymm8, 1
    vpaddq xmm8, xmm8, xmm10
    vpshufd xmm10, xmm8, 0xEE
    vpaddq xmm8, xmm8, xmm10
    vmovq rax, xmm8
    add qword ptr [rdx + 32], rax

    vpsadbw ymm9, ymm9, ymm15
    vextracti128 xmm10, ymm9, 1
    vpaddq xmm9, xmm9, xmm10
    vpshufd xmm10, xmm9, 0xEE
    vpaddq xmm9, xmm9, xmm10
    vmovq rax, xmm9
    add qword ptr [rdx + 40], rax

    jmp .Lavx_outer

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
    cmp al, 0xF3
    je .Lavx_t_lead
    inc r10
    jmp .Lavx_tail_loop
.Lavx_t_ret:
    inc qword ptr [rdx + 0]
    inc r10
    jmp .Lavx_tail_loop
.Lavx_t_lead:
    call inspect_start_byte
    inc r10
    jmp .Lavx_tail_loop
.Lavx_done:
    pop rbp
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
    push rbx                    # preserve rbx + align rsp to 16B across call
    push rdi
    push rsi
    call cpuid_detect_isa
    pop rsi
    pop rdi
    pop rbx
    test eax, 2
    jz razor_crc32c_scalar

    mov eax, 0xFFFFFFFF
    xor rcx, rcx
.Lcrc_hw8:
    mov r8, rsi
    sub r8, rcx
    cmp r8, 8
    jb .Lcrc_hw1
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

# Exported pure scalar CRC32C (Castagnoli) reference oracle & non-SSE4.2 fallback
.global razor_crc32c_scalar
razor_crc32c_scalar:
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
