.intel_syntax noprefix

# ==============================================================================
# src/sys.s — Zero-Libc Linux x86-64 Syscall ABI, CPUID ISA Detection & I/O
# ==============================================================================

.section .rodata
hex_digits:
    .ascii "0123456789abcdef"

.section .bss
isa_cache_valid:
    .byte 0
.balign 8
isa_cache_val:
    .quad 0

.section .text

.global sys_read
sys_read:
    xor eax, eax                # SYS_read (0)
    syscall
    ret

.global sys_write
sys_write:
    mov eax, 1                  # SYS_write (1)
    syscall
    ret

.global sys_open
sys_open:
    mov eax, 2                  # SYS_open (2)
    syscall
    ret

.global sys_close
sys_close:
    mov eax, 3                  # SYS_close (3)
    syscall
    ret

.global sys_fstat
sys_fstat:
    mov eax, 5                  # SYS_fstat (5)
    syscall
    ret

.global sys_mmap
sys_mmap:
    mov eax, 9                  # SYS_mmap (9)
    mov r10, rcx
    syscall
    ret

.global sys_munmap
sys_munmap:
    mov eax, 11                 # SYS_munmap (11)
    syscall
    ret

.global sys_getpid
sys_getpid:
    mov eax, 39                 # SYS_getpid (39)
    syscall
    ret

.global sys_socket
sys_socket:
    mov eax, 41                 # SYS_socket (41)
    syscall
    ret

.global sys_connect
sys_connect:
    mov eax, 42                 # SYS_connect (42)
    syscall
    ret

.global sys_fork
sys_fork:
    mov eax, 57                 # SYS_fork (57)
    syscall
    ret

.global sys_execve
sys_execve:
    mov eax, 59                 # SYS_execve (59)
    syscall
    ret

.global sys_wait4
sys_wait4:
    mov eax, 61                 # SYS_wait4 (61)
    mov r10, rcx
    syscall
    ret

.global sys_kill
sys_kill:
    mov eax, 62                 # SYS_kill (62)
    syscall
    ret

.global sys_ptrace
sys_ptrace:
    mov eax, 101                # SYS_ptrace (101)
    mov r10, rcx
    syscall
    ret

.global sys_prctl
sys_prctl:
    mov eax, 157                # SYS_prctl (157)
    mov r10, rcx
    syscall
    ret

.global sys_clock_gettime
sys_clock_gettime:
    mov eax, 228                # SYS_clock_gettime (228)
    syscall
    ret

.global sys_exit_group
sys_exit_group:
    mov eax, 231                # SYS_exit_group (231)
    syscall
    ud2

.global sys_openat
sys_openat:
    mov eax, 257                # SYS_openat (257)
    mov r10, rcx
    syscall
    ret

.global sys_readlinkat
sys_readlinkat:
    mov eax, 267                # SYS_readlinkat (267)
    mov r10, rcx
    syscall
    ret

.global sys_execveat
sys_execveat:
    mov eax, 322                # SYS_execveat (322)
    mov r10, rcx
    syscall
    ret

.global sys_openat2
sys_openat2:
    mov eax, 437                # SYS_openat2 (437)
    mov r10, rcx
    syscall
    ret

# uint64_t rdtsc_serialized(void)
.global rdtsc_serialized
rdtsc_serialized:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    lfence
    ret

# uint64_t cpuid_detect_isa(void)
# Returns bitmask:
#   bit 0 (0x01): SSE2
#   bit 1 (0x02): SSE4.2 (includes hardware CRC32C + POPCNT)
#   bit 2 (0x04): AVX2 (verified BOTH CPUID leaf 7 EBX.5 AND OS XGETBV YMM state!)
# Result is cached in .bss after first detection to avoid repeated serializing CPUID traps.
.global cpuid_detect_isa
cpuid_detect_isa:
    cmp byte ptr [rip + isa_cache_valid], 0
    je .Lcpuid_probe
    mov rax, qword ptr [rip + isa_cache_val]
    ret

.Lcpuid_probe:
    push rbx
    xor r8, r8                  # feature mask = 0

    # Check max CPUID leaf
    xor eax, eax
    cpuid
    mov r9d, eax                # r9d = max basic leaf
    cmp r9d, 1
    jb .Lcpuid_done

    # Leaf 1: EDX.26=SSE2, ECX.20=SSE4.2, ECX.23=POPCNT, ECX.27=OSXSAVE, ECX.28=AVX
    mov eax, 1
    xor ecx, ecx
    cpuid
    test edx, (1 << 26)
    jz .Lchk_sse42
    or r8, 1                    # SSE2
.Lchk_sse42:
    mov r10d, ecx               # save leaf-1 ECX
    test r10d, (1 << 20)
    jz .Lchk_avx2
    test r10d, (1 << 23)
    jz .Lchk_avx2
    or r8, 2                    # SSE4.2 + POPCNT
.Lchk_avx2:
    cmp r9d, 7
    jb .Lcpuid_done
    # Require OSXSAVE (bit 27) + AVX (bit 28) before invoking XGETBV
    # (razor_scan_avx2 is 100% branchless VPSADBW and does not require POPCNT)
    test r10d, (1 << 27)
    jz .Lcpuid_done
    test r10d, (1 << 28)
    jz .Lcpuid_done
    xor ecx, ecx
    xgetbv                      # edx:eax = XCR0
    and eax, 6                  # require XMM (bit 1) + YMM (bit 2) OS-enabled
    cmp eax, 6
    jne .Lcpuid_done
    # Leaf 7, subleaf 0: EBX.5 = AVX2
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, (1 << 5)
    jz .Lcpuid_done
    or r8, 4                    # AVX2 verified safe!
.Lcpuid_done:
    mov qword ptr [rip + isa_cache_val], r8
    mov byte ptr [rip + isa_cache_valid], 1
    mov rax, r8
    pop rbx
    ret

# size_t cstr_len(const char *s)
.global cstr_len
cstr_len:
    xor rax, rax
.Lcslen_loop:
    cmp byte ptr [rdi + rax], 0
    je .Lcslen_done
    inc rax
    jmp .Lcslen_loop
.Lcslen_done:
    ret

# int cstr_eq(const char *a, const char *b) -> 1 if equal, 0 otherwise
.global cstr_eq
cstr_eq:
    xor rcx, rcx
.Lcseq_loop:
    mov al, byte ptr [rdi + rcx]
    mov dl, byte ptr [rsi + rcx]
    cmp al, dl
    jne .Lcseq_no
    test al, al
    jz .Lcseq_yes
    inc rcx
    jmp .Lcseq_loop
.Lcseq_yes:
    mov eax, 1
    ret
.Lcseq_no:
    xor eax, eax
    ret

# int cstr_contains(const char *haystack, const char *needle) -> 1 if found, 0 otherwise
.global cstr_contains
cstr_contains:
    push rbx
    push r12
    mov rbx, rdi
    mov r12, rsi
    cmp byte ptr [r12], 0
    je .Lcc_yes
.Lcc_outer:
    cmp byte ptr [rbx], 0
    je .Lcc_no
    xor rcx, rcx
.Lcc_inner:
    mov al, byte ptr [r12 + rcx]
    test al, al
    jz .Lcc_yes
    mov dl, byte ptr [rbx + rcx]
    test dl, dl
    jz .Lcc_no
    cmp al, dl
    jne .Lcc_next
    inc rcx
    jmp .Lcc_inner
.Lcc_next:
    inc rbx
    jmp .Lcc_outer
.Lcc_yes:
    mov eax, 1
    pop r12
    pop rbx
    ret
.Lcc_no:
    xor eax, eax
    pop r12
    pop rbx
    ret

# int mem_contains(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, const char *needle /*rdx*/, size_t nlen /*rcx*/)
.global mem_contains
mem_contains:
    test rcx, rcx
    jz .Lmc_yes
    cmp rsi, rcx
    jb .Lmc_no
    sub rsi, rcx
    inc rsi                     # max start count
    xor r8, r8
    mov r9b, byte ptr [rdx]     # first needle byte
.Lmc_outer:
    cmp r8, rsi
    jae .Lmc_no
    cmp byte ptr [rdi + r8], r9b
    jne .Lmc_next
    lea r11, [rdi + r8]
    xor r10, r10
.Lmc_inner:
    cmp r10, rcx
    jae .Lmc_yes
    mov al, byte ptr [r11 + r10]
    cmp al, byte ptr [rdx + r10]
    jne .Lmc_next
    inc r10
    jmp .Lmc_inner
.Lmc_next:
    inc r8
    jmp .Lmc_outer
.Lmc_yes:
    mov eax, 1
    ret
.Lmc_no:
    xor eax, eax
    ret

# void write_all(int fd /*rdi*/, const void *buf /*rsi*/, size_t len /*rdx*/)
# Resilient write loop handling -EINTR (-4) and partial writes.
.global write_all
write_all:
    push rbx
    push r12
    push r13
    mov rbx, rdi                # fd
    mov r12, rsi                # buf
    mov r13, rdx                # rem
.Lwa_loop:
    test r13, r13
    jz .Lwa_done
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call sys_write
    cmp rax, -4                 # -EINTR -> retry
    je .Lwa_loop
    test rax, rax
    jle .Lwa_done               # error or 0 bytes written -> stop
    add r12, rax
    sub r13, rax
    jmp .Lwa_loop
.Lwa_done:
    pop r13
    pop r12
    pop rbx
    ret

# void print_cstr(const char *s)
.global print_cstr
print_cstr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 1
    jmp write_all

# void print_err_cstr(const char *s)
.global print_err_cstr
print_err_cstr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 2
    jmp write_all

# void print_u64(uint64_t val)
.global print_u64
print_u64:
    sub rsp, 40
    mov rax, rdi
    lea r8, [rsp + 31]
    xor ecx, ecx
    mov r9, 10
    test rax, rax
    jnz .Lpu64_loop
    mov byte ptr [r8], '0'
    mov rsi, r8
    mov edx, 1
    mov edi, 1
    call write_all
    add rsp, 40
    ret
.Lpu64_loop:
    test rax, rax
    jz .Lpu64_emit
    xor edx, edx
    div r9
    add dl, '0'
    dec r8
    mov byte ptr [r8], dl
    inc rcx
    jmp .Lpu64_loop
.Lpu64_emit:
    mov rsi, r8
    mov rdx, rcx
    mov edi, 1
    call write_all
    add rsp, 40
    ret

# void print_hex64(uint64_t val)
.global print_hex64
print_hex64:
    sub rsp, 40
    mov byte ptr [rsp + 0], '0'
    mov byte ptr [rsp + 1], 'x'
    lea r8, [rip + hex_digits]
    mov ecx, 16
    mov rax, rdi
.Lph64_loop:
    mov edx, eax
    and edx, 0xF
    mov dl, byte ptr [r8 + rdx]
    mov byte ptr [rsp + 1 + rcx], dl
    shr rax, 4
    dec rcx
    jnz .Lph64_loop
    lea rsi, [rsp]
    mov edx, 18
    mov edi, 1
    call write_all
    add rsp, 40
    ret

# char *fmt_u64_to_buf(uint64_t val /*rdi*/, char *dst /*rsi*/) -> returns ptr past last digit
# Zero-libc unsigned decimal formatter (no NUL written; caller terminates or appends).
.global fmt_u64_to_buf
fmt_u64_to_buf:
    mov rax, rdi
    test rax, rax
    jnz .Lfu_nonzero
    mov byte ptr [rsi], '0'
    lea rax, [rsi + 1]
    ret
.Lfu_nonzero:
    mov r8, rsi                 # start ptr
    mov r9, 10
.Lfu_div:
    test rax, rax
    jz .Lfu_rev_init
    xor edx, edx
    div r9
    add dl, '0'
    mov byte ptr [rsi], dl
    inc rsi
    jmp .Lfu_div
.Lfu_rev_init:
    mov rax, rsi                # save end ptr to return
    lea rcx, [rsi - 1]          # right ptr
.Lfu_rev:
    cmp r8, rcx
    jae .Lfu_done
    mov dl, byte ptr [r8]
    mov r9b, byte ptr [rcx]
    mov byte ptr [r8], r9b
    mov byte ptr [rcx], dl
    inc r8
    dec rcx
    jmp .Lfu_rev
.Lfu_done:
    ret

# void print_hex32(uint32_t val)
.global print_hex32
print_hex32:
    sub rsp, 24
    mov byte ptr [rsp + 0], '0'
    mov byte ptr [rsp + 1], 'x'
    lea r8, [rip + hex_digits]
    mov ecx, 8
    mov eax, edi
.Lph32_loop:
    mov edx, eax
    and edx, 0xF
    mov dl, byte ptr [r8 + rdx]
    mov byte ptr [rsp + 1 + rcx], dl
    shr eax, 4
    dec rcx
    jnz .Lph32_loop
    lea rsi, [rsp]
    mov edx, 10
    mov edi, 1
    call write_all
    add rsp, 24
    ret

.section .note.GNU-stack,"",@progbits
