.intel_syntax noprefix

# ==============================================================================
# src/elf_audit.s — Zero-Libc ELF64 Binary Hardening & Gadget-Density Auditor
# ==============================================================================
# struct ElfAuditResult (144 bytes = 18 x uint64_t):
#   +0    file_size
#   +8    exec_bytes
#   +16   is_pie            (0 or 1)
#   +24   has_nx_stack      (0 or 1)
#   +32   rwx_segments      (count of PF_W|PF_X PT_LOAD segments)
#   +40   relro_level       (0=NONE, 1=PARTIAL, 2=FULL)
#   +48   has_canary        (0 or 1)
#   +56   has_fortify       (0 or 1)
#   +64   has_rpath         (0 or 1)
#   +72   has_cet_prop      (0 or 1)
#   +80   is_static         (1 if no PT_DYNAMIC, else 0)
#   +88   score             (0..100)
#   +96   gadgets.ret_gadgets
#   +104  gadgets.syscall_insns
#   +112  gadgets.srop_syscall_ret
#   +120  gadgets.legacy_traps
#   +128  gadgets.indirect_jop
#   +136  gadgets.cet_endbr64
# ==============================================================================

.section .rodata
str_canary:      .ascii "__stack_chk_fail"
.set STR_CANARY_LEN, 16
str_fortify:     .ascii "_chk\0"
.set STR_FORTIFY_LEN, 5

lbl_banner:      .asciz "\n=== RAZOR-ASM ELF64 HARDENING & SIMD GADGET AUDIT ===\n"
lbl_target:      .asciz "Target:           "
lbl_size:        .asciz "\nFile Size:        "
lbl_bytes:       .asciz " bytes\n"
lbl_exec:        .asciz "Executable Bytes: "
lbl_mode:        .asciz "Linkage Mode:     "
lbl_static:      .asciz "STATIC (0 libc / 0 mutable GOT)\n"
lbl_dynamic:     .asciz "DYNAMIC (PT_DYNAMIC present)\n"
lbl_pie:         .asciz "PIE (ASLR):       "
lbl_nx:          .asciz "NX Stack:         "
lbl_rwx:         .asciz "RWX Segments:     "
lbl_relro:       .asciz "RELRO:            "
lbl_canary:      .asciz "Stack Canary:     "
lbl_fortify:     .asciz "FORTIFY_SOURCE:   "
lbl_rpath:       .asciz "RPATH/RUNPATH:    "
lbl_cet:         .asciz "Intel CET / IBT:  "
lbl_gadgets_hdr: .asciz "--- Hardware SIMD Gadget-Surface Telemetry ---\n"
lbl_g_ret:       .asciz "  ret (C3/C2):          "
lbl_g_sys:       .asciz "\n  syscall (0F 05):      "
lbl_g_srop:      .asciz "\n  syscall;ret (SROP):   "
lbl_g_leg:       .asciz "\n  int 80 / sysenter:    "
lbl_g_jop:       .asciz "\n  indirect call/jmp r:  "
lbl_g_cet:       .asciz "\n  endbr64 (F3 0F 1E FA):"
lbl_score:       .asciz "\nHardening Score:  "
lbl_score_end:   .asciz " / 100  ["
lbl_close_br:    .asciz "]\n"
lbl_yes:         .asciz "YES\n"
lbl_no:          .asciz "NO\n"
lbl_safe_none:   .asciz "NONE (Safe)\n"
lbl_warn_rpath:  .asciz "PRESENT (Hijack Risk!)\n"
lbl_relro_none:  .asciz "NONE\n"
lbl_relro_part:  .asciz "PARTIAL\n"
lbl_relro_full:  .asciz "FULL (BIND_NOW)\n"
lbl_relro_stat:  .asciz "N/A (Static Zero-GOT)\n"
lbl_grade_a:     .asciz "GRADE A - HARDENED"
lbl_grade_b:     .asciz "GRADE B - STRONG"
lbl_grade_c:     .asciz "GRADE C - MODERATE"
lbl_grade_f:     .asciz "GRADE F - CRITICAL EXPOSURE"
lbl_nl:          .asciz "\n"
lbl_space:       .asciz " "

.section .text

# ==============================================================================
# int razor_audit_elf_mem(const uint8_t *buf /*rdi*/, size_t len /*rsi*/, ElfAuditResult *out /*rdx*/)
# Returns 0 on valid ELF64 x86-64 image, negative error code on invalid input.
# ==============================================================================
.global razor_audit_elf_mem
razor_audit_elf_mem:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                             # [rsp+0]=dyn_strtab_vaddr, [rsp+8]=dyn_strsz

    mov r12, rdi                # r12 = buf
    mov r13, rsi                # r13 = len
    mov r14, rdx                # r14 = out
    mov qword ptr [rsp + 0], 0
    mov qword ptr [rsp + 8], 0

    # Zero 144-byte ElfAuditResult (18 qwords)
    xor eax, eax
    mov ecx, 18
    mov rdi, r14
    rep stosq

    # Validate ELF64 header bounds & magic
    cmp r13, 64
    jb .Laudit_err
    cmp dword ptr [r12 + 0], 0x464C457F     # "\x7fELF"
    jne .Laudit_err
    cmp byte ptr [r12 + 4], 2               # ELFCLASS64
    jne .Laudit_err
    cmp byte ptr [r12 + 5], 1               # ELFDATA2LSB
    jne .Laudit_err
    cmp word ptr [r12 + 18], 62             # EM_X86_64
    jne .Laudit_err

    mov qword ptr [r14 + 0], r13            # out->file_size = len
    mov qword ptr [r14 + 80], 1             # out->is_static = 1 (cleared if PT_DYNAMIC found)

    # Check e_type == ET_DYN (3) -> PIE candidate
    cmp word ptr [r12 + 16], 3
    jne .Lchk_phdrs
    mov qword ptr [r14 + 16], 1             # out->is_pie = 1

.Lchk_phdrs:
    mov rbp, qword ptr [r12 + 32]           # e_phoff
    movzx r15d, word ptr [r12 + 54]         # e_phentsize
    movzx ebx, word ptr [r12 + 56]          # e_phnum

    cmp r15d, 56
    jb .Laudit_symscan
    test ebx, ebx
    jz .Laudit_symscan

    # Bound e_phnum to 256 to prevent pathological loops on malformed headers
    cmp ebx, 256
    jbe .Lph_loop_init
    mov ebx, 256

.Lph_loop_init:
    xor ecx, ecx                            # idx = 0

.Lph_loop:
    cmp ecx, ebx
    jae .Laudit_symscan

    # Compute phdr offset = e_phoff + idx * e_phentsize
    mov rax, rcx
    imul rax, r15
    add rax, rbp
    lea r8, [rax + 56]
    cmp r8, r13
    ja .Lph_next                            # out of bounds, skip safely

    lea r9, [r12 + rax]                     # r9 = &Elf64_Phdr
    mov eax, dword ptr [r9 + 0]             # p_type
    mov edx, dword ptr [r9 + 4]             # p_flags

    # PT_LOAD (1)
    cmp eax, 1
    je .Lph_load
    # PT_DYNAMIC (2)
    cmp eax, 2
    je .Lph_dynamic
    # PT_GNU_STACK (0x6474e551)
    cmp eax, 0x6474e551
    je .Lph_gnu_stack
    # PT_GNU_RELRO (0x6474e552)
    cmp eax, 0x6474e552
    je .Lph_gnu_relro
    # PT_GNU_PROPERTY (0x6474e553)
    cmp eax, 0x6474e553
    je .Lph_gnu_prop
    jmp .Lph_next

.Lph_load:
    # Check RWX (PF_W=2 | PF_X=1 -> bits 0x3 both set)
    mov r8d, edx
    and r8d, 3
    cmp r8d, 3
    jne .Lph_load_exec
    inc qword ptr [r14 + 32]                # rwx_segments++
.Lph_load_exec:
    test edx, 1                             # PF_X?
    jz .Lph_next
    mov r8, qword ptr [r9 + 8]              # p_offset
    mov r10, qword ptr [r9 + 32]            # p_filesz
    cmp r8, r13
    jae .Lph_next
    mov r11, r13
    sub r11, r8                             # remaining bytes in file
    cmp r10, r11
    jbe .Lph_load_scan
    mov r10, r11
.Lph_load_scan:
    add qword ptr [r14 + 8], r10            # exec_bytes += clamped_filesz
    push rcx
    push rbx
    push rbp
    lea rdi, [r12 + r8]                     # exec segment start
    mov rsi, r10                            # exec segment len
    lea rdx, [r14 + 96]                     # &out->gadgets
    call razor_scan_best
    pop rbp
    pop rbx
    pop rcx
    jmp .Lph_next

.Lph_gnu_stack:
    test edx, 1                             # PF_X set -> executable stack!
    jnz .Lph_next
    mov qword ptr [r14 + 24], 1             # has_nx_stack = 1
    jmp .Lph_next

.Lph_gnu_relro:
    or qword ptr [r14 + 40], 1              # bit 0 = PT_GNU_RELRO present
    jmp .Lph_next

.Lph_gnu_prop:
    mov qword ptr [r14 + 72], 1             # has_cet_prop = 1
    jmp .Lph_next

.Lph_dynamic:
    mov qword ptr [r14 + 80], 0             # is_static = 0
    mov r8, qword ptr [r9 + 8]              # p_offset
    mov r10, qword ptr [r9 + 32]            # p_filesz
    cmp r8, r13
    jae .Lph_next
    mov r11, r13
    sub r11, r8
    cmp r10, r11
    jbe .Ldyn_walk_init
    mov r10, r11
.Ldyn_walk_init:
    xor r11, r11                            # dyn_off = 0
.Ldyn_loop:
    lea rax, [r11 + 16]
    cmp rax, r10
    ja .Lph_next
    lea rdx, [r12 + r8]
    add rdx, r11                            # rdx = &Elf64_Dyn
    mov rax, qword ptr [rdx + 0]            # d_tag
    test rax, rax                           # DT_NULL (0)
    jz .Lph_next
    cmp rax, 5                              # DT_STRTAB (vaddr of .dynstr)
    je .Ldyn_strtab
    cmp rax, 10                             # DT_STRSZ (size of .dynstr)
    je .Ldyn_strsz
    cmp rax, 15                             # DT_RPATH
    je .Ldyn_rpath
    cmp rax, 29                             # DT_RUNPATH
    je .Ldyn_rpath
    cmp rax, 24                             # DT_BIND_NOW
    je .Ldyn_bind_now
    cmp rax, 30                             # DT_FLAGS
    je .Ldyn_flags
    cmp rax, 0x6ffffffb                     # DT_FLAGS_1
    je .Ldyn_flags1
    jmp .Ldyn_next
.Ldyn_strtab:
    mov rax, qword ptr [rdx + 8]
    mov qword ptr [rsp + 0], rax
    jmp .Ldyn_next
.Ldyn_strsz:
    mov rax, qword ptr [rdx + 8]
    mov qword ptr [rsp + 8], rax
    jmp .Ldyn_next
.Ldyn_rpath:
    mov qword ptr [r14 + 64], 1             # has_rpath = 1
    jmp .Ldyn_next
.Ldyn_bind_now:
    or qword ptr [r14 + 40], 2              # bit 1 = BIND_NOW present
    jmp .Ldyn_next
.Ldyn_flags:
    test qword ptr [rdx + 8], 0x8           # DF_BIND_NOW
    jz .Ldyn_next
    or qword ptr [r14 + 40], 2
    jmp .Ldyn_next
.Ldyn_flags1:
    mov rax, qword ptr [rdx + 8]
    test rax, 0x1                           # DF_1_NOW
    jz .Ldyn_f1_pie
    or qword ptr [r14 + 40], 2
.Ldyn_f1_pie:
    test rax, 0x08000000                    # DF_1_PIE
    jz .Ldyn_next
    mov qword ptr [r14 + 16], 1             # is_pie = 1
.Ldyn_next:
    add r11, 16
    jmp .Ldyn_loop

.Lph_next:
    inc ecx
    jmp .Lph_loop

# Resolve RELRO bitmask (bit0=PT_GNU_RELRO, bit1=BIND_NOW) -> 0=NONE, 1=PARTIAL, 2=FULL
.Laudit_symscan:
    mov rax, qword ptr [r14 + 40]
    cmp rax, 3
    je .Lrelro_is_full
    test rax, 1
    jnz .Lrelro_is_part
    mov qword ptr [r14 + 40], 0
    jmp .Lrelro_done
.Lrelro_is_part:
    mov qword ptr [r14 + 40], 1
    jmp .Lrelro_done
.Lrelro_is_full:
    mov qword ptr [r14 + 40], 2
.Lrelro_done:
    # Section-header-independent .dynstr resolution:
    # Translate DT_STRTAB virtual address -> file offset via enclosing PT_LOAD phdr!
    mov r8, qword ptr [rsp + 0]             # dyn_strtab_vaddr
    mov r9, qword ptr [rsp + 8]             # dyn_strsz
    test r8, r8
    jz .Lcompute_score
    test r9, r9
    jz .Lcompute_score

    # Re-walk program headers to find PT_LOAD covering dyn_strtab_vaddr
    xor ecx, ecx
.Lv2f_loop:
    cmp ecx, ebx
    jae .Lcompute_score
    mov rax, rcx
    imul rax, r15
    add rax, rbp
    lea r10, [rax + 56]
    cmp r10, r13
    ja .Lv2f_next
    lea r11, [r12 + rax]                    # &Elf64_Phdr
    cmp dword ptr [r11 + 0], 1              # PT_LOAD?
    jne .Lv2f_next
    mov rax, qword ptr [r11 + 16]           # p_vaddr
    cmp r8, rax
    jb .Lv2f_next
    mov rdx, rax
    add rdx, qword ptr [r11 + 32]           # p_vaddr + p_filesz
    cmp r8, rdx
    jae .Lv2f_next

    # Found enclosing PT_LOAD: file_off = (vaddr - p_vaddr) + p_offset
    sub r8, rax
    add r8, qword ptr [r11 + 8]             # r8 = strtab file offset
    cmp r8, r13
    jae .Lcompute_score
    mov rax, r13
    sub rax, r8                             # remaining bytes from strtab_off
    cmp r9, rax
    jbe .Lsym_scan_dynstr
    mov r9, rax
    jmp .Lsym_scan_dynstr

.Lv2f_next:
    inc ecx
    jmp .Lv2f_loop

.Lsym_scan_dynstr:
    lea r10, [r12 + r8]                     # r10 = &dynstr[0]
    mov rbx, r9                             # rbx = clamped dynstr len
    push r10
    mov rdi, r10
    mov rsi, rbx
    lea rdx, [rip + str_canary]
    mov ecx, STR_CANARY_LEN
    call mem_contains
    pop r10
    test eax, eax
    jz .Lsym_fortify
    mov qword ptr [r14 + 48], 1             # has_canary = 1

.Lsym_fortify:
    mov rdi, r10
    mov rsi, rbx
    lea rdx, [rip + str_fortify]
    mov ecx, STR_FORTIFY_LEN
    call mem_contains
    test eax, eax
    jz .Lcompute_score
    mov qword ptr [r14 + 56], 1             # has_fortify = 1

# Deterministic 0..100 Hardening Score
.Lcompute_score:
    xor eax, eax                            # score = 0

    # +20: NX stack
    cmp qword ptr [r14 + 24], 1
    jne .Lsc_rwx
    add eax, 20
.Lsc_rwx:
    # +25: Zero RWX segments
    cmp qword ptr [r14 + 32], 0
    jne .Lsc_relro
    add eax, 25
.Lsc_relro:
    # +15: FULL RELRO or static zero-GOT (+8 for PARTIAL RELRO)
    cmp qword ptr [r14 + 80], 1
    je .Lsc_relro_full
    cmp qword ptr [r14 + 40], 2
    je .Lsc_relro_full
    cmp qword ptr [r14 + 40], 1
    jne .Lsc_pie
    add eax, 8
    jmp .Lsc_pie
.Lsc_relro_full:
    add eax, 15
.Lsc_pie:
    # +15: PIE (or +10 for zero-libc static hardened binary)
    cmp qword ptr [r14 + 16], 1
    jne .Lsc_pie_static
    add eax, 15
    jmp .Lsc_rpath
.Lsc_pie_static:
    cmp qword ptr [r14 + 80], 1
    jne .Lsc_rpath
    cmp qword ptr [r14 + 24], 1
    jne .Lsc_rpath
    cmp qword ptr [r14 + 32], 0
    jne .Lsc_rpath
    add eax, 10
.Lsc_rpath:
    # +10: No RPATH/RUNPATH hijack vector
    cmp qword ptr [r14 + 64], 0
    jne .Lsc_canary
    add eax, 10
.Lsc_canary:
    # +5: Stack Canary
    cmp qword ptr [r14 + 48], 1
    jne .Lsc_fortify
    add eax, 5
.Lsc_fortify:
    # +5: FORTIFY_SOURCE (or static binary with 0 legacy int 80 / sysenter traps)
    cmp qword ptr [r14 + 56], 1
    je .Lsc_fortify_add
    cmp qword ptr [r14 + 80], 1
    jne .Lsc_cet
    cmp qword ptr [r14 + 120], 0
    jne .Lsc_cet
.Lsc_fortify_add:
    add eax, 5
.Lsc_cet:
    # +5: Intel CET/IBT property or endbr64 landing pads
    cmp qword ptr [r14 + 72], 1
    je .Lsc_cet_add
    cmp qword ptr [r14 + 136], 0
    je .Lsc_store
.Lsc_cet_add:
    add eax, 5

.Lsc_store:
    mov qword ptr [r14 + 88], rax
    xor eax, eax                            # return 0 (success)
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Laudit_err:
    mov eax, -1
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# int razor_audit_elf_file(const char *path /*rdi*/, ElfAuditResult *out /*rsi*/)
# Opens file read-only, fstat -> st_size, mmap(PROT_READ, MAP_PRIVATE), audits, unmaps.
# Returns 0 on success, negative on error.
# ==============================================================================
.global razor_audit_elf_file
razor_audit_elf_file:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 168                            # 144B struct stat + alignment

    mov r12, rdi                            # path
    mov r13, rsi                            # out

    # fd = openat(AT_FDCWD=-100, path, O_RDONLY=0, 0)
    mov rdi, -100
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lfile_err
    mov rbx, rax                            # rbx = fd

    # fstat(fd, &statbuf)
    mov rdi, rbx
    mov rsi, rsp
    call sys_fstat
    test rax, rax
    js .Lfile_close_err

    mov r14, qword ptr [rsp + 48]           # st_size (offset 48 on Linux x86-64)
    cmp r14, 64
    jb .Lfile_close_err

    # addr = mmap(NULL, st_size, PROT_READ=1, MAP_PRIVATE=2, fd, 0)
    xor edi, edi
    mov rsi, r14
    mov edx, 1                              # PROT_READ
    mov ecx, 2                              # MAP_PRIVATE
    mov r8, rbx                             # fd
    xor r9d, r9d                            # offset = 0
    call sys_mmap
    cmp rax, -4095
    jae .Lfile_close_err
    mov r12, rax                            # r12 = mapped base

    # Audit mapped ELF64 image
    mov rdi, r12
    mov rsi, r14
    mov rdx, r13
    call razor_audit_elf_mem
    mov r13, rax                            # preserve return code

    # munmap + close
    mov rdi, r12
    mov rsi, r14
    call sys_munmap
    mov rdi, rbx
    call sys_close

    mov rax, r13
    add rsp, 168
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Lfile_close_err:
    mov rdi, rbx
    call sys_close
.Lfile_err:
    mov eax, -1
    add rsp, 168
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# void razor_print_audit_report(const char *label /*rdi*/, const ElfAuditResult *res /*rsi*/)
# ==============================================================================
.global razor_print_audit_report
razor_print_audit_report:
    push rbx
    push r12
    mov rbx, rdi                            # label
    mov r12, rsi                            # res

    lea rdi, [rip + lbl_banner]
    call print_cstr
    lea rdi, [rip + lbl_target]
    call print_cstr
    mov rdi, rbx
    call print_cstr

    lea rdi, [rip + lbl_size]
    call print_cstr
    mov rdi, qword ptr [r12 + 0]
    call print_u64
    lea rdi, [rip + lbl_bytes]
    call print_cstr

    lea rdi, [rip + lbl_exec]
    call print_cstr
    mov rdi, qword ptr [r12 + 8]
    call print_u64
    lea rdi, [rip + lbl_bytes]
    call print_cstr

    lea rdi, [rip + lbl_mode]
    call print_cstr
    cmp qword ptr [r12 + 80], 1
    je .Lpr_static
    lea rdi, [rip + lbl_dynamic]
    jmp .Lpr_mode_go
.Lpr_static:
    lea rdi, [rip + lbl_static]
.Lpr_mode_go:
    call print_cstr

    # PIE
    lea rdi, [rip + lbl_pie]
    call print_cstr
    lea rdi, [rip + lbl_yes]
    cmp qword ptr [r12 + 16], 1
    je .Lpr_pie_go
    lea rdi, [rip + lbl_no]
.Lpr_pie_go:
    call print_cstr

    # NX Stack
    lea rdi, [rip + lbl_nx]
    call print_cstr
    lea rdi, [rip + lbl_yes]
    cmp qword ptr [r12 + 24], 1
    je .Lpr_nx_go
    lea rdi, [rip + lbl_no]
.Lpr_nx_go:
    call print_cstr

    # RWX Segments
    lea rdi, [rip + lbl_rwx]
    call print_cstr
    mov rdi, qword ptr [r12 + 32]
    call print_u64
    lea rdi, [rip + lbl_nl]
    call print_cstr

    # RELRO
    lea rdi, [rip + lbl_relro]
    call print_cstr
    cmp qword ptr [r12 + 80], 1
    je .Lpr_relro_stat
    cmp qword ptr [r12 + 40], 2
    je .Lpr_relro_full
    cmp qword ptr [r12 + 40], 1
    je .Lpr_relro_part
    lea rdi, [rip + lbl_relro_none]
    jmp .Lpr_relro_go
.Lpr_relro_stat:
    lea rdi, [rip + lbl_relro_stat]
    jmp .Lpr_relro_go
.Lpr_relro_part:
    lea rdi, [rip + lbl_relro_part]
    jmp .Lpr_relro_go
.Lpr_relro_full:
    lea rdi, [rip + lbl_relro_full]
.Lpr_relro_go:
    call print_cstr

    # Canary
    lea rdi, [rip + lbl_canary]
    call print_cstr
    lea rdi, [rip + lbl_yes]
    cmp qword ptr [r12 + 48], 1
    je .Lpr_can_go
    lea rdi, [rip + lbl_no]
.Lpr_can_go:
    call print_cstr

    # FORTIFY
    lea rdi, [rip + lbl_fortify]
    call print_cstr
    lea rdi, [rip + lbl_yes]
    cmp qword ptr [r12 + 56], 1
    je .Lpr_for_go
    lea rdi, [rip + lbl_no]
.Lpr_for_go:
    call print_cstr

    # RPATH
    lea rdi, [rip + lbl_rpath]
    call print_cstr
    lea rdi, [rip + lbl_safe_none]
    cmp qword ptr [r12 + 64], 0
    je .Lpr_rp_go
    lea rdi, [rip + lbl_warn_rpath]
.Lpr_rp_go:
    call print_cstr

    # CET
    lea rdi, [rip + lbl_cet]
    call print_cstr
    lea rdi, [rip + lbl_yes]
    cmp qword ptr [r12 + 72], 1
    je .Lpr_cet_go
    cmp qword ptr [r12 + 136], 0
    jne .Lpr_cet_go
    lea rdi, [rip + lbl_no]
.Lpr_cet_go:
    call print_cstr

    # Gadget counts
    lea rdi, [rip + lbl_gadgets_hdr]
    call print_cstr
    lea rdi, [rip + lbl_g_ret]
    call print_cstr
    mov rdi, qword ptr [r12 + 96]
    call print_u64
    lea rdi, [rip + lbl_g_sys]
    call print_cstr
    mov rdi, qword ptr [r12 + 104]
    call print_u64
    lea rdi, [rip + lbl_g_srop]
    call print_cstr
    mov rdi, qword ptr [r12 + 112]
    call print_u64
    lea rdi, [rip + lbl_g_leg]
    call print_cstr
    mov rdi, qword ptr [r12 + 120]
    call print_u64
    lea rdi, [rip + lbl_g_jop]
    call print_cstr
    mov rdi, qword ptr [r12 + 128]
    call print_u64
    lea rdi, [rip + lbl_g_cet]
    call print_cstr
    lea rdi, [rip + lbl_space]
    call print_cstr
    mov rdi, qword ptr [r12 + 136]
    call print_u64

    # Score + Grade
    lea rdi, [rip + lbl_score]
    call print_cstr
    mov rax, qword ptr [r12 + 88]
    mov rdi, rax
    call print_u64
    lea rdi, [rip + lbl_score_end]
    call print_cstr

    mov rax, qword ptr [r12 + 88]
    cmp rax, 90
    jae .Lgr_a
    cmp rax, 75
    jae .Lgr_b
    cmp rax, 50
    jae .Lgr_c
    lea rdi, [rip + lbl_grade_f]
    jmp .Lgr_go
.Lgr_a:
    lea rdi, [rip + lbl_grade_a]
    jmp .Lgr_go
.Lgr_b:
    lea rdi, [rip + lbl_grade_b]
    jmp .Lgr_go
.Lgr_c:
    lea rdi, [rip + lbl_grade_c]
.Lgr_go:
    call print_cstr
    lea rdi, [rip + lbl_close_br]
    call print_cstr

    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
