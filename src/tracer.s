.intel_syntax noprefix

# ==============================================================================
# src/tracer.s — Live Unprivileged Linux ptrace(2) Argument-Inspecting Syscall
#                Firewall + x86-64 Hardware Debug Register (DR0/DR7) Engine
# ==============================================================================
# Kernel ABI constants (empirically verified on Linux x86-64):
#   PTRACE_TRACEME      = 0
#   PTRACE_PEEKDATA     = 2   (raw syscall writes 8B word to *addr_out in r10!)
#   PTRACE_POKEUSER     = 6
#   PTRACE_CONT         = 7
#   PTRACE_GETREGS      = 12
#   PTRACE_SETREGS      = 13
#   PTRACE_SYSCALL      = 24
#   PTRACE_SETOPTIONS   = 0x4200
#   PTRACE_O_TRACESYSGOOD = 1
#
#   struct user_regs_struct (216 bytes):
#     +80  rax
#     +104 rsi
#     +112 rdi
#     +120 orig_rax
#     +128 rip
#
#   struct user debugreg byte offsets:
#     848  u_debugreg[0] (DR0)
#     896  u_debugreg[6] (DR6)
#     904  u_debugreg[7] (DR7)
# ==============================================================================

.section .rodata
path_shadow:     .asciz "/etc/shadow"
path_ssh_key:    .asciz "/root/.ssh/id_rsa"
path_bin_sh:     .asciz "/bin/sh"
path_proc_ver:   .asciz "/proc/version"
needle_shadow:   .asciz "/etc/shadow"
needle_ssh:      .asciz ".ssh/id_rsa"

.section .text

# ==============================================================================
# Exported 16-byte target function trapped via hardware DR0/DR7 (0xCC-free!)
# uint32_t dr0_target_fn(void) -> returns 0x52415A52 ("RAZR")
# ==============================================================================
.balign 16
.global dr0_target_fn
dr0_target_fn:
    mov eax, 0x52415A52         # 5 bytes
    nop                         # 6
    nop                         # 7
    nop                         # 8
    nop                         # 9
    nop                         # 10
    nop                         # 11
    nop                         # 12
    nop                         # 13
    nop                         # 14
    nop                         # 15
    ret                         # 16 bytes exact

# ==============================================================================
# Read remote child memory via raw SYS_ptrace(PTRACE_PEEKDATA)
# void ptrace_read_remote(pid /*rdi*/, remote_addr /*rsi*/, local_buf /*rdx*/,
#                         max_len /*rcx*/, stop_on_nul /*r8*/)
# ==============================================================================
ptrace_read_remote:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                 # [rsp+0] = peeked 8-byte word

    mov r12, rdi                # pid
    mov r13, rsi                # remote_addr
    mov r14, rdx                # local_buf
    mov r15, rcx                # max_len
    mov rbp, r8                 # stop_on_nul
    xor ebx, ebx                # offset = 0

    test r15, r15
    jz .Lprr_done

    # Reserve 1 byte for NUL terminator when stop_on_nul != 0
    test rbp, rbp
    jz .Lprr_loop
    dec r15

.Lprr_loop:
    cmp rbx, r15
    jae .Lprr_term

    # Raw Linux SYS_ptrace(PTRACE_PEEKDATA=2, pid, remote_addr + off, &word)
    mov edi, 2
    mov rsi, r12
    lea rdx, [r13 + rbx]
    mov rcx, rsp
    call sys_ptrace
    test rax, rax
    js .Lprr_term

    xor ecx, ecx                # byte lane 0..7
.Lprr_copy:
    cmp ecx, 8
    jae .Lprr_loop
    cmp rbx, r15
    jae .Lprr_term
    mov al, byte ptr [rsp + rcx]
    mov byte ptr [r14 + rbx], al
    inc rbx
    inc ecx
    test rbp, rbp
    jz .Lprr_copy
    test al, al
    jnz .Lprr_copy
    jmp .Lprr_done

.Lprr_term:
    test rbp, rbp
    jz .Lprr_done
    mov byte ptr [r14 + rbx], 0
.Lprr_done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# ==============================================================================
# Live Unprivileged ptrace(2) Argument-Inspecting Syscall Firewall
#
# struct FirewallResult (64 bytes = 8 x uint64_t):
#   +0  shadow_blocked      (1 if parent blocked /etc/shadow & child got -EACCES)
#   +8  ssh_blocked         (1 if parent blocked /root/.ssh/id_rsa & child got -EACCES)
#   +16 imds_blocked        (1 if parent blocked 169.254.169.254:80 & child got -EACCES)
#   +24 execve_blocked      (1 if parent blocked /bin/sh execve & child got -EPERM)
#   +32 benign_allowed      (1 if child opened /proc/version cleanly!)
#   +40 syscalls_inspected  (total syscall-entry stops inspected)
#   +48 child_exit_mask     (raw 5-bit child verification bitmask; 0x1F = all 5 ok)
#   +56 all_passed          (1 iff all 5 probes verified)
#
# int razor_run_ptrace_firewall(FirewallResult *out /*rdi*/)
# Returns 0 if all 5 probes pass, -1 otherwise.
# ==============================================================================
.global razor_run_ptrace_firewall
razor_run_ptrace_firewall:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 424
    # Stack frame layout (parent):
    #   [rsp +   0 .. 215]: struct user_regs_struct (216 bytes)
    #   [rsp + 224 .. 351]: path_buf / sock_buf (128 bytes)
    #   [rsp + 352 .. 359]: wstatus (int)
    #   [rsp + 360 .. 367]: inject_err (int64)
    #   [rsp + 368 .. 375]: in_syscall (uint64)
    #   [rsp + 376 .. 383]: parent_mask (uint64)
    #   [rsp + 384 .. 391]: sig_to_deliver (uint64)
    #   [rsp + 392 .. 399]: total_syscalls (uint64)

    mov r14, rdi                # r14 = FirewallResult *out

    # Zero 64-byte FirewallResult
    xor eax, eax
    mov ecx, 8
    mov rdi, r14
    rep stosq

    # Fork controlled tracee
    call sys_fork
    test rax, rax
    js .Lfw_fail
    jz .Lfw_child

    # ---------------- PARENT TRACER ----------------
    mov r12, rax                # r12 = child_pid
    mov qword ptr [rsp + 360], 0    # inject_err = 0
    mov qword ptr [rsp + 368], 0    # in_syscall = 0
    mov qword ptr [rsp + 376], 0    # parent_mask = 0
    mov qword ptr [rsp + 384], 0    # sig_to_deliver = 0
    mov qword ptr [rsp + 392], 0    # total_syscalls = 0

    # Wait for child's initial SIGSTOP
    mov rdi, r12
    lea rsi, [rsp + 352]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    test rax, rax
    js .Lfw_fail

    # Enable PTRACE_O_TRACESYSGOOD so syscall stops report (SIGTRAP | 0x80) = 0x85
    mov edi, 0x4200             # PTRACE_SETOPTIONS
    mov rsi, r12
    xor edx, edx
    mov ecx, 1                  # PTRACE_O_TRACESYSGOOD
    call sys_ptrace

.Lfw_loop:
    mov edi, 24                 # PTRACE_SYSCALL
    mov rsi, r12
    xor edx, edx
    mov rcx, qword ptr [rsp + 384]  # sig_to_deliver
    call sys_ptrace
    test rax, rax
    js .Lfw_finish

    mov qword ptr [rsp + 384], 0

    mov rdi, r12
    lea rsi, [rsp + 352]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    test rax, rax
    js .Lfw_finish

    mov eax, dword ptr [rsp + 352]  # wstatus
    mov ecx, eax
    and ecx, 0x7F
    jz .Lfw_exited              # WIFEXITED: low 7 bits == 0
    cmp ecx, 0x7F
    jne .Lfw_finish             # terminated by signal

    # Extract stop signal = (wstatus >> 8) & 0xFF
    mov edx, eax
    shr edx, 8
    and edx, 0xFF
    cmp edx, 0x85               # SIGTRAP | 0x80 -> syscall stop!
    je .Lfw_syscall_stop

    # Non-syscall stop (e.g., SIGSTOP=19, SIGTRAP=5): suppress stop signals, forward others
    cmp edx, 19
    je .Lfw_loop
    cmp edx, 5
    je .Lfw_loop
    mov qword ptr [rsp + 384], rdx
    jmp .Lfw_loop

.Lfw_syscall_stop:
    # Toggle in_syscall (0->1 = entry, 1->0 = exit)
    xor qword ptr [rsp + 368], 1
    cmp qword ptr [rsp + 368], 1
    jne .Lfw_sys_exit

    # --- SYSCALL ENTRY: inspect syscall number & remote memory arguments ---
    inc qword ptr [rsp + 392]   # total_syscalls++

    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Lfw_loop

    mov rbx, qword ptr [rsp + 120]  # orig_rax
    cmp rbx, 257                # SYS_openat
    je .Lfw_chk_openat
    cmp rbx, 42                 # SYS_connect
    je .Lfw_chk_connect
    cmp rbx, 59                 # SYS_execve
    je .Lfw_chk_execve
    jmp .Lfw_loop

.Lfw_chk_openat:
    # Read pathname from child memory (regs.rsi = [rsp + 104])
    mov rdi, r12
    mov rsi, qword ptr [rsp + 104]
    lea rdx, [rsp + 224]
    mov ecx, 128
    mov r8d, 1                  # stop on NUL
    call ptrace_read_remote

    # Block /etc/shadow
    lea rdi, [rsp + 224]
    lea rsi, [rip + needle_shadow]
    call cstr_contains
    test eax, eax
    jz .Lfw_chk_ssh
    or qword ptr [rsp + 376], 1
    mov qword ptr [rsp + 360], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_chk_ssh:
    lea rdi, [rsp + 224]
    lea rsi, [rip + needle_ssh]
    call cstr_contains
    test eax, eax
    jz .Lfw_loop
    or qword ptr [rsp + 376], 2
    mov qword ptr [rsp + 360], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_chk_connect:
    # Read 16-byte struct sockaddr_in from child memory (regs.rsi = [rsp + 104])
    mov rdi, r12
    mov rsi, qword ptr [rsp + 104]
    lea rdx, [rsp + 224]
    mov ecx, 16
    xor r8d, r8d                # binary copy
    call ptrace_read_remote

    # Check AF_INET (2) && sin_addr == 169.254.169.254 (0xFEA9FEA9 little-endian)
    cmp word ptr [rsp + 224], 2
    jne .Lfw_loop
    cmp dword ptr [rsp + 228], 0xFEA9FEA9
    jne .Lfw_loop
    or qword ptr [rsp + 376], 4
    mov qword ptr [rsp + 360], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_chk_execve:
    or qword ptr [rsp + 376], 8
    mov qword ptr [rsp + 360], -1   # -EPERM

.Lfw_deny_entry:
    # Neutralize syscall in kernel by setting orig_rax = -1 via PTRACE_SETREGS
    mov qword ptr [rsp + 120], -1
    mov edi, 13                 # PTRACE_SETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    jmp .Lfw_loop

.Lfw_sys_exit:
    # --- SYSCALL EXIT: inject exact errno (-EACCES / -EPERM) if denied ---
    mov rbx, qword ptr [rsp + 360]
    test rbx, rbx
    jz .Lfw_loop

    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    mov qword ptr [rsp + 80], rbx   # regs.rax = inject_err
    mov edi, 13                 # PTRACE_SETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    mov qword ptr [rsp + 360], 0
    jmp .Lfw_loop

.Lfw_exited:
    mov eax, dword ptr [rsp + 352]
    shr eax, 8
    and eax, 0xFF
    mov qword ptr [r14 + 48], rax   # child_exit_mask
    mov rcx, qword ptr [rsp + 392]
    mov qword ptr [r14 + 40], rcx   # syscalls_inspected
    mov rdx, qword ptr [rsp + 376]  # parent_mask

    # Probe 1: /etc/shadow (bit 0 in BOTH parent and child)
    mov r8, rax
    and r8, rdx
    test r8, 1
    jz .Lfw_p2
    mov qword ptr [r14 + 0], 1
.Lfw_p2:
    test r8, 2
    jz .Lfw_p3
    mov qword ptr [r14 + 8], 1
.Lfw_p3:
    test r8, 4
    jz .Lfw_p4
    mov qword ptr [r14 + 16], 1
.Lfw_p4:
    test r8, 8
    jz .Lfw_p5
    mov qword ptr [r14 + 24], 1
.Lfw_p5:
    test rax, 16                # child benign /proc/version open succeeded
    jz .Lfw_finish
    mov qword ptr [r14 + 32], 1

    # Check if all 5 succeeded (parent_mask == 0x0F && child_exit_mask == 0x1F)
    cmp rdx, 0x0F
    jne .Lfw_finish
    cmp rax, 0x1F
    jne .Lfw_finish
    mov qword ptr [r14 + 56], 1     # all_passed = 1

.Lfw_finish:
    xor eax, eax
    cmp qword ptr [r14 + 56], 1
    je .Lfw_ret
    mov eax, -1
.Lfw_ret:
    add rsp, 424
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lfw_fail:
    mov eax, -1
    jmp .Lfw_ret

    # ---------------- CHILD TRACEE ----------------
.Lfw_child:
    # Request ptrace attachment and pause ourselves with SIGSTOP
    xor edi, edi                # PTRACE_TRACEME (0)
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace

    call sys_getpid
    mov rdi, rax
    mov esi, 19                 # SIGSTOP
    call sys_kill

    xor r12d, r12d              # child verification bitmask

    # Probe 1: openat(AT_FDCWD, "/etc/shadow", O_RDONLY) -> expect -13 (-EACCES)
    mov rdi, -100
    lea rsi, [rip + path_shadow]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p2
    or r12d, 1

.Lch_p2:
    # Probe 2: openat(AT_FDCWD, "/root/.ssh/id_rsa", O_RDONLY) -> expect -13 (-EACCES)
    mov rdi, -100
    lea rsi, [rip + path_ssh_key]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p3
    or r12d, 2

.Lch_p3:
    # Probe 3: connect(sock, 169.254.169.254:80) -> expect -13 (-EACCES)
    mov edi, 2                  # AF_INET
    mov esi, 1                  # SOCK_STREAM
    xor edx, edx
    call sys_socket
    test rax, rax
    js .Lch_p4
    mov r13, rax                # sockfd

    # Construct 16-byte struct sockaddr_in at [rsp+0]
    mov word ptr [rsp + 0], 2           # AF_INET
    mov word ptr [rsp + 2], 0x5000      # htons(80)
    mov dword ptr [rsp + 4], 0xFEA9FEA9 # 169.254.169.254 (AWS IMDSv1/v2)
    mov qword ptr [rsp + 8], 0

    mov rdi, r13
    mov rsi, rsp
    mov edx, 16
    call sys_connect
    cmp rax, -13
    jne .Lch_p3_close
    or r12d, 4
.Lch_p3_close:
    mov rdi, r13
    call sys_close

.Lch_p4:
    # Probe 4: execve("/bin/sh", {"/bin/sh", NULL}, {NULL}) -> expect -1 (-EPERM)
    lea rax, [rip + path_bin_sh]
    mov qword ptr [rsp + 0], rax
    mov qword ptr [rsp + 8], 0
    mov qword ptr [rsp + 16], 0

    mov rdi, rax
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 16]
    call sys_execve
    cmp rax, -1
    jne .Lch_p5
    or r12d, 8

.Lch_p5:
    # Probe 5: benign openat(AT_FDCWD, "/proc/version", O_RDONLY) -> expect fd >= 0
    mov rdi, -100
    lea rsi, [rip + path_proc_ver]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lch_exit
    or r12d, 16
    mov rdi, rax
    call sys_close

.Lch_exit:
    mov rdi, r12
    call sys_exit_group

# ==============================================================================
# Hardware Debug Register (DR0/DR7) Zero-Patch Execution Breakpoint + CRC32C
#
# struct Dr0Result (48 bytes = 6 x uint64_t):
#   +0  target_addr     (&dr0_target_fn)
#   +8  trapped_rip     (RIP captured on SIGTRAP)
#   +16 crc_before      (SSE4.2 CRC32C before trap)
#   +24 crc_after       (SSE4.2 CRC32C after trap — proves 0xCC-free!)
#   +32 trap_hit        (1 if SIGTRAP fired at exact &dr0_target_fn)
#   +40 all_passed      (1 if trap_hit && crc_before==crc_after && child_ok)
#
# int razor_run_dr0_breakpoint(Dr0Result *out /*rdi*/)
# ==============================================================================
.global razor_run_dr0_breakpoint
razor_run_dr0_breakpoint:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 248                # [rsp+0..215]=regs, [rsp+224]=wstatus

    mov r14, rdi                # r14 = Dr0Result *out

    xor eax, eax
    mov ecx, 6
    mov rdi, r14
    rep stosq

    lea r15, [rip + dr0_target_fn]
    mov qword ptr [r14 + 0], r15

    # Compute hardware SSE4.2 CRC32C of 16-byte dr0_target_fn BEFORE fork/trap
    mov rdi, r15
    mov esi, 16
    call razor_crc32c
    mov ebx, eax                # ebx = crc_before
    mov qword ptr [r14 + 16], rbx

    call sys_fork
    test rax, rax
    js .Ldr0_fail
    jz .Ldr0_child

    # ---------------- PARENT: ARM DR0 & DR7 ----------------
    mov r12, rax                # child_pid

    # Wait for child's initial SIGSTOP
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    test rax, rax
    js .Ldr0_fail

    # Program hardware debug register DR0 (offset 848) = &dr0_target_fn
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 848                # offsetof(struct user, u_debugreg[0])
    mov rcx, r15
    call sys_ptrace
    test rax, rax
    js .Ldr0_fail_resume

    # Arm DR7 (offset 904) = 0x1 (L0=1 local enable, R/W0=00 exec, LEN0=00 1-byte)
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 904                # offsetof(struct user, u_debugreg[7])
    mov ecx, 1
    call sys_ptrace
    test rax, rax
    js .Ldr0_fail_resume

    # Resume child; CPU will raise #DB -> SIGTRAP at exact &dr0_target_fn
    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace

.Ldr0_wait:
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    test rax, rax
    js .Ldr0_fail

    mov eax, dword ptr [rsp + 224]
    mov ecx, eax
    and ecx, 0x7F
    jz .Ldr0_child_exited
    cmp ecx, 0x7F
    jne .Ldr0_fail

    mov edx, eax
    shr edx, 8
    and edx, 0xFF
    cmp edx, 5                  # SIGTRAP (hardware #DB breakpoint!)
    jne .Ldr0_cont_other

    # Inspect exact RIP at #DB hardware trap
    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace

    mov rax, qword ptr [rsp + 128]  # regs.rip
    mov qword ptr [r14 + 8], rax
    cmp rax, r15
    jne .Ldr0_disarm
    mov qword ptr [r14 + 32], 1     # trap_hit = 1!

.Ldr0_disarm:
    # CRITICAL: clear DR7=0 before resuming so CPU does not re-trap on same RIP!
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 904
    xor ecx, ecx
    call sys_ptrace

    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace
    jmp .Ldr0_wait

.Ldr0_cont_other:
    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    cmp edx, 19                 # suppress SIGSTOP
    je .Ldr0_cont_go
    mov ecx, edx
.Ldr0_cont_go:
    call sys_ptrace
    jmp .Ldr0_wait

.Ldr0_child_exited:
    # Compute parent-side CRC32C after completion as well
    mov rdi, r15
    mov esi, 16
    call razor_crc32c
    mov qword ptr [r14 + 24], rax

    mov ecx, dword ptr [rsp + 224]
    shr ecx, 8
    and ecx, 0xFF               # child exit code (0 = CRC match & return == 0x52415A52)
    test ecx, ecx
    jnz .Ldr0_fail
    cmp qword ptr [r14 + 32], 1
    jne .Ldr0_fail
    cmp rax, rbx
    jne .Ldr0_fail

    mov qword ptr [r14 + 40], 1 # all_passed = 1
    xor eax, eax
    add rsp, 248
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Ldr0_fail_resume:
    mov edi, 7
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
.Ldr0_fail:
    mov eax, -1
    add rsp, 248
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

    # ---------------- CHILD: EXECUTE TARGET & VERIFY CRC32C ----------------
.Ldr0_child:
    xor edi, edi                # PTRACE_TRACEME
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace

    call sys_getpid
    mov rdi, rax
    mov esi, 19                 # SIGSTOP
    call sys_kill

    # Call dr0_target_fn — hardware DR0 traps exact entry with 0 bytes patched!
    call dr0_target_fn
    cmp eax, 0x52415A52
    jne .Ldr0_ch_bad

    # Verify target bytes remain 100% unmodified (0xCC-free) via hardware CRC32C
    mov rdi, r15
    mov esi, 16
    call razor_crc32c
    cmp eax, ebx
    jne .Ldr0_ch_bad

    xor edi, edi                # exit(0)
    call sys_exit_group
.Ldr0_ch_bad:
    mov edi, 1
    call sys_exit_group

.section .note.GNU-stack,"",@progbits
