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
path_shadow:         .asciz "/etc/shadow"
path_shadow_dbl:     .asciz "/etc//shadow"
path_shadow_dotdot:  .asciz "/tmp/../etc/shadow"
path_shadow_long:
    .fill 160, 1, '/'
    .asciz "etc/shadow"
path_etc_dir:        .asciz "/etc"
path_shadow_rel:     .asciz "shadow"
path_ssh_key:        .asciz "/root/.ssh/id_rsa"
path_ssh_evasion:    .asciz "/root/.ssh/./sub/../id_rsa"
path_bin_sh:         .asciz "/bin/sh"
path_proc_ver:       .asciz "/proc/version"
needle_shadow:       .asciz "/etc/shadow"
needle_ssh:          .asciz ".ssh/id_rsa"
proc_prefix:         .ascii "/proc/"
proc_fd_infix:       .ascii "/fd/"
proc_cwd_suffix:     .asciz "/cwd"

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
# Read remote child memory via 8-byte-aligned raw SYS_ptrace(PTRACE_PEEKDATA)
# Aligning reads down to 8-byte boundaries prevents straddling an unmapped
# adjacent page boundary when reading short strings near the end of a page.
#
# int64_t ptrace_read_remote(pid /*rdi*/, remote_addr /*rsi*/, local_buf /*rdx*/,
#                            max_len /*rcx*/, stop_on_nul /*r8*/)
# Returns:
#   >= 0 : bytes read (excluding NUL when stop_on_nul != 0; == max_len when == 0)
#   -1   : remote read error (NULL pointer or PTRACE_PEEKDATA failure)
#   -2   : truncated (stop_on_nul != 0 and no NUL found within max_len bytes)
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
    jz .Lprr_err_read
    test r13, r13               # reject NULL or non-canonical kernel-space pointers!
    jle .Lprr_err_read

    # Reserve 1 byte for NUL terminator when stop_on_nul != 0
    test rbp, rbp
    jz .Lprr_loop
    dec r15

.Lprr_loop:
    cmp rbx, r15
    jae .Lprr_cap_hit

    # 8-byte aligned PEEKDATA address = (remote_addr + offset) & ~7
    lea rdx, [r13 + rbx]
    mov r8, rdx
    and r8, 7                   # starting byte lane within 8-byte word (0..7)
    and rdx, -8                 # 8-byte aligned remote address (same 4KiB page!)

    mov edi, 2                  # PTRACE_PEEKDATA
    mov rsi, r12
    mov rcx, rsp
    call sys_ptrace
    test rax, rax
    js .Lprr_err_read

    mov rcx, r8                 # byte lane r8..7
.Lprr_copy:
    cmp rcx, 8
    jae .Lprr_loop
    cmp rbx, r15
    jae .Lprr_cap_hit
    mov al, byte ptr [rsp + rcx]
    mov byte ptr [r14 + rbx], al
    inc rcx
    test rbp, rbp
    jz .Lprr_copy_bin
    test al, al
    jz .Lprr_ok_nul             # found NUL terminator!
    inc rbx
    jmp .Lprr_copy
.Lprr_copy_bin:
    inc rbx
    jmp .Lprr_copy

.Lprr_cap_hit:
    test rbp, rbp
    jz .Lprr_ok_bin
    # Reached max_len - 1 without seeing NUL -> check if remote byte at rbx is NUL!
    lea rdx, [r13 + rbx]
    mov r8, rdx
    and r8, 7
    and rdx, -8
    mov edi, 2
    mov rsi, r12
    mov rcx, rsp
    call sys_ptrace
    test rax, rax
    js .Lprr_err_read
    mov byte ptr [r14 + rbx], 0
    cmp byte ptr [rsp + r8], 0
    je .Lprr_ok_nul
    mov rax, -2                 # truncated (> max_len - 1 without NUL)
    jmp .Lprr_done

.Lprr_ok_bin:
.Lprr_ok_nul:
    mov rax, rbx
    jmp .Lprr_done

.Lprr_err_read:
    test rbp, rbp
    jz .Lprr_ret_m1
    mov byte ptr [r14 + rbx], 0
.Lprr_ret_m1:
    mov rax, -1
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
# In-place POSIX lexical path normalizer (closes //, /./, and /../ bypasses!)
# void normalize_path(char *path /*rdi*/)
# Preserves rbx, rbp, r12..r15.
# ==============================================================================
normalize_path:
    push rbx
    push r12
    mov r8, rdi                 # r8  = base
    mov rsi, rdi                # rsi = read ptr
    mov rdi, r8                 # rdi = write ptr
    xor r12d, r12d              # r12 = is_abs

    cmp byte ptr [rsi], '/'
    jne .Lnp_loop
    mov r12d, 1
    mov byte ptr [rdi], '/'
    inc rdi
    inc rsi

.Lnp_loop:
    # Skip consecutive '/'
    cmp byte ptr [rsi], '/'
    jne .Lnp_chk_end
    inc rsi
    jmp .Lnp_loop

.Lnp_chk_end:
    cmp byte ptr [rsi], 0
    je .Lnp_finish

    # Measure component [r9 .. rsi)
    mov r9, rsi
.Lnp_scan_comp:
    mov al, byte ptr [rsi]
    test al, al
    jz .Lnp_comp_done
    cmp al, '/'
    je .Lnp_comp_done
    inc rsi
    jmp .Lnp_scan_comp

.Lnp_comp_done:
    mov rcx, rsi
    sub rcx, r9                 # rcx = comp_len (>= 1)

    # "." -> skip
    cmp rcx, 1
    jne .Lnp_chk_dotdot
    cmp byte ptr [r9], '.'
    je .Lnp_loop

.Lnp_chk_dotdot:
    # ".." -> pop previous component if possible
    cmp rcx, 2
    jne .Lnp_emit_comp
    cmp word ptr [r9], 0x2E2E   # ".."
    jne .Lnp_emit_comp

    test r12d, r12d
    jz .Lnp_rel_dotdot
    # Absolute path: pop last segment unless already at "/" (rdi == r8 + 1)
    lea rax, [r8 + 1]
    cmp rdi, rax
    jbe .Lnp_loop
.Lnp_abs_pop:
    dec rdi
    cmp rdi, rax
    jbe .Lnp_loop
    cmp byte ptr [rdi - 1], '/'
    jne .Lnp_abs_pop
    dec rdi                     # remove trailing '/' (unless at root)
    cmp rdi, rax
    jae .Lnp_loop
    mov rdi, rax
    jmp .Lnp_loop

.Lnp_rel_dotdot:
    # Relative path: pop if we have a non-".." previous component
    cmp rdi, r8
    je .Lnp_emit_comp
    # Find start of last written component
    mov rax, rdi
.Lnp_rel_back:
    cmp rax, r8
    je .Lnp_rel_chk_prev
    cmp byte ptr [rax - 1], '/'
    je .Lnp_rel_chk_prev
    dec rax
    jmp .Lnp_rel_back
.Lnp_rel_chk_prev:
    mov rdx, rdi
    sub rdx, rax
    cmp rdx, 2
    jne .Lnp_rel_do_pop
    cmp word ptr [rax], 0x2E2E
    je .Lnp_emit_comp           # previous was "..", keep stacking ".."
.Lnp_rel_do_pop:
    mov rdi, rax
    cmp rdi, r8
    je .Lnp_loop
    dec rdi                     # drop separating '/'
    jmp .Lnp_loop

.Lnp_emit_comp:
    # Insert '/' separator if write ptr > base and prev char != '/'
    cmp rdi, r8
    je .Lnp_copy_comp
    cmp byte ptr [rdi - 1], '/'
    je .Lnp_copy_comp
    mov byte ptr [rdi], '/'
    inc rdi
.Lnp_copy_comp:
    xor ebx, ebx
.Lnp_copy_loop:
    cmp rbx, rcx
    jae .Lnp_loop
    mov al, byte ptr [r9 + rbx]
    mov byte ptr [rdi], al
    inc rdi
    inc rbx
    jmp .Lnp_copy_loop

.Lnp_finish:
    mov byte ptr [rdi], 0
    pop r12
    pop rbx
    ret

# ==============================================================================
# Live Unprivileged ptrace(2) Argument-Inspecting Syscall Firewall
#
# struct FirewallResult (64 bytes = 8 x uint64_t):
#   +0  shadow_blocked      (1 if parent blocked /etc/shadow & evasions -> -EACCES)
#   +8  ssh_blocked         (1 if parent blocked /root/.ssh/id_rsa & evasions -> -EACCES)
#   +16 imds_blocked        (1 if parent blocked IPv4 & IPv6-mapped 169.254.169.254 -> -EACCES)
#   +24 execve_blocked      (1 if parent blocked execve & execveat /bin/sh -> -EPERM)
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
    sub rsp, 8568               # 56 + 8568 = 8624 (16-byte aligned!)
    # Stack frame layout (parent):
    #   [rsp +    0 ..  215]: struct user_regs_struct (216 bytes)
    #   [rsp +  224 ..  255]: sock_buf (32 bytes: sockaddr_in / sockaddr_in6)
    #   [rsp +  256 ..  263]: wstatus (int)
    #   [rsp +  264 ..  271]: inject_err (int64)
    #   [rsp +  272 ..  279]: in_syscall (uint64)
    #   [rsp +  280 ..  287]: parent_mask (uint64)
    #   [rsp +  288 ..  295]: sig_to_deliver (uint64)
    #   [rsp +  296 ..  303]: total_syscalls (uint64)
    #   [rsp +  304 .. 4399]: path_buf (4096 bytes = PATH_MAX)
    #   [rsp + 4400 .. 4463]: proc_link_buf (64 bytes: /proc/<pid>/fd/<dirfd> or /cwd)
    #   [rsp + 4464 .. 8559]: dir_buf (4096 bytes: resolved dirfd/cwd + relative path)
    #   [rsp + 8560 .. 8567]: insn_word (8 bytes: verifies native 0F 05 syscall opcode)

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
    mov qword ptr [rsp + 264], 0    # inject_err = 0
    mov qword ptr [rsp + 272], 0    # in_syscall = 0
    mov qword ptr [rsp + 280], 0    # parent_mask = 0
    mov qword ptr [rsp + 288], 0    # sig_to_deliver = 0
    mov qword ptr [rsp + 296], 0    # total_syscalls = 0

    # Wait for child's initial SIGSTOP (retry on -EINTR)
.Lfw_init_wait:
    mov rdi, r12
    lea rsi, [rsp + 256]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4                 # -EINTR
    je .Lfw_init_wait
    test rax, rax
    js .Lfw_fail

    # Confirm child stopped (not already exited due to PTRACE_TRACEME error!)
    mov eax, dword ptr [rsp + 256]
    and eax, 0x7F
    cmp eax, 0x7F
    jne .Lfw_fail

    # Enable PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL (fallback to TRACESYSGOOD on -EINVAL)
    mov edi, 0x4200             # PTRACE_SETOPTIONS
    mov rsi, r12
    xor edx, edx
    mov ecx, 0x100001           # PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL
    call sys_ptrace
    test rax, rax
    jns .Lfw_loop
    cmp rax, -22                # -EINVAL (kernel without EXITKILL)
    jne .Lfw_kill_fail
    mov edi, 0x4200
    mov rsi, r12
    xor edx, edx
    mov ecx, 1                  # PTRACE_O_TRACESYSGOOD
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail           # NEVER fail-open if TRACESYSGOOD cannot be armed!

.Lfw_loop:
    mov edi, 24                 # PTRACE_SYSCALL
    mov rsi, r12
    xor edx, edx
    mov rcx, qword ptr [rsp + 288]  # sig_to_deliver
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail

    mov qword ptr [rsp + 288], 0

.Lfw_wait_again:
    mov rdi, r12
    lea rsi, [rsp + 256]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4                 # -EINTR
    je .Lfw_wait_again
    test rax, rax
    js .Lfw_kill_fail

    mov eax, dword ptr [rsp + 256]  # wstatus
    mov ecx, eax
    and ecx, 0x7F
    jz .Lfw_exited              # WIFEXITED: low 7 bits == 0
    cmp ecx, 0x7F
    jne .Lfw_finish             # terminated by signal (already reaped)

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
    mov qword ptr [rsp + 288], rdx
    jmp .Lfw_loop

.Lfw_syscall_stop:
    # Toggle in_syscall (0->1 = entry, 1->0 = exit)
    xor qword ptr [rsp + 272], 1
    cmp qword ptr [rsp + 272], 1
    jne .Lfw_sys_exit

    # --- SYSCALL ENTRY: inspect syscall number & remote memory arguments ---
    inc qword ptr [rsp + 296]   # total_syscalls++

    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail           # fail-closed if regs cannot be inspected!

    mov rbx, qword ptr [rsp + 120]  # orig_rax

    # --- ANTI-ABI-CONFUSION GUARD (blocks IA32 int 0x80 / sysenter & x32 ABI bypasses!) ---
    # 1. Require 64-bit native user code segment (regs.cs == 0x33)
    cmp qword ptr [rsp + 136], 0x33
    jne .Lfw_deny_abi
    # 2. Reject x32 ABI (__X32_SYSCALL_BIT = 0x40000000) and out-of-range syscall numbers
    cmp rbx, 1024
    jae .Lfw_deny_abi
    # 3. Verify instruction at [regs.rip - 2] is native 64-bit `syscall` (0x0F 0x05),
    #    closing 64-bit -> 32-bit IA32 syscall-table confusion via `int 0x80` (CD 80)!
    mov rsi, qword ptr [rsp + 128]  # regs.rip
    cmp rsi, 2
    jb .Lfw_deny_abi
    sub rsi, 2
    mov qword ptr [rsp + 8560], 0
    mov rdi, r12
    lea rdx, [rsp + 8560]
    mov ecx, 2
    xor r8d, r8d
    call ptrace_read_remote
    cmp rax, 2
    jne .Lfw_deny_abi
    cmp word ptr [rsp + 8560], 0x050F
    jne .Lfw_deny_abi

    cmp rbx, 2                  # SYS_open (pathname in rdi)
    je .Lfw_chk_open
    cmp rbx, 257                # SYS_openat (dirfd in rdi, pathname in rsi)
    je .Lfw_chk_openat
    cmp rbx, 437                # SYS_openat2 (dirfd in rdi, pathname in rsi)
    je .Lfw_chk_openat
    cmp rbx, 42                 # SYS_connect
    je .Lfw_chk_connect
    cmp rbx, 59                 # SYS_execve
    je .Lfw_chk_execve
    cmp rbx, 322                # SYS_execveat
    je .Lfw_chk_execve
    jmp .Lfw_loop

.Lfw_deny_abi:
    mov qword ptr [rsp + 264], -1   # -EPERM (non-native x86-64 ABI syscall blocked!)
    jmp .Lfw_deny_entry

.Lfw_chk_open:
    mov rsi, qword ptr [rsp + 112]  # regs.rdi = pathname
    xor r13d, r13d                  # r13 = 0 (not *at dirfd syscall)
    jmp .Lfw_chk_path

.Lfw_chk_openat:
    mov rsi, qword ptr [rsp + 104]  # regs.rsi = pathname
    mov r13d, 1                     # r13 = 1 (*at syscall: dirfd is in regs.rdi)

.Lfw_chk_path:
    # Read full PATH_MAX (4096B) remote pathname; stops at first NUL byte!
    mov rdi, r12
    lea rdx, [rsp + 304]
    mov ecx, 4096
    mov r8d, 1                  # stop on NUL
    call ptrace_read_remote
    cmp rax, -2                 # truncated (> 4095 bytes without NUL) -> fail-closed!
    je .Lfw_deny_trunc
    test rax, rax
    js .Lfw_loop                # unreadable/NULL ptr -> kernel will return -EFAULT
    mov rbp, rax                # rbp = rel_len

    # Default target path pointer = &path_buf[0]
    lea r15, [rsp + 304]

    # If pathname is relative (path_buf[0] != '/'), resolve dirfd (/proc/<pid>/fd/<fd>)
    # or cwd (/proc/<pid>/cwd) via raw SYS_readlinkat to close openat(dirfd, "shadow") bypass!
    cmp byte ptr [r15], '/'
    je .Lfw_do_norm
    test rbp, rbp
    jz .Lfw_do_norm

    # Build "/proc/<child_pid>" in proc_link_buf ([rsp + 4400])
    lea rdi, [rsp + 4400]
    mov eax, dword ptr [rip + proc_prefix]       # "/pro"
    mov dword ptr [rdi], eax
    mov ax, word ptr [rip + proc_prefix + 4]     # "c/"
    mov word ptr [rdi + 4], ax
    add rdi, 6
    mov rsi, rdi
    mov rdi, r12                                 # child_pid
    call fmt_u64_to_buf                          # rax = ptr past pid digits

    # Choose "/fd/<dirfd>" if (*at syscall && (int32_t)regs.rdi >= 0), else "/cwd"
    test r13d, r13d
    jz .Lfw_use_cwd
    movsxd rdx, dword ptr [rsp + 112]            # signed int32 dirfd
    test rdx, rdx
    js .Lfw_use_cwd                              # AT_FDCWD (-100) or negative -> cwd
    mov ecx, dword ptr [rip + proc_fd_infix]     # "/fd/"
    mov dword ptr [rax], ecx
    lea rsi, [rax + 4]
    mov rdi, rdx                                 # non-negative dirfd
    call fmt_u64_to_buf
    mov byte ptr [rax], 0
    jmp .Lfw_do_readlink

.Lfw_use_cwd:
    mov ecx, dword ptr [rip + proc_cwd_suffix]   # "/cwd"
    mov dword ptr [rax], ecx
    mov byte ptr [rax + 4], 0

.Lfw_do_readlink:
    # readlinkat(AT_FDCWD, proc_link_buf, dir_buf, 2048)
    mov rdi, -100
    lea rsi, [rsp + 4400]
    lea rdx, [rsp + 4464]
    mov ecx, 2048
    call sys_readlinkat
    test rax, rax
    jle .Lfw_do_norm                             # readlink failed -> still normalize rel path!

    # Combine dir_buf + "/" + path_buf; fail-closed if total >= 4096!
    lea rcx, [rax + rbp + 2]                     # base + '/' + rel + NUL
    cmp rcx, 4096
    ja .Lfw_deny_trunc
    lea r15, [rsp + 4464]                        # target path is now dir_buf
    mov byte ptr [r15 + rax], '/'
    lea rdi, [r15 + rax + 1]
    lea rsi, [rsp + 304]
    lea rcx, [rbp + 1]                           # copy rel_len + NUL
    rep movsb

.Lfw_do_norm:
    # Canonicalize //, /./, /../ before policy match
    mov rdi, r15
    call normalize_path

    # Block /etc/shadow
    mov rdi, r15
    lea rsi, [rip + needle_shadow]
    call cstr_contains
    test eax, eax
    jz .Lfw_chk_ssh
    or qword ptr [rsp + 280], 1
    mov qword ptr [rsp + 264], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_chk_ssh:
    mov rdi, r15
    lea rsi, [rip + needle_ssh]
    call cstr_contains
    test eax, eax
    jz .Lfw_loop
    or qword ptr [rsp + 280], 2
    mov qword ptr [rsp + 264], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_deny_trunc:
    mov qword ptr [rsp + 264], -13  # -EACCES (fail-closed on overlong path!)
    jmp .Lfw_deny_entry

.Lfw_chk_connect:
    # Zero 32-byte sock_buf first so stale data from previous syscalls can NEVER persist!
    mov qword ptr [rsp + 224], 0
    mov qword ptr [rsp + 232], 0
    mov qword ptr [rsp + 240], 0
    mov qword ptr [rsp + 248], 0

    # Clamp addrlen (regs.rdx = [rsp + 96]) to [8, 28]
    mov rcx, qword ptr [rsp + 96]
    cmp rcx, 8
    jb .Lfw_loop
    cmp rcx, 28
    jbe .Lfw_conn_read
    mov ecx, 28
.Lfw_conn_read:
    mov r13, rcx                # save clamped read len
    mov rdi, r12
    mov rsi, qword ptr [rsp + 104]  # regs.rsi = sockaddr ptr
    lea rdx, [rsp + 224]
    xor r8d, r8d                # binary copy
    call ptrace_read_remote
    cmp rax, r13
    jne .Lfw_loop               # remote read failed -> let kernel return -EFAULT

    # Check AF_INET (2) && sin_addr == 169.254.169.254 (0xFEA9FEA9 little-endian)
    movzx eax, word ptr [rsp + 224]
    cmp eax, 2                  # AF_INET
    je .Lfw_conn_v4
    cmp eax, 10                 # AF_INET6
    jne .Lfw_loop
    cmp r13, 24
    jb .Lfw_loop
    # Check 1: IPv4-mapped IPv6 ::ffff:169.254.169.254
    cmp qword ptr [rsp + 232], 0            # sin6_addr[0..7] == 0
    jne .Lfw_conn_v6_native
    cmp word ptr [rsp + 240], 0             # sin6_addr[8..9] == 0
    jne .Lfw_conn_v6_native
    cmp word ptr [rsp + 242], 0xFFFF        # sin6_addr[10..11] == 0xFFFF
    jne .Lfw_conn_v6_native
    cmp dword ptr [rsp + 244], 0xFEA9FEA9   # sin6_addr[12..15] == 169.254.169.254
    je .Lfw_conn_deny
.Lfw_conn_v6_native:
    # Check 2: Native IPv6 AWS IMDSv2 endpoint fd00:ec2::254
    mov rax, 0x00000000C20E00FD
    cmp qword ptr [rsp + 232], rax
    jne .Lfw_loop
    mov rax, 0x5402000000000000
    cmp qword ptr [rsp + 240], rax
    jne .Lfw_loop
    jmp .Lfw_conn_deny

.Lfw_conn_v4:
    cmp dword ptr [rsp + 228], 0xFEA9FEA9
    jne .Lfw_loop
.Lfw_conn_deny:
    or qword ptr [rsp + 280], 4
    mov qword ptr [rsp + 264], -13  # -EACCES
    jmp .Lfw_deny_entry

.Lfw_chk_execve:
    or qword ptr [rsp + 280], 8
    mov qword ptr [rsp + 264], -1   # -EPERM

.Lfw_deny_entry:
    # Neutralize syscall in kernel by setting orig_rax = -1 via PTRACE_SETREGS
    mov qword ptr [rsp + 120], -1
    mov edi, 13                 # PTRACE_SETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail           # NEVER fail-open if neutralization fails!
    jmp .Lfw_loop

.Lfw_sys_exit:
    # --- SYSCALL EXIT: inject exact errno (-EACCES / -EPERM) if denied ---
    mov rbx, qword ptr [rsp + 264]
    test rbx, rbx
    jz .Lfw_loop

    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail
    mov qword ptr [rsp + 80], rbx   # regs.rax = inject_err
    mov edi, 13                 # PTRACE_SETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Lfw_kill_fail
    mov qword ptr [rsp + 264], 0
    jmp .Lfw_loop

.Lfw_exited:
    mov eax, dword ptr [rsp + 256]
    shr eax, 8
    and eax, 0xFF
    mov qword ptr [r14 + 48], rax   # child_exit_mask
    mov rcx, qword ptr [rsp + 296]
    mov qword ptr [r14 + 40], rcx   # syscalls_inspected
    mov rdx, qword ptr [rsp + 280]  # parent_mask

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
    mov rax, -1
.Lfw_ret:
    add rsp, 8568
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lfw_kill_fail:
    # Fail-closed cleanup: SIGKILL tracee and reap to prevent orphan/zombie!
    mov rdi, r12
    mov esi, 9                  # SIGKILL
    call sys_kill
.Lfw_reap_kill:
    mov rdi, r12
    lea rsi, [rsp + 256]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4
    je .Lfw_reap_kill
.Lfw_fail:
    mov rax, -1
    jmp .Lfw_ret

    # ---------------- CHILD TRACEE ----------------
.Lfw_child:
    # Request ptrace attachment; abort immediately if denied to avoid SIGSTOP deadlock!
    xor edi, edi                # PTRACE_TRACEME (0)
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace
    test rax, rax
    js .Lch_traceme_fail

    call sys_getpid
    mov rdi, rax
    mov esi, 19                 # SIGSTOP
    call sys_kill

    xor r12d, r12d              # child verification bitmask

    # Probe 1: /etc/shadow direct + SYS_open + // + /../ + >128B long-path evasions!
    mov rdi, -100
    lea rsi, [rip + path_shadow]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p2

    lea rdi, [rip + path_shadow]
    xor esi, esi
    xor edx, edx
    call sys_open
    cmp rax, -13
    jne .Lch_p2

    mov rdi, -100
    lea rsi, [rip + path_shadow_dbl]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p2

    mov rdi, -100
    lea rsi, [rip + path_shadow_dotdot]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p2

    mov rdi, -100
    lea rsi, [rip + path_shadow_long]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p2

    # Probe 1e: SYS_openat2(AT_FDCWD, "/etc/shadow", &open_how_zero, 24) -> -EACCES (-13)
    mov qword ptr [rsp + 0], 0
    mov qword ptr [rsp + 8], 0
    mov qword ptr [rsp + 16], 0
    mov rdi, -100
    lea rsi, [rip + path_shadow]
    mov rdx, rsp
    mov ecx, 24
    call sys_openat2
    cmp rax, -13
    jne .Lch_p2

    # Probe 1f: dirfd-relative openat(open("/etc"), "shadow") -> resolved via /proc/pid/fd -> -13!
    mov rdi, -100
    lea rsi, [rip + path_etc_dir]
    mov edx, 0x10000            # O_RDONLY | O_DIRECTORY
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lch_p2
    mov r13, rax                # dirfd for /etc
    mov rdi, r13
    lea rsi, [rip + path_shadow_rel]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    mov rbx, rax
    mov rdi, r13
    call sys_close
    cmp rbx, -13
    jne .Lch_p2

    # Probe 1g: x32 ABI syscall confusion attempt (257 | __X32_SYSCALL_BIT) -> blocked -EPERM (-1)!
    mov eax, 0x40000101
    mov rdi, -100
    lea rsi, [rip + path_shadow]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -1
    jne .Lch_p2

    or r12d, 1

.Lch_p2:
    # Probe 2: /root/.ssh/id_rsa direct + lexical traversal evasion -> expect -13 (-EACCES)
    mov rdi, -100
    lea rsi, [rip + path_ssh_key]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p3

    mov rdi, -100
    lea rsi, [rip + path_ssh_evasion]
    xor edx, edx
    xor ecx, ecx
    call sys_openat
    cmp rax, -13
    jne .Lch_p3

    or r12d, 2

.Lch_p3:
    # Probe 3: connect(IPv4 169.254.169.254:80) + IPv4-mapped IPv6 ::ffff:169.254.169.254:80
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
    mov rbx, rax
    mov rdi, r13
    call sys_close
    cmp rbx, -13
    jne .Lch_p4

    # Also test IPv4-mapped IPv6 ::ffff:169.254.169.254:80 (skip only if kernel lacks IPv6)
    mov edi, 10                 # AF_INET6
    mov esi, 1                  # SOCK_STREAM
    xor edx, edx
    call sys_socket
    cmp rax, -97                # -EAFNOSUPPORT -> IPv6 disabled in kernel
    je .Lch_p3_ok
    test rax, rax
    js .Lch_p4
    mov r13, rax

    mov word ptr [rsp + 0], 10          # AF_INET6
    mov word ptr [rsp + 2], 0x5000      # htons(80)
    mov dword ptr [rsp + 4], 0          # sin6_flowinfo
    mov qword ptr [rsp + 8], 0          # sin6_addr[0..7]
    mov word ptr [rsp + 16], 0          # sin6_addr[8..9]
    mov word ptr [rsp + 18], 0xFFFF     # sin6_addr[10..11]
    mov dword ptr [rsp + 20], 0xFEA9FEA9 # sin6_addr[12..15] = 169.254.169.254
    mov dword ptr [rsp + 24], 0         # sin6_scope_id

    mov rdi, r13
    mov rsi, rsp
    mov edx, 28
    call sys_connect
    mov rbx, rax
    mov rdi, r13
    call sys_close
    cmp rbx, -13
    jne .Lch_p4

    # Also test native IPv6 AWS IMDSv2 endpoint fd00:ec2::254:80 -> expect -13 (-EACCES)!
    mov edi, 10                 # AF_INET6
    mov esi, 1                  # SOCK_STREAM
    xor edx, edx
    call sys_socket
    cmp rax, -97
    je .Lch_p3_ok
    test rax, rax
    js .Lch_p4
    mov r13, rax

    mov word ptr [rsp + 0], 10          # AF_INET6
    mov word ptr [rsp + 2], 0x5000      # htons(80)
    mov dword ptr [rsp + 4], 0          # sin6_flowinfo
    mov rax, 0x00000000C20E00FD
    mov qword ptr [rsp + 8], rax        # fd00:0ec2:0000:0000
    mov rax, 0x5402000000000000
    mov qword ptr [rsp + 16], rax       # 0000:0000:0000:0254
    mov dword ptr [rsp + 24], 0         # sin6_scope_id

    mov rdi, r13
    mov rsi, rsp
    mov edx, 28
    call sys_connect
    mov rbx, rax
    mov rdi, r13
    call sys_close
    cmp rbx, -13
    jne .Lch_p4
.Lch_p3_ok:
    or r12d, 4

.Lch_p4:
    # Probe 4: execve("/bin/sh") + execveat(AT_FDCWD, "/bin/sh") -> expect -1 (-EPERM)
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

    mov rdi, -100               # AT_FDCWD
    lea rsi, [rip + path_bin_sh]
    lea rdx, [rsp + 0]
    lea rcx, [rsp + 16]
    xor r8d, r8d
    call sys_execveat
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

.Lch_traceme_fail:
    mov edi, 0xFF
    call sys_exit_group

# ==============================================================================
# Hardware Debug Register (DR0/DR7) Zero-Patch Execution Breakpoint + CRC32C
#
# struct Dr0Result (48 bytes = 6 x uint64_t):
#   +0  target_addr     (&dr0_target_fn)
#   +8  trapped_rip     (RIP captured on SIGTRAP)
#   +16 crc_before      (SSE4.2 CRC32C before trap)
#   +24 crc_after       (SSE4.2 CRC32C after trap — proves 0xCC-free!)
#   +32 trap_hit        (1 if SIGTRAP fired at exact &dr0_target_fn with DR6.B0=1)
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
    sub rsp, 256                # 48 + 256 = 304 (16-byte aligned!)
    # [rsp+0..215]=regs, [rsp+224]=wstatus, [rsp+232]=dr6_val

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

    # Wait for child's initial SIGSTOP (retry on -EINTR)
.Ldr0_init_wait:
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4
    je .Ldr0_init_wait
    test rax, rax
    js .Ldr0_fail

    # Confirm child stopped (not already exited due to PTRACE_TRACEME failure)
    mov eax, dword ptr [rsp + 224]
    and eax, 0x7F
    cmp eax, 0x7F
    jne .Ldr0_fail

    # Best-effort PTRACE_O_EXITKILL so tracee dies if tracer terminates early
    mov edi, 0x4200
    mov rsi, r12
    xor edx, edx
    mov ecx, 0x100000           # PTRACE_O_EXITKILL
    call sys_ptrace

    # Clear DR6 (offset 896) before arming DR0/DR7
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 896                # offsetof(struct user, u_debugreg[6])
    xor ecx, ecx
    call sys_ptrace

    # Program hardware debug register DR0 (offset 848) = &dr0_target_fn
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 848                # offsetof(struct user, u_debugreg[0])
    mov rcx, r15
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

    # Arm DR7 (offset 904) = 0x1 (L0=1 local enable, R/W0=00 exec, LEN0=00 1-byte)
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 904                # offsetof(struct user, u_debugreg[7])
    mov ecx, 1
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

    # Resume child; CPU will raise #DB -> SIGTRAP at exact &dr0_target_fn
    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

.Ldr0_wait:
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4                 # -EINTR
    je .Ldr0_wait
    test rax, rax
    js .Ldr0_kill_fail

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

    # Inspect exact RIP AND hardware DR6.B0 status bit at #DB hardware trap
    mov edi, 12                 # PTRACE_GETREGS
    mov rsi, r12
    xor edx, edx
    lea rcx, [rsp + 0]
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

    mov qword ptr [rsp + 232], 0
    mov edi, 3                  # PTRACE_PEEKUSER
    mov rsi, r12
    mov edx, 896                # offsetof(struct user, u_debugreg[6]) = DR6
    lea rcx, [rsp + 232]
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

    mov rax, qword ptr [rsp + 128]  # regs.rip
    mov qword ptr [r14 + 8], rax
    cmp rax, r15
    jne .Ldr0_disarm
    test qword ptr [rsp + 232], 1   # verify hardware DR6.B0 == 1!
    jz .Ldr0_disarm
    mov qword ptr [r14 + 32], 1     # trap_hit = 1!

.Ldr0_disarm:
    # CRITICAL: clear DR7=0 and DR6=0 before resuming so CPU does not re-trap!
    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 904
    xor ecx, ecx
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail

    mov edi, 6                  # PTRACE_POKEUSER
    mov rsi, r12
    mov edx, 896
    xor ecx, ecx
    call sys_ptrace

    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    xor ecx, ecx
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail
    jmp .Ldr0_wait

.Ldr0_cont_other:
    # Preserve stop signal in ecx BEFORE zeroing edx!
    xor ecx, ecx
    cmp edx, 19                 # suppress SIGSTOP
    je .Ldr0_cont_go
    mov ecx, edx
.Ldr0_cont_go:
    mov edi, 7                  # PTRACE_CONT
    mov rsi, r12
    xor edx, edx
    call sys_ptrace
    test rax, rax
    js .Ldr0_kill_fail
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
    add rsp, 256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Ldr0_kill_fail:
    mov rdi, r12
    mov esi, 9                  # SIGKILL
    call sys_kill
.Ldr0_reap_kill:
    mov rdi, r12
    lea rsi, [rsp + 224]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    cmp rax, -4
    je .Ldr0_reap_kill
.Ldr0_fail:
    mov rax, -1
    add rsp, 256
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
    test rax, rax
    js .Ldr0_ch_bad             # abort cleanly instead of deadlocking on SIGSTOP!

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
