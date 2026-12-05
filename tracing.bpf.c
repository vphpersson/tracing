//go:build ignore

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

struct nf_conn_tstamp {
	uint64_t start;
	uint64_t stop;
};

struct nf_conn_counter {
	s64 packets;
	s64 bytes;
};

struct nf_conn_acct {
	struct nf_conn_counter counter[2];
};

#define TASK_COMM_LEN 16
#define AF_INET 2
#define AF_INET6 10
#define EXE_NAME_LEN 256
#define CMDLINE_LEN 256

char __license[] SEC("license") = "Dual MIT/GPL";

// execve tracing

#define ARGLEN 32
#define ARGSIZE 1024
#define ARGS_SIZE (ARGLEN * ARGSIZE)

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} execve_events SEC(".maps");

struct execve_event {
    u64 timestamp_ns;
	// What execve returned: 0, or a negative errno such as -ENOENT for each
	// PATH entry an execvp-style lookup tried before the one that worked.
	s64 return_value;

    u32 user_id;
    u32 group_id;

    u32 process_id;
    u32 parent_process_id;
    // The calling thread: a process's lookups are only one lookup per thread.
    u32 thread_id;
    // 0 for execve, 1 for execveat.
    u32 syscall_variant;
    // 1 when the path could not be read from the caller's memory on entry,
    // which is what a string in a page the caller has not touched since fork
    // looks like (a library's constant). An exec that works reports the
    // kernel's copy of the path in any case.
    u32 filename_unreadable;
    // 1 when an argument could not be read on entry; an exec that works then
    // reports the arguments the kernel placed in the new program.
    u32 args_unreadable;
    // How many bytes of args are used.
    u32 args_size;
    // 1 when args are the kernel's: the new program's argument block.
    u32 args_from_kernel;
    // 1 when an interpreter handler (#! scripts, binfmt_misc) rewrote the
    // arguments: the kernel's block then starts with the interpreter, and
    // the path follows it in place of argv[0].
    u32 argv_rewritten;
    u32 pad;

    u8 process_title[TASK_COMM_LEN];
    u8 parent_executable_name[EXE_NAME_LEN];
    u8 parent_command_line[CMDLINE_LEN];
    // The name of the new program's file, for an exec that worked: all there
    // is of what an exec by descriptor alone ran.
    u8 exe_name[EXE_NAME_LEN];

	// What was run: the caller's string, or, for an exec that worked, the
	// kernel's copy (see sched_process_exec). A NUL ends it; what follows the
	// NUL is not part of it.
	u8  filename[ARGSIZE];
	// The arguments, each followed by a NUL, in args_size bytes. Last, so that
	// only the bytes in use are submitted.
	u8  args[ARGS_SIZE];
};
struct execve_event *unused2 __attribute__((unused));

static struct execve_event zero_execve_event SEC(".rodata") = {};

// An execve call between entry and exit, by calling task. The arguments can
// only be read on entry and the result only on exit, so the event waits here.
// The task is the same at both ends even when a non-leader thread's exec takes
// over the leader's process ID. LRU so an entry whose exit was never seen is
// evicted rather than kept. The lists are per CPU: with one common list, a CPU
// that ran out of free entries evicted live ones staged on other CPUs before
// taking their free entries, losing execs in flight. Per CPU, an entry only
// competes with the execs staged on its own CPU (1024 / CPUs of them). Each
// entry is ~34 KB, preallocated.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, struct execve_event);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
} pending_execve_events SEC(".maps");

// execve events lost, per CPU, by where: the call could not be staged (no
// entry in pending_execve_events); an exec that worked had no staged entry by
// its exit (evicted); the ring buffer was full; or a failed call had no staged
// entry, which is what a call refused before the entry tracepoint looks like (a
// seccomp filter returning an errno).
#define EXECVE_DROP_STAGE 0
#define EXECVE_DROP_EVICTED 1
#define EXECVE_DROP_RINGBUF 2
#define EXECVE_DROP_UNSTAGED_FAILURE 3

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, u64);
    __uint(max_entries, 4);
} execve_drops SEC(".maps");

static __always_inline void count_execve_drop(u32 where) {
    u64 *count = bpf_map_lookup_elem(&execve_drops, &where);
    if (count) {
        (*count)++;
    }
}

struct exec_info {
	u16 common_type;
	u8 common_flags;
	u8 common_preempt_count;
	s32 common_pid;

	s32 syscall_nr;
	u32 pad;
	const u8 *filename;
	const u8 *const *argv;
	const u8 *const *envp;
};

// The arguments of execveat, as its entry tracepoint reports them (each one 8
// bytes wide).
struct exec_at_info {
	u16 common_type;
	u8 common_flags;
	u8 common_preempt_count;
	s32 common_pid;

	s32 syscall_nr;
	u32 pad;
	s64 fd;
	const u8 *filename;
	const u8 *const *argv;
	const u8 *const *envp;
	s64 flags;
};

struct exec_exit_info {
	u16 common_type;
	u8 common_flags;
	u8 common_preempt_count;
	s32 common_pid;

	s32 syscall_nr;
	u32 pad;
	s64 ret;
};

// stage_exec keeps the event of an execve or execveat call until its exit.
static __always_inline s32 stage_exec(const u8 *filename, const u8 *const *argv, u32 syscall_variant) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    u64 task_key = (u64) bpf_get_current_task();
    if (bpf_map_update_elem(&pending_execve_events, &task_key, &zero_execve_event, BPF_ANY)) {
        count_execve_drop(EXECVE_DROP_STAGE);
        return 1;
    }

    struct execve_event *event = bpf_map_lookup_elem(&pending_execve_events, &task_key);
    if (!event) {
        count_execve_drop(EXECVE_DROP_STAGE);
        return 1;
    }

    event->timestamp_ns = timestamp_ns;
    event->syscall_variant = syscall_variant;

    u64 uid_gid = bpf_get_current_uid_gid();
    event->user_id = (u32) uid_gid;
    event->group_id = uid_gid >> 32;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    event->process_id = pid_tgid >> 32;
    event->thread_id = (u32) pid_tgid;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event->parent_process_id = BPF_CORE_READ(task, real_parent, pid);
    bpf_get_current_comm(&event->process_title, TASK_COMM_LEN);

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    struct mm_struct *parent_mm = BPF_CORE_READ(parent, mm);
    if (parent_mm) {
        const u8 *parent_exe = BPF_CORE_READ(parent_mm, exe_file, f_path.dentry, d_name.name);
        bpf_probe_read_kernel_str(&event->parent_executable_name, sizeof(event->parent_executable_name), parent_exe);

        unsigned long parent_arg_start = BPF_CORE_READ(parent_mm, arg_start);
        unsigned long parent_arg_end = BPF_CORE_READ(parent_mm, arg_end);
        unsigned long parent_arg_len = parent_arg_end - parent_arg_start;
        if (parent_arg_len > sizeof(event->parent_command_line)) {
            parent_arg_len = sizeof(event->parent_command_line);
        }
        parent_arg_len &= (sizeof(event->parent_command_line) - 1);
        bpf_probe_read_user(&event->parent_command_line, parent_arg_len, (void *)parent_arg_start);
    }

    // Write the filename in addition to argv[0] because the filename contains the full path to the file which could
    // be more useful in some situations. A path that cannot be read is no reason to lose the call: the read cannot
    // fault in a page, so a string the caller has not touched since fork (a library's constant, as pam_unix's path
    // to unix_chkpwd) reads as unreadable, and a caller could place one there on purpose. An exec that works
    // reports the kernel's copy instead (sched_process_exec).
    if (bpf_probe_read_user_str(&event->filename, sizeof(event->filename), filename) < 0) {
        event->filename_unreadable = 1;
    }

    // The arguments, packed one after another, each with its NUL. At most ARGLEN of them, each cut at ARGSIZE.
    u32 offset = 0;
    for (u32 i = 0; i < ARGLEN; i++) {
        const u8 *argp = NULL;
        if (bpf_probe_read_user(&argp, sizeof(argp), &argv[i])) {
            event->args_unreadable = 1;
            break;
        }
        if (!argp) {
            break;
        }

        if (offset > ARGS_SIZE - ARGSIZE) {
            break;
        }
        s64 length = bpf_probe_read_user_str(&event->args[offset], ARGSIZE, argp);
        if (length <= 0) {
            event->args_unreadable = 1;
            break;
        }
        offset += (u32) length;
    }
    event->args_size = offset;

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
s32 enter_execve(struct exec_info *execve_ctx) {
    return stage_exec(execve_ctx->filename, execve_ctx->argv, 0);
}

// execveat runs a file by descriptor as well as by path: fexecve, and with it
// the runtimes that re-execute themselves from a sealed memfd (crun, runc) and
// programs run without ever being written to disk.
SEC("tracepoint/syscalls/sys_enter_execveat")
s32 enter_execveat(struct exec_at_info *execveat_ctx) {
    return stage_exec(execveat_ctx->filename, execveat_ctx->argv, 1);
}

// Once an exec has succeeded, in the task that made it, with the new program in
// place and before the call returns, the event takes the kernel's copies of
// what was run. The path is bprm->filename: the caller's string, which no
// other thread of the caller can change any more, readable whatever the
// caller's memory looked like on entry. Relative to a directory descriptor
// it is the kernel's form of it, /dev/fd/<fd>/<path>, and an exec by
// descriptor alone is /dev/fd/<fd>, for which the exit hook records the name
// of the file. The arguments, when one could not be read on entry, are the
// block the kernel placed on the new program's stack, whose pages are
// present since the kernel just wrote them; an interpreter handler has
// rewritten them when bprm->interp is no longer bprm->filename.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sched_process_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm) {
    u64 task_key = (u64) bpf_get_current_task();

    struct execve_event *event = bpf_map_lookup_elem(&pending_execve_events, &task_key);
    if (!event) {
        return 0;
    }

    const char *filename = BPF_CORE_READ(bprm, filename);
    const char *interp = BPF_CORE_READ(bprm, interp);
    bpf_probe_read_kernel_str(&event->filename, sizeof(event->filename), filename);
    event->filename_unreadable = 0;

    if (event->args_unreadable) {
        unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
        u64 size = arg_end > arg_start ? arg_end - arg_start : 0;
        if (size > ARGS_SIZE) {
            size = ARGS_SIZE;
        }
        // A read that fails zeroes what it was to fill, so the arguments read on entry are gone either way.
        event->args_size = 0;
        if (size > 0 && bpf_probe_read_user(&event->args, size, (void *) arg_start) == 0) {
            event->args_size = size;
            event->args_from_kernel = 1;
            event->argv_rewritten = interp != filename;
        }
    }

    return 0;
}

// The event of the call, now with its result. After a successful exec this runs
// in the new program, in the same task. It is attached to the exit of both
// calls, and a successful execveat exits through sys_exit_execve. The name of
// the new program's file is recorded for an exec that worked, since an exec by
// descriptor alone has no path of its own. Only the arguments in use are
// submitted.
SEC("tracepoint/syscalls/sys_exit_execve")
s32 exit_execve(struct exec_exit_info *exit_ctx) {
    u64 task_key = (u64) bpf_get_current_task();

    struct execve_event *event = bpf_map_lookup_elem(&pending_execve_events, &task_key);
    if (!event) {
        count_execve_drop(exit_ctx->ret == 0 ? EXECVE_DROP_EVICTED : EXECVE_DROP_UNSTAGED_FAILURE);
        return 0;
    }

    event->return_value = exit_ctx->ret;
    if (exit_ctx->ret == 0) {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        const u8 *exe = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
        bpf_probe_read_kernel_str(&event->exe_name, sizeof(event->exe_name), exe);
    }

    u32 args_size = event->args_size;
    if (args_size > ARGS_SIZE) {
        args_size = ARGS_SIZE;
    }
    if (bpf_ringbuf_output(&execve_events, event, offsetof(struct execve_event, args) + args_size, 0)) {
        count_execve_drop(EXECVE_DROP_RINGBUF);
    }
    bpf_map_delete_elem(&pending_execve_events, &task_key);

    return 0;
}

// connect tracing


struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} connect_events SEC(".maps");

// Per-socket connect start info, populated in tcp_connect and consumed in
// tcp_rcv_state_process to compute three-way-handshake latency. Keyed by the
// address of the struct sock (cast to u64). LRU so stale entries from failed
// connects are automatically evicted.
struct connect_start_info {
    u64 timestamp_ns;
    u32 user_id;
    u32 group_id;
    u32 process_id;
    u32 parent_process_id;
    u8 process_title[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, struct connect_start_info);
    __uint(max_entries, 10240);
} connect_start_infos SEC(".maps");

struct connect_event {
    u64 timestamp_ns;

    u32 user_id;
    u32 group_id;

    u32 process_id;
    u32 parent_process_id;
    u8 process_title[TASK_COMM_LEN];

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    u8 transport_protocol;

    u8 executable_name[EXE_NAME_LEN];
    u8 command_line[CMDLINE_LEN];

    u8 parent_executable_name[EXE_NAME_LEN];
    u8 parent_command_line[CMDLINE_LEN];
};
struct connect_event *unused __attribute__((unused));

static struct connect_event zero_connect_event SEC(".rodata") = {};

SEC("fentry/tcp_connect")
int BPF_PROG(tcp_connect, struct sock *sk) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct connect_event *event;
    event = bpf_ringbuf_reserve(&connect_events, sizeof(struct connect_event), 0);
    if (!event) {
        return 0;
    }

    s32 zero_ret = bpf_probe_read_kernel(event, sizeof(*event), &zero_connect_event);
    if (zero_ret) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    event->timestamp_ns = timestamp_ns;

    u64 uid_gid = bpf_get_current_uid_gid();
	event->user_id = (u32) uid_gid;
    event->group_id = uid_gid >> 32;

    event->process_id = bpf_get_current_pid_tgid() >> 32;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event->parent_process_id = BPF_CORE_READ(task, real_parent, pid);
	bpf_get_current_comm(&event->process_title, TASK_COMM_LEN);

    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (mm) {
        const u8 *exe_name = BPF_CORE_READ(mm, exe_file, f_path.dentry, d_name.name);
        bpf_probe_read_kernel_str(&event->executable_name, sizeof(event->executable_name), exe_name);

        unsigned long arg_start = BPF_CORE_READ(mm, arg_start);
        unsigned long arg_end = BPF_CORE_READ(mm, arg_end);
        unsigned long arg_len = arg_end - arg_start;
        if (arg_len > sizeof(event->command_line)) {
            arg_len = sizeof(event->command_line);
        }
        arg_len &= (sizeof(event->command_line) - 1);
        bpf_probe_read_user(&event->command_line, arg_len, (void *)arg_start);
    }

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    struct mm_struct *parent_mm = BPF_CORE_READ(parent, mm);
    if (parent_mm) {
        const u8 *parent_exe = BPF_CORE_READ(parent_mm, exe_file, f_path.dentry, d_name.name);
        bpf_probe_read_kernel_str(&event->parent_executable_name, sizeof(event->parent_executable_name), parent_exe);

        unsigned long parent_arg_start = BPF_CORE_READ(parent_mm, arg_start);
        unsigned long parent_arg_end = BPF_CORE_READ(parent_mm, arg_end);
        unsigned long parent_arg_len = parent_arg_end - parent_arg_start;
        if (parent_arg_len > sizeof(event->parent_command_line)) {
            parent_arg_len = sizeof(event->parent_command_line);
        }
        parent_arg_len &= (sizeof(event->parent_command_line) - 1);
        bpf_probe_read_user(&event->parent_command_line, parent_arg_len, (void *)parent_arg_start);
    }

    if (sk->__sk_common.skc_family == AF_INET) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_daddr);
    } else if (sk->__sk_common.skc_family == AF_INET6) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }

	event->source_port = sk->__sk_common.skc_num;
	event->destination_port = bpf_ntohs(sk->__sk_common.skc_dport);

    event->address_family = sk->__sk_common.skc_family;
    bpf_probe_read_kernel(&event->transport_protocol, sizeof(event->transport_protocol), &sk->sk_protocol);

    // Record connect-start info for latency measurement at tcp_rcv_state_process.
    // Only track TCP sockets; tcp_rcv_state_process is TCP-only but this avoids
    // polluting the map with UDP/other sockets that also traverse tcp_connect
    // would not (tcp_connect itself is TCP-only, so this is effectively a no-op
    // guard but kept for clarity).
    u64 sk_key = (u64)sk;
    struct connect_start_info start_info = {};
    start_info.timestamp_ns = timestamp_ns;
    start_info.user_id = event->user_id;
    start_info.group_id = event->group_id;
    start_info.process_id = event->process_id;
    start_info.parent_process_id = event->parent_process_id;
    __builtin_memcpy(&start_info.process_title, &event->process_title, TASK_COMM_LEN);
    bpf_map_update_elem(&connect_start_infos, &sk_key, &start_info, BPF_ANY);

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// TCP connect latency
//
// tcp_finish_connect runs from tcp_rcv_synsent_state_process after a valid
// SYN-ACK has been accepted, immediately before the socket is promoted to
// TCP_ESTABLISHED. It only runs on successful handshake completion: SYN
// timeouts never reach it (timer path), nor do refused connects (RST handling
// bypasses tcp_finish_connect). Failed connects still show up separately via
// the SYN_SENT -> CLOSE transition in the inet_sock_set_state handler above.
// The LRU hash evicts stale start-info entries for any connect that doesn't
// finish.

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} connect_latency_events SEC(".maps");

struct connect_latency_event {
    u64 timestamp_ns;
    u64 duration_ns;

    u32 user_id;
    u32 group_id;

    u32 process_id;
    u32 parent_process_id;
    u8 process_title[TASK_COMM_LEN];

    unsigned __int128 source_address;
    unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
};
struct connect_latency_event *unused_connect_latency_event __attribute__((unused));

SEC("fentry/tcp_finish_connect")
int BPF_PROG(tcp_finish_connect, struct sock *sk) {
    if (!sk)
        return 0;

    u64 sk_key = (u64)sk;
    struct connect_start_info *info = bpf_map_lookup_elem(&connect_start_infos, &sk_key);
    if (!info)
        return 0;

    u64 now = bpf_ktime_get_boot_ns();

    struct connect_latency_event *event;
    event = bpf_ringbuf_reserve(&connect_latency_events, sizeof(*event), 0);
    if (!event) {
        bpf_map_delete_elem(&connect_start_infos, &sk_key);
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = now;
    event->duration_ns = now - info->timestamp_ns;
    event->user_id = info->user_id;
    event->group_id = info->group_id;
    event->process_id = info->process_id;
    event->parent_process_id = info->parent_process_id;
    __builtin_memcpy(&event->process_title, &info->process_title, TASK_COMM_LEN);

    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    event->address_family = family;

    if (family == AF_INET) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_daddr);
    } else if (family == AF_INET6) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }

    event->source_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    event->destination_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    bpf_ringbuf_submit(event, 0);
    bpf_map_delete_elem(&connect_start_infos, &sk_key);

    return 0;
}

// TCP error: connection terminated with an error (timeout / tcp_abort / ...).
//
// tcp_done_with_error is the kernel helper (introduced mid-6.x, replacing the
// older static tcp_write_err) that is called from every TCP error-termination
// path: retransmission timeout, user-triggered abort, etc. It sets sk->sk_err
// and calls tcp_done. err is typically ETIMEDOUT for RTO expiry and
// EPIPE/ECONNRESET for others. Fires in softirq or process context depending
// on the path, so process-context helpers can't be trusted.

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} tcp_error_events SEC(".maps");

struct tcp_error_event {
    u64 timestamp_ns;

    unsigned __int128 source_address;
    unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u16 state;
    __s32 err;
};
struct tcp_error_event *unused_tcp_error_event __attribute__((unused));

SEC("fentry/tcp_done_with_error")
int BPF_PROG(tcp_done_with_error, struct sock *sk, int err) {
    if (!sk)
        return 0;

    struct tcp_error_event *event;
    event = bpf_ringbuf_reserve(&tcp_error_events, sizeof(*event), 0);
    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = bpf_ktime_get_boot_ns();
    event->err = err;

    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    event->address_family = family;
    event->state = BPF_CORE_READ(sk, __sk_common.skc_state);

    if (family == AF_INET) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_daddr);
    } else if (family == AF_INET6) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }

    event->source_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    event->destination_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// TCP RST received. tcp_reset runs when a RST is delivered to an existing
// socket. sk_err is set to ECONNRESET or ECONNREFUSED depending on state
// (ECONNREFUSED during handshake, ECONNRESET afterwards). We capture state at
// fentry so the caller can tell which of those happened.

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} tcp_reset_events SEC(".maps");

struct tcp_reset_event {
    u64 timestamp_ns;

    unsigned __int128 source_address;
    unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u16 state;
};
struct tcp_reset_event *unused_tcp_reset_event __attribute__((unused));

SEC("fentry/tcp_reset")
int BPF_PROG(tcp_reset, struct sock *sk, struct sk_buff *skb) {
    if (!sk)
        return 0;

    struct tcp_reset_event *event;
    event = bpf_ringbuf_reserve(&tcp_reset_events, sizeof(*event), 0);
    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = bpf_ktime_get_boot_ns();

    u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    event->address_family = family;
    event->state = BPF_CORE_READ(sk, __sk_common.skc_state);

    if (family == AF_INET) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_daddr);
    } else if (family == AF_INET6) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
    }

    event->source_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    event->destination_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// ICMP errors delivered to TCP. tcp_v{4,6}_err are the entry points used by
// the ICMP layer to notify TCP of destination/host/port unreachable, fragmentation
// needed, etc. The skb passed in is the ICMP packet with skb->data already
// advanced to the encapsulated (inner) IP header of the packet that triggered
// the ICMP. We parse that inner packet to extract the 5-tuple of the affected
// flow. The socket hasn't been looked up yet at fentry, which is fine — we
// care about which flow errored, not which struct sock holds it.

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} tcp_icmp_error_events SEC(".maps");

struct tcp_icmp_error_event {
    u64 timestamp_ns;

    unsigned __int128 source_address;
    unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u8 icmp_type;
    __u8 icmp_code;
    __u32 info;
};
struct tcp_icmp_error_event *unused_tcp_icmp_error_event __attribute__((unused));

SEC("fentry/tcp_v4_err")
int BPF_PROG(tcp_v4_err, struct sk_buff *skb, u32 info) {
    if (!skb)
        return 0;

    struct tcp_icmp_error_event *event;
    event = bpf_ringbuf_reserve(&tcp_icmp_error_events, sizeof(*event), 0);
    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = bpf_ktime_get_boot_ns();
    event->address_family = AF_INET;
    event->info = info;

    unsigned char *data = BPF_CORE_READ(skb, data);

    // Inner IPv4 header at skb->data (the packet that triggered the ICMP).
    struct iphdr iph;
    if (data && bpf_probe_read_kernel(&iph, sizeof(iph), data) == 0) {
        __builtin_memcpy(&event->source_address, &iph.saddr, sizeof(iph.saddr));
        __builtin_memcpy(&event->destination_address, &iph.daddr, sizeof(iph.daddr));

        u32 ihl = (u32)iph.ihl * 4;
        if (ihl >= sizeof(struct iphdr) && ihl <= 60) {
            struct tcphdr tcph;
            if (bpf_probe_read_kernel(&tcph, sizeof(tcph), data + ihl) == 0) {
                event->source_port = bpf_ntohs(tcph.source);
                event->destination_port = bpf_ntohs(tcph.dest);
            }
        }
    }

    // Outer ICMP header remains accessible via skb->head + skb->transport_header.
    unsigned char *head = BPF_CORE_READ(skb, head);
    __u16 transport_header = BPF_CORE_READ(skb, transport_header);
    if (head && transport_header != (__u16)~0U) {
        struct icmphdr icmph;
        if (bpf_probe_read_kernel(&icmph, sizeof(icmph), head + transport_header) == 0) {
            event->icmp_type = icmph.type;
            event->icmp_code = icmph.code;
        }
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("fentry/tcp_v6_err")
int BPF_PROG(tcp_v6_err, struct sk_buff *skb, void *opt, u8 type, u8 code, int offset, __be32 info) {
    if (!skb)
        return 0;

    struct tcp_icmp_error_event *event;
    event = bpf_ringbuf_reserve(&tcp_icmp_error_events, sizeof(*event), 0);
    if (!event)
        return 0;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = bpf_ktime_get_boot_ns();
    event->address_family = AF_INET6;
    event->icmp_type = type;
    event->icmp_code = code;
    event->info = bpf_ntohl(info);

    unsigned char *data = BPF_CORE_READ(skb, data);

    struct ipv6hdr ip6h;
    if (data && bpf_probe_read_kernel(&ip6h, sizeof(ip6h), data) == 0) {
        __builtin_memcpy(&event->source_address, &ip6h.saddr, sizeof(ip6h.saddr));
        __builtin_memcpy(&event->destination_address, &ip6h.daddr, sizeof(ip6h.daddr));
    }

    // offset is the kernel-computed distance from skb->data to the inner TCP
    // header (past any IPv6 extension headers). Clamp to a sane range so the
    // verifier can prove the read.
    if (data && offset >= (int)sizeof(struct ipv6hdr) && offset < 256) {
        struct tcphdr tcph;
        if (bpf_probe_read_kernel(&tcph, sizeof(tcph), data + offset) == 0) {
            event->source_port = bpf_ntohs(tcph.source);
            event->destination_port = bpf_ntohs(tcph.dest);
        }
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// TCP set state

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} tcp_set_state_events SEC(".maps");

struct tcp_set_state_event {
    u64 timestamp_ns;

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u16 old_state;
    __u16 new_state;
};
struct tcp_set_state_event *unused_tcp_set_state_event __attribute__((unused));

SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    // Only emit transitions that signal an error condition. The normal close
    // progression (ESTABLISHED -> FIN_WAIT1 -> FIN_WAIT2 -> CLOSE for active
    // close, ESTABLISHED -> CLOSE_WAIT -> LAST_ACK -> CLOSE for passive close,
    // anything -> TIME_WAIT, etc.) is filtered out.
    //
    // - SYN_SENT  -> CLOSE: connect() failed (timeout / refused / RST during handshake)
    // - SYN_RECV  -> CLOSE: server-side handshake aborted
    // - ESTABLISHED -> CLOSE: abortive close, typically RST received mid-connection
    if (ctx->newstate != TCP_CLOSE)
        return 0;
    if (ctx->oldstate != TCP_SYN_SENT &&
        ctx->oldstate != TCP_SYN_RECV &&
        ctx->oldstate != TCP_ESTABLISHED)
        return 0;

    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct tcp_set_state_event *event;
    event = bpf_ringbuf_reserve(&tcp_set_state_events, sizeof(struct tcp_set_state_event), 0);
    if (!event) {
        return 1;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;

    if (ctx->family == AF_INET) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr);
    } else if (ctx->family == AF_INET6) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr_v6);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr_v6);
    }

    event->source_port = ctx->sport;
    event->destination_port = ctx->dport;
    event->address_family = ctx->family;
    event->old_state = (__u16)ctx->oldstate;
    event->new_state = (__u16)ctx->newstate;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} destroy_connection_events SEC(".maps");

struct destroy_connection_event {
    u64 timestamp_ns;

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    u8 transport_protocol;

    u32 conntrack_status_mask;
    u32 timeout;
    u64 start;
    u64 stop;
    u8 tcp_state;
    u8 tcp_last_direction;

    u64 source_packets;
    u64 source_bytes;
    u64 destination_packets;
    u64 destination_bytes;
};
struct destroy_connection_event *unused4 __attribute__((unused));

SEC("fentry/nf_ct_helper_destroy")
int BPF_PROG(nf_ct_helper_destroy, struct nf_conn *ct) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct nf_conntrack_tuple *tuple = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;

    struct destroy_connection_event *event;
    event = bpf_ringbuf_reserve(&destroy_connection_events, sizeof(struct destroy_connection_event), 0);
    if (!event) {
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;

    event->address_family = tuple->src.l3num;

    if (tuple->src.l3num == AF_INET) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &tuple->src.u3.ip);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &tuple->dst.u3.ip);
    } else if (tuple->src.l3num == AF_INET6) {
        bpf_probe_read_kernel(&event->source_address, sizeof(event->source_address), &tuple->src.u3.ip6);
        bpf_probe_read_kernel(&event->destination_address, sizeof(event->destination_address), &tuple->dst.u3.ip6);
    }

    event->transport_protocol = tuple->dst.protonum;

    if (tuple->dst.protonum == 6) {
        event->source_port = bpf_ntohs(tuple->src.u.tcp.port);
        event->destination_port = bpf_ntohs(tuple->dst.u.tcp.port);

        struct ip_ct_tcp *tcp = &ct->proto.tcp;
        event->tcp_state = tcp->state;
        event->tcp_last_direction = tcp->last_dir;
    } else if (tuple->dst.protonum == 17) {
        event->source_port = bpf_ntohs(tuple->src.u.udp.port);
        event->destination_port = bpf_ntohs(tuple->dst.u.udp.port);
    }

    event->conntrack_status_mask = ct->status;
    event->timeout = ct->timeout;

    struct nf_ct_ext ext;
    bpf_probe_read_kernel(&ext, sizeof(ext), (void*) ct->ext);

    struct nf_conn_tstamp ct_ts;
    bpf_probe_read_kernel(&ct_ts, sizeof(ct_ts), (void*) ct->ext + ext.offset[NF_CT_EXT_TSTAMP]);

    event->start = ct_ts.start;
    event->stop = ct_ts.stop;

    if (ext.offset[NF_CT_EXT_ACCT]) {
        struct nf_conn_acct ct_acct;
        bpf_probe_read_kernel(&ct_acct, sizeof(ct_acct), (void*) ct->ext + ext.offset[NF_CT_EXT_ACCT]);

        event->source_packets = ct_acct.counter[0].packets;
        event->source_bytes = ct_acct.counter[0].bytes;
        event->destination_packets = ct_acct.counter[1].packets;
        event->destination_bytes = ct_acct.counter[1].bytes;
    }

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// TCP retransmissions

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} tcp_retransmission_events SEC(".maps");

struct tcp_retransmit_skb_ctx {
    __u64 _pad0;
    void *skbaddr;
    void *skaddr;
    int state;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u8 saddr[4];
    __u8 daddr[4];
    __u8 saddr_v6[16];
    __u8 daddr_v6[16];
};

struct tcp_retransmission_event {
    u64 timestamp_ns;

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u16 state;
};
struct tcp_retransmission_event *unused5 __attribute__((unused));

SEC("tracepoint/tcp/tcp_retransmit_skb")
int tcp_retransmit_skb(struct tcp_retransmit_skb_ctx *ctx) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct tcp_retransmission_event *event;
    event = bpf_ringbuf_reserve(&tcp_retransmission_events, sizeof(struct tcp_retransmission_event), 0);
    if (!event) {
        return 1;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;

    if (ctx->family == AF_INET) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr);
    } else if (ctx->family == AF_INET6) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr_v6);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr_v6);
    }

    event->source_port = ctx->sport;
    event->destination_port = ctx->dport;
    event->address_family = ctx->family;
    event->state = (__u16)ctx->state;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// TCP retransmission SYN/ACK

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} tcp_retransmission_synack_events SEC(".maps");

struct tcp_retransmission_synack_event {
    u64 timestamp_ns;

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
};
struct tcp_retransmission_synack_event *unused6 __attribute__((unused));

SEC("tp/tcp/tcp_retransmit_synack")
int tcp_retransmit_synack(struct trace_event_raw_tcp_retransmit_synack *ctx) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct tcp_retransmission_synack_event *event;
    event = bpf_ringbuf_reserve(&tcp_retransmission_synack_events, sizeof(struct tcp_retransmission_synack_event), 0);
    if (!event) {
        return 1;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;

    if (ctx->family == AF_INET) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr);
    } else if (ctx->family == AF_INET6) {
        bpf_probe_read(&event->source_address, sizeof(event->source_address), ctx->saddr_v6);
        bpf_probe_read(&event->destination_address, sizeof(event->destination_address), ctx->daddr_v6);
    }

    event->source_port = ctx->sport;
    event->destination_port = ctx->dport;
    event->address_family = ctx->family;

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// Packet drop reason

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} packet_drop_events SEC(".maps");

// Allowlist of skb_drop_reason values that we want to emit events for.
// Populated from userspace at startup using kernel BTF, since the numeric
// enum values are not stable across kernel versions.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u16);
	__type(value, __u8);
	__uint(max_entries, 256);
} packet_drop_reason_filter SEC(".maps");

struct packet_drop_event {
    u64 timestamp_ns;

    __u16 reason;
    u64 location;

	unsigned __int128 source_address;
	unsigned __int128 destination_address;
    __u16 source_port;
    __u16 destination_port;
    __u16 address_family;
    __u8 transport_protocol;
};
struct packet_drop_event *unused7 __attribute__((unused));

#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD

SEC("tracepoint/skb/kfree_skb")
int trace_kfree_skb(struct trace_event_raw_kfree_skb *ctx) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    __u16 reason = ctx->reason;

    __u8 *keep = bpf_map_lookup_elem(&packet_drop_reason_filter, &reason);
    if (!keep)
        return 0;

    struct packet_drop_event *event;
    event = bpf_ringbuf_reserve(&packet_drop_events, sizeof(struct packet_drop_event), 0);
    if (!event) {
        return 1;
    }

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;
    event->reason = reason;
    event->location = (u64)ctx->location;

    struct sk_buff *skb;
    bpf_core_read(&skb, sizeof(skb), &ctx->skbaddr);
    if (!skb) {
        bpf_ringbuf_submit(event, 0);
        return 0;
    }

    unsigned char *head = BPF_CORE_READ(skb, head);
    __u16 network_header = BPF_CORE_READ(skb, network_header);
    __u16 transport_header = BPF_CORE_READ(skb, transport_header);
    __u16 eth_protocol = bpf_ntohs(ctx->protocol);

    // skb->protocol can be unset for locally-generated packets dropped
    // before the protocol field is assigned (e.g. IP_OUTNOROUTES). Fall
    // back to sniffing the IP version from the network header's version
    // nibble.
    if (eth_protocol != ETH_P_IP && eth_protocol != ETH_P_IPV6 &&
        network_header != (__u16)~0U) {
        __u8 first_byte = 0;
        if (bpf_probe_read_kernel(&first_byte, 1, head + network_header) == 0) {
            __u8 version = first_byte >> 4;
            if (version == 4)
                eth_protocol = ETH_P_IP;
            else if (version == 6)
                eth_protocol = ETH_P_IPV6;
        }
    }

    __u8 transport_protocol = 0;

    if (eth_protocol == ETH_P_IP) {
        event->address_family = AF_INET;
        struct iphdr iph;
        if (bpf_probe_read_kernel(&iph, sizeof(iph), head + network_header) == 0) {
            __builtin_memcpy(&event->source_address, &iph.saddr, sizeof(iph.saddr));
            __builtin_memcpy(&event->destination_address, &iph.daddr, sizeof(iph.daddr));
            transport_protocol = iph.protocol;
            // Compute transport_header from the IP header when not set.
            if (transport_header == (__u16)~0U)
                transport_header = network_header + (iph.ihl * 4);
        }
    } else if (eth_protocol == ETH_P_IPV6) {
        event->address_family = AF_INET6;
        struct ipv6hdr ip6h;
        if (bpf_probe_read_kernel(&ip6h, sizeof(ip6h), head + network_header) == 0) {
            __builtin_memcpy(&event->source_address, &ip6h.saddr, sizeof(ip6h.saddr));
            __builtin_memcpy(&event->destination_address, &ip6h.daddr, sizeof(ip6h.daddr));
            transport_protocol = ip6h.nexthdr;
            // IPv6 fixed header is always 40 bytes.
            if (transport_header == (__u16)~0U)
                transport_header = network_header + 40;
        }
    }

    event->transport_protocol = transport_protocol;

    if (transport_header != (__u16)~0U) {
        if (transport_protocol == IPPROTO_TCP) {
            struct tcphdr tcph;
            if (bpf_probe_read_kernel(&tcph, sizeof(tcph), head + transport_header) == 0) {
                event->source_port = bpf_ntohs(tcph.source);
                event->destination_port = bpf_ntohs(tcph.dest);
            }
        } else if (transport_protocol == IPPROTO_UDP) {
            struct udphdr udph;
            if (bpf_probe_read_kernel(&udph, sizeof(udph), head + transport_header) == 0) {
                event->source_port = bpf_ntohs(udph.source);
                event->destination_port = bpf_ntohs(udph.dest);
            }
        }
    }

    bpf_ringbuf_submit(event, 0);

    return 0;
}

// File open

#define FILENAME_LEN 256

struct file_open_event {
    u64 timestamp_ns;
    u32 user_id;
    u32 group_id;
    u32 process_id;
    u32 parent_process_id;
    u8 process_title[TASK_COMM_LEN];
    u8 filename[FILENAME_LEN];
    int flags;
    int mode;
};
struct file_open_event *unused_file_open_event __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} file_open_events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter* ctx) {
    u64 timestamp_ns = bpf_ktime_get_boot_ns();

    struct file_open_event *event;
    event = bpf_ringbuf_reserve(&file_open_events, sizeof(*event), 0);
    if (!event)
        return 1;

    __builtin_memset(event, 0, sizeof(*event));

    event->timestamp_ns = timestamp_ns;

    u64 uid_gid = bpf_get_current_uid_gid();
    event->user_id = (u32) uid_gid;
    event->group_id = uid_gid >> 32;

    event->process_id = bpf_get_current_pid_tgid() >> 32;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event->parent_process_id = BPF_CORE_READ(task, real_parent, pid);

    bpf_get_current_comm(&event->process_title, TASK_COMM_LEN);

    const char *filename = (const char *)ctx->args[1];
    int flags = (int)ctx->args[2];
    int mode = (int)ctx->args[3];
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), filename);
    event->flags = flags;
    event->mode = mode;

    bpf_ringbuf_submit(event, 0);

    return 0;
}
