// SPDX-License-Identifier: MIT
//
// kernelwatch.bpf.c - eBPF programs for KernelWatch.
//
// Build: see Makefile (clang -target bpf, vmlinux.h from bpftool).
// Every probe collects a fixed-size event and pushes it to the "events"
// ring buffer. The Go collector decodes the bytes and runs the rule engine.
//
// Layout of the object, as expected by internal/loader:
//   tracepoint/syscalls/sys_enter_execve      -> trace_enter_execve
//   tracepoint/syscalls/sys_enter_openat      -> trace_enter_openat
//   tracepoint/syscalls/sys_enter_unlinkat    -> trace_enter_unlinkat
//   tracepoint/syscalls/sys_enter_connect     -> trace_enter_connect
//   tracepoint/sock/inet_sock_set_state       -> trace_inet_sock_set_state
//   kprobe/cap_capable + kretprobe/cap_capable -> kprobe_cap_capable / kretprobe_cap_capable
//   tracepoint/module:module_load             -> trace_module_load
//   lsm/task_fix_setuid                       -> lsm_task_fix_setuid (optional)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "kernelwatch.h"

#ifndef O_CREAT
#define O_CREAT 0100
#endif

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef TCP_NEW_SYN_RECV
#define TCP_NEW_SYN_RECV 12
#endif

char LICENSE[] SEC("license") = "GPL";

/* 8 MiB ring buffer by default. The loader can resize the map before load
 * with the -ring-kb flag. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 23);
} events SEC(".maps");

/* capability number stored at kprobe entry, read again at kretprobe exit.
 * key = tgid, value = capability. There is one slot per process, so nested
 * capable() calls can overwrite each other (documented limitation). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, __s32);
} pending_caps SEC(".maps");

/* ctx->args[] of the syscall tracepoints (trace_event_raw_sys_enter) are
 * unsigned long, so cast explicitly to keep the verifier happy. */

static __always_inline void fill_hdr(struct kw_hdr *h, __u32 type)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct task_struct *task;

	h->type = type;
	h->pid = id >> 32;
	h->ppid = 0;
	h->uid = bpf_get_current_uid_gid();
	h->ts_ns = bpf_ktime_get_ns();
	h->ret = 0;
	h->flags = 0;

	/* real_parent->tgid gives the parent process (CO-RE read). */
	task = (struct task_struct *)bpf_get_current_task();
	if (task)
		h->ppid = BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline int read_user_str(char *dst, __u32 size, const void *ptr)
{
	if (!ptr)
		return -1;
	return bpf_probe_read_user_str(dst, size, ptr);
}

/* ---------------------------------------------------------------- execve */

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_exec_event ev = {};
	const char *const *argv;
	const char *arg0 = NULL;

	fill_hdr(&ev.hdr, KW_EVENT_EXEC);
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

	read_user_str(ev.filename, sizeof(ev.filename),
		      (const void *)ctx->args[0]);

	argv = (const char *const *)ctx->args[1];
	if (!argv)
		goto out;
	if (bpf_probe_read_user(&arg0, sizeof(arg0), &argv[0]) < 0 || !arg0)
		goto out;
	read_user_str(ev.argv, sizeof(ev.argv), arg0);

out:
	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* ------------------------------------------------------------ file open/create */

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_file_event ev = {};
	__u64 flags = ctx->args[2];

	fill_hdr(&ev.hdr, (flags & O_CREAT) ? KW_EVENT_FILE_CREATE
					    : KW_EVENT_FILE_OPEN);
	ev.hdr.flags = (__u32)flags;
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	read_user_str(ev.path, sizeof(ev.path), (const void *)ctx->args[1]);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* --------------------------------------------------------------- unlink */

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int trace_enter_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_file_event ev = {};

	fill_hdr(&ev.hdr, KW_EVENT_FILE_UNLINK);
	ev.hdr.flags = (__u32)ctx->args[2];
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	read_user_str(ev.path, sizeof(ev.path), (const void *)ctx->args[1]);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* -------------------------------------------------------------- connect */

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_net_event ev = {};
	const void *sockaddr = (const void *)ctx->args[1];
	__u16 family = 0;

	fill_hdr(&ev.hdr, KW_EVENT_NET_CONNECT);
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

	if (!sockaddr)
		goto out;
	if (bpf_probe_read_user(&family, sizeof(family), sockaddr) < 0)
		goto out;

	if (family == AF_INET) {
		struct sockaddr_in sin = {};

		if (bpf_probe_read_user(&sin, sizeof(sin), sockaddr) < 0)
			goto out;
		ev.family = AF_INET;
		ev.port = bpf_ntohs(sin.sin_port);
		__builtin_memcpy(ev.addr, &sin.sin_addr, 4);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 sin6 = {};

		if (bpf_probe_read_user(&sin6, sizeof(sin6), sockaddr) < 0)
			goto out;
		ev.family = AF_INET6;
		ev.port = bpf_ntohs(sin6.sin6_port);
		__builtin_memcpy(ev.addr, &sin6.sin6_addr, 16);
	} else {
		goto out; /* AF_UNIX, AF_NETLINK, ... are not recorded */
	}

out:
	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* --------------------------------------------------------------- accept
 * Tracepoint from net/ipv4/tcp.c: fires on every TCP state transition.
 * newstate == TCP_NEW_SYN_RECV means a SYN created a request socket,
 * i.e. an inbound connection that the kernel is about to queue for
 * accept(). We report the peer address (saddr) and the local port (dport). */

SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	struct kw_net_event ev = {};

	if (ctx->newstate != TCP_NEW_SYN_RECV)
		return 0;

	fill_hdr(&ev.hdr, KW_EVENT_NET_ACCEPT);
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	ev.family = ctx->family;

	if (ctx->family == AF_INET) {
		ev.port = ctx->dport; /* tracepoint already gives host order */
		__builtin_memcpy(ev.addr, ctx->saddr, 4);
	} else if (ctx->family == AF_INET6) {
		ev.port = ctx->dport;
		__builtin_memcpy(ev.addr, ctx->saddr_v6, 16);
	} else {
		return 0;
	}

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* ------------------------------------------------ capability checks
 * cap_capable(cred, user_ns, cap, opts) is called for every capable()
 * check. The kprobe stores the requested capability, the kretprobe adds
 * the result and emits one event. */

SEC("kprobe/cap_capable")
int kprobe_cap_capable(struct pt_regs *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__s32 cap = (__s32)PT_REGS_PARM3(ctx);

	bpf_map_update_elem(&pending_caps, &pid, &cap, BPF_ANY);
	return 0;
}

SEC("kretprobe/cap_capable")
int kretprobe_cap_capable(struct pt_regs *ctx)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__s32 *cap = bpf_map_lookup_elem(&pending_caps, &pid);
	struct kw_cap_event ev = {};

	if (!cap)
		return 0;

	fill_hdr(&ev.hdr, KW_EVENT_CAP_CHECK);
	ev.hdr.ret = (__s32)PT_REGS_RC(ctx);
	ev.cap = *cap;
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	bpf_map_delete_elem(&pending_caps, &pid);
	return 0;
}

/* ---------------------------------------------------------- module load */

SEC("tracepoint/module:module_load")
int trace_module_load(struct trace_event_raw_module_load *ctx)
{
	struct kw_module_event ev = {};

	fill_hdr(&ev.hdr, KW_EVENT_MODULE_LOAD);
	ev.hdr.flags = ctx->tainted;
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	bpf_probe_read_kernel_str(ev.name, sizeof(ev.name), ctx->name);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

/* ------------------------------------------------ LSM hook (optional)
 * Requires CONFIG_BPF_LSM=y and "bpf" in the active LSM list. The loader
 * only attaches it when -lsm is given and the kernel supports it.
 * task_fix_setuid(new, old, flags) runs when a process changes its uids.
 * Always returns 0: KernelWatch observes, it never blocks. */

SEC("lsm/task_fix_setuid")
int lsm_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
	struct kw_priv_event ev = {};

	fill_hdr(&ev.hdr, KW_EVENT_PRIV_CHANGE);
	ev.hdr.flags = (__u32)flags;
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	ev.old_uid = BPF_CORE_READ(old, uid.val);
	ev.new_uid = BPF_CORE_READ(new, uid.val);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}
