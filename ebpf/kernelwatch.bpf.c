// SPDX-License-Identifier: MIT
//
// kernelwatch.bpf.c - eBPF programs for KernelWatch.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "kernelwatch.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

/* bpf_ringbuf_output and bpf_probe_read_user are GPL-only helpers */
char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

static __always_inline void fill_hdr(struct kw_hdr *h, __u32 type)
{
	__u64 id = bpf_get_current_pid_tgid();

	h->type = type;
	h->pid = id >> 32;
	h->ppid = 0; /* TODO: real_parent, needs CO-RE read */
	h->uid = bpf_get_current_uid_gid();
	h->ts_ns = bpf_ktime_get_ns();
	h->ret = 0;
	h->flags = 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_exec_event ev = {};
	const char *const *argv;
	const char *arg0 = NULL;
	const void *filename = (const void *)ctx->args[0];

	fill_hdr(&ev.hdr, KW_EVENT_EXEC);
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	bpf_probe_read_user_str(ev.filename, sizeof(ev.filename), filename);

	argv = (const char *const *)ctx->args[1];
	if (!argv)
		goto out;
	if (bpf_probe_read_user(&arg0, sizeof(arg0), &argv[0]) < 0 || !arg0)
		goto out;
	bpf_probe_read_user_str(ev.argv, sizeof(ev.argv), arg0);

out:
	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_file_event ev = {};

	fill_hdr(&ev.hdr, KW_EVENT_FILE_OPEN);
	ev.hdr.flags = (__u32)ctx->args[2];
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	bpf_probe_read_user_str(ev.path, sizeof(ev.path), (const void *)ctx->args[1]);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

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
		goto out;
	}

out:
	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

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
		/* client side port from the tracepoint */
		ev.port = ctx->sport;
		__builtin_memcpy(ev.addr, ctx->saddr, 4);
	} else if (ctx->family == AF_INET6) {
		ev.port = ctx->sport;
		__builtin_memcpy(ev.addr, ctx->saddr_v6, 16);
	} else {
		return 0;
	}

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int trace_enter_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
	struct kw_file_event ev = {};

	fill_hdr(&ev.hdr, KW_EVENT_FILE_UNLINK);
	ev.hdr.flags = (__u32)ctx->args[2];
	bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
	bpf_probe_read_user_str(ev.path, sizeof(ev.path), (const void *)ctx->args[1]);

	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
	return 0;
}
