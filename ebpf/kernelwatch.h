/* SPDX-License-Identifier: MIT
 *
 * kernelwatch.h - event layout shared between the eBPF programs and the
 * user-space decoder in internal/events/events.go.
 *
 * IMPORTANT: every struct below is written to the ring buffer as raw bytes.
 * Keep the field order and sizes in sync with the constants in events.go.
 * All integers are host byte order (little endian on x86_64/arm64).
 */
#ifndef __KERNELWATCH_H
#define __KERNELWATCH_H

#define KW_MAX_COMM     16
#define KW_MAX_FILENAME 128
#define KW_MAX_ARGV     192
#define KW_MAX_PATH     256
#define KW_MAX_MODULE   56
#define KW_MAX_ADDR     16

/* event types - enum kw_event_type in events.go */
#define KW_EVENT_EXEC        1
#define KW_EVENT_FILE_OPEN   2
#define KW_EVENT_FILE_CREATE 3
#define KW_EVENT_FILE_UNLINK 4
#define KW_EVENT_NET_CONNECT 5
#define KW_EVENT_NET_ACCEPT  6
#define KW_EVENT_CAP_CHECK   7
#define KW_EVENT_MODULE_LOAD 8
#define KW_EVENT_PRIV_CHANGE 9

/* common 32-byte header, first field of every event */
struct kw_hdr {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u64 ts_ns;	/* bpf_ktime_get_ns(), user space converts to wall time */
	__s32 ret;	/* return value, when the probe knows it */
	__u32 flags;	/* open flags / module taint / reserved */
};

/* KW_EVENT_EXEC: 32 + 16 + 128 + 192 = 368 bytes */
struct kw_exec_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char filename[KW_MAX_FILENAME];
	char argv[KW_MAX_ARGV];	/* argv[0] only, see docs/LIMITATIONS.md */
};

/* KW_EVENT_FILE_OPEN / _CREATE / _UNLINK: 32 + 16 + 256 = 304 bytes */
struct kw_file_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char path[KW_MAX_PATH];
};

/* KW_EVENT_NET_CONNECT / _ACCEPT: 32 + 16 + 2 + 2 + 16 + 4 = 72 bytes
 * connect: hdr.ret = 0, port = destination port, addr = destination
 * accept : hdr.ret = 0, port = local port,       addr = peer address
 * port is stored in host byte order. */
struct kw_net_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__u16 family;	/* AF_INET or AF_INET6 */
	__u16 port;
	__u8 addr[KW_MAX_ADDR];
	__u32 reserved;
};

/* KW_EVENT_CAP_CHECK: 32 + 16 + 4 + 4 = 56 bytes
 * hdr.ret is the result of cap_capable(): 0 = allowed, -EPERM = denied. */
struct kw_cap_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__s32 cap;
	__u32 reserved;
};

/* KW_EVENT_MODULE_LOAD: 32 + 16 + 56 = 104 bytes
 * hdr.flags carries the taint flags reported by the tracepoint. */
struct kw_module_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char name[KW_MAX_MODULE];
};

/* KW_EVENT_PRIV_CHANGE: 32 + 16 + 4 + 4 = 56 bytes
 * emitted from the optional LSM task_fix_setuid hook. */
struct kw_priv_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__u32 old_uid;
	__u32 new_uid;
};

#endif /* __KERNELWATCH_H */
