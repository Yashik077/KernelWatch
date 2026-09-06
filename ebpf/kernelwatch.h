#ifndef __KERNELWATCH_H
#define __KERNELWATCH_H

#define KW_MAX_COMM 16
#define KW_MAX_FILENAME 128
#define KW_MAX_ARGV 192
#define KW_MAX_PATH 256

/* event types (enum kw_event_type in events.go) */
#define KW_EVENT_EXEC 1
#define KW_EVENT_FILE_OPEN 2
#define KW_EVENT_FILE_UNLINK 3
#define KW_EVENT_NET_CONNECT 5
#define KW_EVENT_NET_ACCEPT 6
#define KW_EVENT_CAP_CHECK 7
#define KW_EVENT_MODULE_LOAD 8
#define KW_EVENT_PRIV_CHANGE 9
#define KW_MAX_MODULE 56
#define KW_MAX_ADDR 16

/* 32 bytes, flags is used for open/unlink flags */
struct kw_hdr {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u64 ts_ns;
	__s32 ret;
	__u32 flags;
};

struct kw_exec_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char filename[KW_MAX_FILENAME];
	char argv[KW_MAX_ARGV];
};

struct kw_file_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char path[KW_MAX_PATH];
};

struct kw_net_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__u16 family;
	__u16 port;
	__u8 addr[KW_MAX_ADDR];
	__u32 reserved;
};

struct kw_cap_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__s32 cap;
	__u32 reserved;
};

struct kw_module_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char name[KW_MAX_MODULE];
};

struct kw_priv_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	__u32 old_uid;
	__u32 new_uid;
};

#endif
