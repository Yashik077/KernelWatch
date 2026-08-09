#ifndef __KERNELWATCH_H
#define __KERNELWATCH_H

#define KW_MAX_COMM 16
#define KW_MAX_FILENAME 128
#define KW_MAX_ARGV 192

/* event types (enum kw_event_type in events.go) */
#define KW_EVENT_EXEC 1

/* 28 bytes for now, no flags yet */
struct kw_hdr {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u64 ts_ns;
	__s32 ret;
};

struct kw_exec_event {
	struct kw_hdr hdr;
	char comm[KW_MAX_COMM];
	char filename[KW_MAX_FILENAME];
	char argv[KW_MAX_ARGV];
};

#endif
