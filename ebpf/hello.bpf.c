#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("tracepoint/syscalls/sys_enter_execve")
int hello_execve(struct trace_event_raw_sys_enter *ctx)
{
	char comm[16];

	bpf_get_current_comm(&comm, sizeof(comm));
	bpf_printk("execve by %s\n", comm);
	return 0;
}
