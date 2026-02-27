#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum event_kind {
    KIND_EXECVE = 1,
    KIND_OPENAT = 2,
    KIND_CONNECT = 3,
};

struct kernel_event {
    __u64 timestamp_ns;
    __u32 kind;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events_ringbuf SEC(".maps");

static __always_inline int emit_event(__u32 kind) {
    struct kernel_event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    e = bpf_ringbuf_reserve(&events_ringbuf, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    e->kind = kind;
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->uid = (__u32)uid_gid;
    e->gid = uid_gid >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int on_execve(void *ctx) {
    return emit_event(KIND_EXECVE);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(void *ctx) {
    return emit_event(KIND_OPENAT);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int on_connect(void *ctx) {
    return emit_event(KIND_CONNECT);
}

