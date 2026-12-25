// SPDX-License-Identifier: GPL-2.0-only OR MIT
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct rtt_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 srtt_us;
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u16 family;
	__u16 op;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

static __always_inline void emit(struct bpf_sock_ops *skops)
{
	struct rtt_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;

	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	/* tcp_sock.srtt_us is stored << 3 (see tcp_rtt_estimator). */
	e->srtt_us = skops->srtt_us >> 3;
	e->saddr = skops->local_ip4;
	e->daddr = skops->remote_ip4;
	e->sport = (__u16)skops->local_port;
	/* Low 16 bits are a zero-extended __be16. */
	e->dport = bpf_ntohs((__u16)skops->remote_port);
	e->family = (__u16)skops->family;
	e->op = (__u16)skops->op;
	bpf_ringbuf_submit(e, 0);
}

SEC("sockops")
int handle_sockops(struct bpf_sock_ops *skops)
{
	switch (skops->op) {
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		/* RTT_CB is silent until this flag is armed. */
		bpf_sock_ops_cb_flags_set(skops, BPF_SOCK_OPS_RTT_CB_FLAG);
		emit(skops);
		break;
	case BPF_SOCK_OPS_RTT_CB:
		emit(skops);
		break;
	default:
		break;
	}
	return 1;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
