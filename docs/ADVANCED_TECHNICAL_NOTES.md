# ktrace-zero — Advanced Technical Notes

These notes are intended for students studying Linux networking, eBPF, Rust systems programming, concurrency, and asynchronous I/O.

## 1. TCP SRTT representation

Linux TCP keeps the smoothed RTT value in a scaled integer representation. The sock_ops context exposes srtt_us with three fractional bits (the value is stored multiplied by eight). The BPF program therefore exports:

    e->srtt_us = skops->srtt_us >> 3;

The exported unit is microseconds. This conversion is a fixed-point scaling operation, not a floating-point calculation. Samples equal to zero are ignored by the Rust histogram because an established connection may not yet have a meaningful RTT estimate.

## 2. Callback arming and event lifecycle

A sockops program must request RTT callbacks by setting BPF_SOCK_OPS_RTT_CB_FLAG when handling active or passive establishment. Merely declaring a BPF_SOCK_OPS_RTT_CB case does not cause the kernel to invoke it.

The current program arms both establishment paths and emits an initial sample. Subsequent RTT callbacks emit further samples. The userspace poller receives records from the events ring-buffer map through libbpf-rs.

## 3. BPF ring buffer

The map reserves a 16 MiB ring buffer. The producer uses bpf_ringbuf_reserve() and bpf_ringbuf_submit(); this avoids a userspace copy at the point of event production.

Reservation may fail when the ring is full. This prototype currently drops that event silently. A useful student extension is a per-CPU counter map for reservation failures, exposed in the userspace summary.

The Rust callback checks the record length before using read_unaligned. The C and Rust event layouts must remain byte-for-byte compatible. If either structure changes, update both together and add a layout/size assertion.

## 4. Histogram and cache-line alignment

The Rust histogram uses four atomic counters. #[repr(align(64))] gives each bucket cache-line alignment, reducing the chance that independent counters share a cache line and cause false sharing.

The counters use Ordering::Relaxed because they are independent statistics; they do not publish or guard other memory. This is appropriate for simple counting, but it does not create a consistent multi-counter transactional snapshot. A snapshot may observe counters at slightly different instants.

The buckets are cumulative: less than 100 microseconds; 100 microseconds to less than 1 millisecond; 1 millisecond to less than 10 milliseconds; and 10 milliseconds or greater.

They are not a histogram with individual samples retained, so percentile calculation is not possible from these four counters alone.

## 5. io_uring writer

The writer opens the log without O_APPEND and submits writes with an explicit byte offset. It waits for the completion before returning, so the stack-backed formatted buffer remains alive until the kernel has completed the operation.

The implementation checks negative completion results and short writes. This is a deliberately simple synchronous-completion use of io_uring, not a high-throughput batched pipeline. A future exercise could use registered buffers, multiple in-flight writes, and explicit backpressure.

## 6. Cgroup scope and privileges

The collector attaches the sockops program to a cgroup v2 directory. Its default target is the current process's cgroup. Setting KTRACE_CGROUP=/sys/fs/cgroup can broaden the scope substantially and may include unrelated processes.

Students should use a dedicated test cgroup and synthetic traffic they control. Loading and attaching BPF programs generally requires elevated privileges or a carefully delegated capability configuration. Never run an unfamiliar installer with elevated privileges without reviewing it first.

## 7. Attribution and privacy caveats

The event structure includes a PID field populated using bpf_get_current_pid_tgid(). The current task in a kernel callback is not necessarily the userspace process that owns the socket. Treat that field as callback-context metadata only; do not use it as authoritative process attribution.

The current userspace callback discards address and port fields and persists only aggregate bucket counts. The BPF event still contains IPv4 endpoint fields in memory. IPv6 address extraction, reliable socket-to-process attribution, dropped-event accounting, and retention controls are not implemented.

## 8. Suggested student experiments

1. Generate TCP traffic between two test endpoints and observe the cumulative bucket counts.
2. Compare a local loopback connection with a controlled remote test connection.
3. Change the bucket boundaries and explain how that changes what the output can and cannot tell you.
4. Add a ring-buffer reservation-failure counter and report it with the histogram.
5. Add a versioned event header and verify the C/Rust layout.
6. Create a dedicated cgroup and compare its observations with the broader cgroup scope.
7. Design a test plan that separates measurement overhead from the network behavior being measured.

## 9. What this prototype is not

It is not a packet sniffer, intrusion detector, endpoint attribution system, production observability platform, or a substitute for tools such as ss, tc, or a properly configured metrics stack. It measures a narrow TCP SRTT signal and aggregates it into coarse cumulative buckets.
