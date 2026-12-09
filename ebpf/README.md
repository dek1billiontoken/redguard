# RedGuard Kernel / eBPF Runtime Sensor

`redguard kernel-watch` provides kernel-level process execution monitoring without `/proc` polling.

## Supported Kernel Telemetry Sources

1. **Linux `tracefs` (`sched_process_exec`)** — zero-dependency kernel tracepoint:
   ```bash
   sudo sh -c 'echo 1 > /sys/kernel/tracing/events/sched/sched_process_exec/enable'
   sudo redguard kernel-watch --source /sys/kernel/tracing/trace_pipe --enforce
   ```
2. **Linux `auditd` (`EXECVE` / `SYSCALL` rules)**:
   ```bash
   sudo auditctl -a always,exit -F arch=b64 -S execve -k redguard_exec
   sudo redguard kernel-watch --source /var/log/audit/audit.log --enforce
   ```
3. **Aya eBPF RingBuf (Optional Kernel Extension):**
   For environments with `CAP_BPF` and Linux 5.8+, an Aya `#[tracepoint]` attached to `sched/sched_process_exec` can stream identical `sched_process_exec: filename=... pid=...` events into `redguard kernel-watch` or directly to `redguard hub` (`POST /api/v1/ingest`).
