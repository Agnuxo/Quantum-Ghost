# Additional pre-test protocol | Storage latency

The first timing series showed a noticeable QGF4 cost. This is a separate exploratory comparison added after viewing the first 12 blocks. Keep both main series and the long trial unchanged.

Compare the unmodified QGF4 host with a candidate using TRUNCATE journals and synchronous=EXTRA on each open connection. Keep the two separate decisions, approval count, locking and phase boundaries unchanged. No modes that turn synchronization off. No shared-memory WAL or network filesystems. Random material remains fresh. Check the returned PRAGMA settings and run 12 matched blocks, alternating order, cycling sizes 1, 1063, 4092 and pairs 12, 13, 23. Use one discarded warmup per arm and a 10,000-draw paired interval (seed 4422). Count successfully published files and compare contents, traffic and decisions. Additional crash tests will terminate disposable child processes immediately after a claim or before final grant, then reopen the databases. This does not simulate loss of power. Do not select or enable a candidate by default based on speed alone.

Reference: [SQLite PRAGMA documentation](https://www.sqlite.org/pragma.html). The end-to-end trials use a local filesystem. Independent durable service operation, safe filesystems and protection against privileged tampering remain assumptions.
