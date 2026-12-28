# HS027 MVP Release Benchmark

> [Bahasa Indonesia](../BENCHMARK.md) | **English**

## Environment

- Six Ubuntu 26.04.1 amd64 KVM VMs with kernel `7.0.0-44-generic`. The central server uses 2 vCPU/4 GiB. Five agents use 2 vCPU/2 GiB per VM. All VMs run on the same AMD Ryzen 5 4600G via KVM in Ubuntu WSL2 and share CPU and physical storage.
- `.deb` package `0.1.0~dev`, engine `0.1.0-dev`, PostgreSQL 18, ext4 on a 24 GiB QCOW2 virtual disk, TLS for the dashboard, and mTLS for agents. The subscription fixture license grants a quota of five agents. Signed test rules add SHA-256 for synthetic text to the baseline.
- Agent worker limits are 50% of one core, 512 MiB, and 64 PIDs. File stability delay is two seconds. The auto-quarantine policy is enabled on the test upload target. [Re-run guide](../../tests/benchmark/README.en.md)

## Measurement method

- Full scan bypasses the application cache and requests the job through the dashboard API. Duration covers `sync` processing on the agent, including claim, scanning, and result delivery to the central server. Throughput divides the number of files that obtained a hash by that duration. PNGs are also counted if SHA-256 is recorded and are given a separate content-analysis coverage status. OS storage cache follows the VM condition when the fixture was prepared.
- The cache test compares observation times per path before and after the quick scan. For a cache dataset smaller than the cache capacity, observations that persist with the same timestamp are counted as hits.
- Local upload completes when the atomic rename finishes after the content is written and the file is closed. Local quarantine is confirmed when the agent journal has status `contained`, the source path is empty, and the blob hash matches. Delivery to the central server is confirmed from the acknowledgement stored in SQLite. p50/p95/p99 use nearest rank over one latency per file.
- CPU and RAM come from `/proc/stat` and `/proc/meminfo` samples on each VM. CPU is expressed as a percentage of both vCPUs. RAM is `MemTotal - MemAvailable`. Quarantine backlog counts local actions that have been held and are still awaiting central-server acknowledgement.

## Full scan with five agents

Each target contains 10,000 synthetic files, or 29,912,820 bytes. The mix per target consists of 3,000 PHP, 2,500 JavaScript, 2,000 Python, 2,400 JSON assets, and 100 PNGs. The size distribution per target consists of 100 files at 69 B, 6,930 files at 512 B, 2,475 files at 4 KiB, and 495 files at 32 KiB.

| Agent | Files with SHA-256 | Duration | Files/s | Average CPU | Peak RAM | Final observation backlog |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 10,000 | 675.13 s | 14.81 | 31.61% | 371 MiB | 100 |
| 2 | 10,000 | 677.52 s | 14.76 | 31.23% | 375 MiB | 100 |
| 3 | 10,000 | 677.82 s | 14.75 | 31.99% | 374 MiB | 100 |
| 4 | 10,000 | 675.63 s | 14.80 | 31.51% | 374 MiB | 100 |
| 5 | 10,000 | 672.13 s | 14.88 | 31.35% | 390 MiB | 100 |

The five agents hashed 50,000 files with an aggregate throughput of about 73.8 files/s. The central server used an average of 5.5% CPU and reached 569 MiB RAM. Each job reports `partial` according to PNG coverage. Workers use rules `1.0.27` and cgroup limits are recorded on each agent.

An initial attempt found that the agent systemd sandbox made the default temporary location read-only. The package launcher now selects a private state directory for staging signed-rule verification. After the package was reinstalled and all fixture files had passed the stability delay, the five agents completed a full scan with rules active. Measurements use an application cache that is bypassed by the `full` profile. Fixture data had been read in the initial attempt, so the OS cache may contain that data.

## Scan of 100,000 files on one agent

One target contains 299,128,200 bytes with the same type and size proportions as the 10,000-file fixture. The central server received results for **100,000/100,000 files with SHA-256** in 2,073.20 seconds, or 34 minutes 33 seconds. Throughput is recorded at 48.23 files/s with rules `1.0.28`. The job has status `partial` according to PNG coverage.

| VM | Samples | Average CPU | Peak sample CPU | Peak RAM | Initial free disk |
| --- | ---: | ---: | ---: | ---: | ---: |
| Central server | 385 | 2.13% | 16.42% | 575 MiB | 21.20 GiB |
| Agent 1 | 385 | 25.74% | 44.62% | 441 MiB | 20.82 GiB |

The final backlog is 1,084 observations. All have status `unsupported`, with 1,000 coming from the 100,000-file target and 84 remaining from the previous target. The job results and observation backlog are two separate measurements. The queue-drain time test is recorded in the quarantine burst scenario.

## Quick scan cache

| Condition with the fixed package | Files with SHA-256 | Hits | Duration |
| --- | ---: | ---: | ---: |
| First quick scan on a new target | 1,000 | 0/1,000 | 24.06 s |
| Second quick scan with no file changes | 1,000 | 1,000/1,000 | 0.40 s |

The initial attempt produced zero hits because each `systemd-run` gave a different temporary cgroup path. Cache identity now ignores the cgroup name. Resource configuration, rules, file identity evidence, and worker executable identity remain part of cache validation. A Linux regression test verifies that replacing the worker still invalidates the cache. The cache re-test uses rules `1.0.28`, and part of its time overlaps with the one-agent scan on a separate VM.

## Upload latency with an empty queue

Each sample waits for central-server acknowledgement before the next file is published. The agent uses rules `1.0.28` for both fixture sizes and verifies the blob hash on every sample.

| File size | Samples | Local p50 | Local p95 | Local p99 | Central p50 | Central p95 | Central p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 41 B | 40 | 2.486 s | 2.714 s | 5.005 s | 4.993 s | 5.121 s | 6.990 s |
| 1 MiB | 20 | 2.494 s | 2.749 s | 3.416 s | 4.972 s | 5.055 s | 5.112 s |

The experimental target **local quarantine p95 ≤ 5 seconds** is met at both sizes. Quarantine backlog peaks at one item in each series. Local and central observation precision follows the 25 ms and 100 ms polling intervals.

## Burst and connection recovery

One hundred 41 B files were published to the project target in 0.622 seconds. All files received local quarantine confirmation and central-server acknowledgement.

| Endpoint | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Local quarantine | 9.654 s | 16.692 s | 17.898 s |
| Central acknowledgement | 62.823 s | 117.565 s | 122.583 s |

The acknowledgement backlog reaches 84 items and drains 104.474 seconds after the last local quarantine. A separate dashboard upload test sent 100 requests with up to 20 concurrent requests from one account. The system accepted and completed 3 uploads and returned HTTP 429 for 97 requests according to the account's queue quota.

The central server was stopped for 10.605 seconds in the recovery test. All four test files remained in their original folder with reason `quarantine_policy_unavailable`. After the central server became ready again, the last local quarantine was observed 0.648 seconds later and all central acknowledgements were observed after 3.191 seconds.

## MVP release gate

HS027 passes on this lab profile. Measurements cover five concurrent agents, a single 100,000-file target, quick scan cache, serial upload, burst, and connection recovery. Agent cgroup sampling records `cpu.max=50000 100000`, `memory.max=536870912`, and `pids.max=64`. The 15-suite HS026 regression was rerun after the cache fix. `npm run check`, the Linux amd64 build, the `.deb` package, and checksum verification also pass. [Function and security validation](VALIDATION.md) · [Re-run guide](../../tests/benchmark/README.en.md)

## Support limits

This profile proves behavior on the recorded fixtures and test hardware. Real capacity depends on file size, format, active rules, storage latency, and agent and central-server load. The agent trims the observation cache toward 8,192 rows every 256 observations. Hit results on the 1,000-file target apply to data that fits in the shared agent cache.

The MVP engine supports Linux directory and project targets as well as private dashboard uploads. Primary language analysis covers PHP, JavaScript, TypeScript, and Python with the available pattern rules. Docker image scanning, full OS auditing, and active website scanning are recorded in the follow-up backlog. [Scanner coverage and limits](TARGET-SANDBOX.md) · [Backlog](IMPLEMENTATION-BACKLOG.md#outside-the-mvp-gate)
