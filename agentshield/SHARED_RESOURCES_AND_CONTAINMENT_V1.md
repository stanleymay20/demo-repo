# Shared-resource mediation, distributed security state and local containment (v1)

Status: **implemented and tested on a development branch. Not released, not deployed, not independently reviewed.**

These mechanisms exist because of the OpenAI–Hugging Face incident (2026). Agents coordinated through an improvised message board in shared storage, later in directory names and a public wiki, and not through any message API. The communication firewall (ACF v1) would not have seen that traffic.

## What is enforced, and by what

| Requirement | Mechanism | Enforced by | Evidence |
|---|---|---|---|
| REQ-COM-2: agent-shared storage is a mediated channel | `SharedResourceBroker` is the only process that can read or write shared objects. Resources declare their tenant, writers and readers. Run-scoped resources block reads across runs. Writes are checked for size, secrets and (for text) opacity, and opaque text is held for review rather than stored. | **Kernel:** storage root owned by the broker user with mode 0700, directories 0700, files 0600; the broker refuses to start otherwise. **Kernel:** `SO_PEERCRED` binds each socket connection to a uid that must map to the requesting agent. **Crypto:** each request is Ed25519-signed and single-use. | `OperatingSystemIsolationTests`: a real process running as a different user cannot read or write storage directly, can use the broker, and cannot act as another agent even when holding that agent's key. |
| REQ-MON-1: cross-run coordination graph | `CoordinationAnalyzer` works over resource audit events (writer→reader with run ids). It produces message-board, cross-run-flow, new-pair, rate-spike and repeated-denial signals. | Statistics only. These are investigation signals, never findings. | `CoordinationAnalyzerTests` and `experiments/coordination_detection_evaluation.py` |
| Distributed replay protection, rate limits, emergency stop and revocation | `PostgresSecurityState`. Nonce and ID consumption is one `INSERT … ON CONFLICT DO NOTHING`. Rate limits are serialised by an advisory lock. Stop and revocation are table rows. Lock and statement timeouts are set. A UTF8 database is required. | Database atomicity. Any state error makes the caller BLOCK (`security_state_unavailable`); nothing falls back to local state. | `test_platform_postgres_security_state.py`: exactly 1 of 32 concurrent consumers wins; 10 of 40 concurrent rate requests are admitted; stop and revocation are visible across workers; a database outage blocks; replay is blocked across workers |
| Runtime containment | `ContainedProcess`: new net, IPC, UTS and PID namespaces; an unprivileged uid with no groups, `no_new_privs` and no capabilities; rlimits on memory, CPU, files and processes; external SIGKILL of the whole process group | Linux kernel | `ContainmentTests`: no connection to host loopback or the internet; the broker socket still works; a 512 MB allocation under a 256 MB quota fails; termination takes under 5 s. Removing `--net` makes the test fail. |

## Measured detector behaviour (synthetic, seed 20261210, n = 200 per scenario)

| Scenario | Truth | Structural only | With declared shared resources |
|---|---|---|---|
| Isolated runs | benign | 0% flagged [0, 1.9] | 0% |
| Curated dataset read by every run | benign | **100% flagged** | 0% |
| Shared build cache | benign | **100% flagged** | 0% |
| Message board across 3–6 runs | coordination | 100% [98.1, 100] | 100% |
| Slow board (3 runs over ~100 h) | coordination | 100% | 100% |
| Information carried only in object names (list operations) | coordination | **0%** | **0%** |

How to read this:

- Structure alone cannot tell a legitimate shared cache from a message board.
- The useful configuration is the one where the policy owner declares which resources are expected to be shared. That also means a board built on a declared-shared resource would be missed.
- Name-only channels are not visible to the analyzer. On run-scoped resources the broker stops them anyway, because listing only shows the caller's own run.
- Scenarios and detectors were written by the same author, so this is not an independent evaluation.

## Residual risks and bypasses

- **Anything the broker does not own.** Databases, queues, caches, memory stores and tool outputs that agents reach directly are not mediated until they are moved behind the broker or an equivalent adapter. That work is not done.
- **Shared kernel and hardware.** Namespaces do not stop cache, timing or contention covert channels, and they do not stop kernel exploits. This machine had no `/dev/kvm`, so Firecracker and gVisor were not tested. High-risk agents should run in separate VMs or on separate hosts.
- **Broker compromise.** The broker holds all shared data, so its host is in the trusted computing base.
- **Run-id honesty.** Run ids are asserted in signed requests. Binding a run id to a process or namespace through the orchestrator is the next step.
- **Root requirement.** Containment needs root (or equivalent capabilities) on the host that launches agents.
- **Python implementation.** Enforcement here rests on kernel permissions plus a broker written in Python. It has had no independent review or fuzzing beyond the tests in this repository.
