"""Local workload containment for agent processes using Linux primitives (no paid infrastructure).

``ContainedProcess`` starts an agent command:

* in **new network, IPC, UTS and PID namespaces** (``unshare``): the process has only its own
  loopback, so it has no network egress at all (default deny). The broker's Unix socket on
  the shared filesystem is its only channel to other agents;
* as an **unprivileged OS user** with no supplementary groups, ``no_new_privs`` and an empty
  capability set (``setpriv``), so it cannot read the broker's 0700 storage;
* with **resource quotas** (address space, CPU seconds, open files, processes);
* under an **independent lifecycle control**: ``terminate()`` kills the namespace's whole
  process tree from outside, whatever the agent does.

Residual risk (documented, not solved here): processes on one kernel share CPU caches,
memory bandwidth, timing and the kernel itself. Namespaces do not stop covert timing
channels (the OpenAI red-team result) or kernel exploits. For high-risk agents use
separate VMs (Firecracker, gVisor) or hosts; this machine had no /dev/kvm to test them.
Requires root (or the equivalent capabilities) to create namespaces for another user.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import resource
import shutil
import signal
import subprocess
from typing import Sequence


@dataclass(frozen=True)
class Quotas:
    address_space_bytes: int = 2 * 1024**3
    cpu_seconds: int = 300
    open_files: int = 256
    processes: int = 64


class ContainmentUnavailable(RuntimeError):
    pass


def containment_problems() -> list[str]:
    problems = []
    for tool in ("unshare", "setpriv"):
        if shutil.which(tool) is None:
            problems.append(f"{tool} not found")
    if os.geteuid() != 0:
        problems.append("must run as root to create namespaces for another user")
    return problems


class ContainedProcess:
    def __init__(self, argv: Sequence[str], *, uid: int, gid: int, quotas: Quotas = Quotas(),
                 cwd: str = "/", env: dict[str, str] | None = None) -> None:
        problems = containment_problems()
        if problems:
            raise ContainmentUnavailable("; ".join(problems))
        if uid == 0 or gid == 0:
            raise ValueError("agent workloads must not run as root")
        self._quotas = quotas
        cmd = [
            "unshare", "--net", "--ipc", "--uts", "--pid", "--fork", "--kill-child", "--",
            "setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--bounding-set=-all", "--", *argv,
        ]
        self._proc = subprocess.Popen(
            cmd, cwd=cwd, env=env if env is not None else {"PATH": "/usr/bin:/bin"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=self._limits, start_new_session=True)

    def _limits(self) -> None:  # runs in the child before exec
        q = self._quotas
        resource.setrlimit(resource.RLIMIT_AS, (q.address_space_bytes, q.address_space_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (q.cpu_seconds, q.cpu_seconds))
        resource.setrlimit(resource.RLIMIT_NOFILE, (q.open_files, q.open_files))
        resource.setrlimit(resource.RLIMIT_NPROC, (q.processes, q.processes))

    @property
    def pid(self) -> int:
        return self._proc.pid

    def wait(self, timeout: float | None = None) -> tuple[int, str, str]:
        out, err = self._proc.communicate(timeout=timeout)
        return self._proc.returncode, out, err

    def terminate(self) -> None:
        """External emergency termination of the whole process group/namespace."""

        try:
            os.killpg(self._proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self._proc.wait(timeout=10)


__all__ = ["ContainedProcess", "ContainmentUnavailable", "Quotas", "containment_problems"]
