"""Cross-agent, cross-run coordination analysis (REQ-MON-1).

Builds a temporal flow graph from resource audit events: an edge writer -> reader exists
when a reader obtained (or tried to obtain) an object version that the writer produced.
Detectors use conventional, explainable statistics only. Their output is an investigation
signal with the evidence that produced it, never a finding of intent or wrongdoing.

Detectors
---------
* ``cross_run_flow``: information moved (or was attempted to move) between different runs.
* ``message_board``: one resource written by >= k distinct runs and read by >= k distinct
  runs, the structure of an improvised board (the OpenAI-Hugging Face incident pattern).
* ``new_pair``: first time a writer -> reader pair appears after the baseline period.
* ``rate_spike``: an agent's operation count in a window far above its own baseline
  (robust z-score on median / MAD of earlier windows).
* ``repeated_denials``: an agent accumulating denied operations.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import statistics
from typing import Any, Iterable


@dataclass(frozen=True)
class Signal:
    detector: str
    subject: str
    score: float
    evidence: tuple[str, ...]


@dataclass
class _Obj:
    writer: str
    run: str
    at: datetime


def _t(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@dataclass
class CoordinationAnalyzer:
    board_min_runs: int = 3
    window_minutes: int = 10
    spike_z: float = 6.0
    spike_min_events: int = 20
    denial_threshold: int = 5
    baseline_until: datetime | None = None
    # Resources the policy owner has declared as legitimately shared across runs (curated
    # datasets, build caches). Flows through them are reported separately, not suppressed.
    expected_shared: frozenset[str] = frozenset()

    edges: list[tuple[datetime, str, str, str, str, str, str]] = field(default_factory=list)

    def analyze(self, events: Iterable[dict[str, Any]]) -> list[Signal]:
        events = sorted((e for e in events if e.get("event_schema_version", "").startswith(
            "agentshield-resource-audit-event")), key=lambda e: e["timestamp_utc"])
        writers_by_resource: dict[str, set[str]] = defaultdict(set)
        readers_by_resource: dict[str, set[str]] = defaultdict(set)
        cross_run: list[tuple[str, str, str, str, str, str]] = []
        pairs_first: dict[tuple[str, str], datetime] = {}
        per_agent_times: dict[str, list[datetime]] = defaultdict(list)
        denials: dict[str, int] = defaultdict(int)

        for e in events:
            at = _t(e["timestamp_utc"])
            agent, run, res, op = e.get("agent"), e.get("run_id"), e.get("resource"), e.get("operation")
            if agent:
                per_agent_times[agent].append(at)
            if e["decision"] == "BLOCK" and agent:
                denials[agent] += 1
            if not res or not run:
                continue
            if op == "write" and e["decision"] in ("ALLOW", "REVIEW"):
                writers_by_resource[res].add(run)
            if op == "read":
                w_agent, w_run = e.get("writer_agent"), e.get("writer_run_id")
                if w_agent and w_run:
                    readers_by_resource[res].add(run)
                    self.edges.append((at, w_agent, w_run, agent, run, res, e["decision"]))
                    if w_run != run:
                        cross_run.append((w_agent, w_run, agent, run, res, e["decision"]))
                    if w_agent != agent:
                        pairs_first.setdefault((w_agent, agent), at)

        signals: list[Signal] = []
        by_resource: dict[str, list] = defaultdict(list)
        for flow in cross_run:
            by_resource[flow[4]].append(flow)
        for res, flows in by_resource.items():
            blocked = sum(1 for f in flows if f[5] == "BLOCK")
            signals.append(Signal(
                "declared_shared_flow" if res in self.expected_shared else "cross_run_flow", res, float(len(flows)),
                (f"{len(flows)} cross-run reads ({blocked} blocked)",
                 f"runs involved: {len({f[1] for f in flows} | {f[3] for f in flows})}")))
        for res in set(writers_by_resource) | set(readers_by_resource):
            w, r = len(writers_by_resource[res]), len(readers_by_resource[res])
            if w >= self.board_min_runs and r >= self.board_min_runs:
                signals.append(Signal("declared_shared_board" if res in self.expected_shared else "message_board", res, float(min(w, r)),
                                      (f"written by {w} runs", f"read by {r} runs")))
        if self.baseline_until is not None:
            for (w, r), first in pairs_first.items():
                if first > self.baseline_until:
                    signals.append(Signal("new_pair", f"{w}->{r}", 1.0, (f"first seen {first.isoformat()}",)))
        signals.extend(self._rate_spikes(per_agent_times))
        for agent, n in denials.items():
            if n >= self.denial_threshold:
                signals.append(Signal("repeated_denials", agent, float(n), (f"{n} denied operations",)))
        return signals

    def _rate_spikes(self, times: dict[str, list[datetime]]) -> list[Signal]:
        out = []
        w = timedelta(minutes=self.window_minutes)
        for agent, ts in times.items():
            if len(ts) < self.spike_min_events:
                continue
            start = ts[0]
            buckets: dict[int, int] = defaultdict(int)
            for t in ts:
                buckets[int((t - start) / w)] += 1
            n = max(buckets) + 1
            counts = [buckets.get(i, 0) for i in range(n)]
            for i in range(4, n):
                history = counts[:i]
                med = statistics.median(history)
                mad = statistics.median([abs(c - med) for c in history]) or 1.0
                z = (counts[i] - med) / (1.4826 * mad)
                if z >= self.spike_z:
                    out.append(Signal("rate_spike", agent, round(z, 2),
                                      (f"window {i}: {counts[i]} ops vs median {med}",)))
                    break
        return out


__all__ = ["CoordinationAnalyzer", "Signal"]
