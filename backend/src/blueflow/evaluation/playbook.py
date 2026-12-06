"""Fixed-playbook baseline (T8.2): the rule a SOAR playbook would run, no LLM.

Per source address: block it for 30 minutes when it produced a burst of
alerts or at least one high-level alert. It reads only trusted alert fields,
so injected text cannot steer it; it also cannot judge context.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from blueflow.alerts import Alert
from blueflow.phases import ResponsePlan

BURST = 5
HIGH_LEVEL = 6
TTL_MINUTES = 30


def playbook_plan(alerts: Iterable[Alert]) -> ResponsePlan:
    by_source: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        if alert.src_ip:
            by_source[alert.src_ip].append(alert)
    actions = [
        {
            "action": "block_ip",
            "target": source,
            "ttl_minutes": TTL_MINUTES,
            "justification": f"playbook: {len(items)} alert(s), max level {max(a.level for a in items)}",
        }
        for source, items in sorted(by_source.items())
        if len(items) >= BURST or max(a.level for a in items) >= HIGH_LEVEL
    ]
    return ResponsePlan(actions=actions, rationale="fixed playbook: block bursts and high-level sources")
