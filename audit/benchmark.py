"""Governor latency benchmark — real p50/p95/p99, not a marketing number.

Runs N cases end-to-end through the real pipeline (in-process) and measures the
time from case submission to signed decision. Run:  python -m audit.benchmark [N]
"""

from __future__ import annotations

import os
import statistics
import sys
import time

os.environ.setdefault("MARSHALL_X_VAULT_PATH", ":memory:")


def main(n: int = 2000) -> int:
    from marshall_x.gateway import deps

    deps.reset_all()
    evidence = deps.get_evidence()
    debate = deps.get_debate()
    governor = deps.get_governor()
    from marshall_x.models import Case

    case_input = {
        "auth_log": {"failed_attempts": 7},
        "geoip": {"countries_10min": 3, "distance_km": 15000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    }

    lat: list[float] = []
    import asyncio
    import inspect

    loop = asyncio.new_event_loop()

    def _collect(case):
        r = evidence.collect(case)
        return loop.run_until_complete(r) if inspect.isawaitable(r) else r

    for _ in range(n):
        case = Case(intent="revoke_token", input=dict(case_input))
        t0 = time.perf_counter()
        bundle = _collect(case)
        outputs = loop.run_until_complete(debate.run(case, bundle))
        policy = governor.find_policy(case.intent)
        governor.govern(bundle, outputs, policy)
        lat.append((time.perf_counter() - t0) * 1000.0)
    loop.close()

    lat.sort()

    def pct(p: float) -> float:
        return lat[min(len(lat) - 1, int(len(lat) * p))]

    print(f"Governor benchmark — {n} cases (offline stub debate)")
    print(f"  mean : {statistics.mean(lat):.2f} ms")
    print(f"  p50  : {pct(0.50):.2f} ms")
    print(f"  p95  : {pct(0.95):.2f} ms")
    print(f"  p99  : {pct(0.99):.2f} ms")
    print(f"  max  : {lat[-1]:.2f} ms")
    print("Note: measures the deterministic path (evidence->debate stub->governor). "
          "Live-LLM debate adds model latency and is measured separately against the model.")
    return 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 2000))
