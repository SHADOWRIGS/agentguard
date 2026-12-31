"""Load test: the decision write path on PostgreSQL under concurrent traffic.

Each worker is a gateway replica with its own connection; every request does
what /v1/evaluate does around the database: governor decision on attested
evidence, Ed25519 signature, two vault appends (evidence + decision) on the
tenant's hash chain under the advisory lock. Reports throughput and p50/p95/p99.

    python3 -m audit.load_postgres --dsn postgresql://marshall_x_app:...@host/db --workers 8 --requests 2000
"""

from __future__ import annotations

import argparse
import json
import statistics
import threading
import time
import uuid


def run(dsn: str, workers: int, requests: int, tenants: int = 4) -> dict:
    from marshall_x.gateway.deps import get_governor
    from marshall_x.models import EvidenceBundle, Fact, VaultEventType
    from marshall_x.vault.ed25519_signer import Ed25519VaultSigner
    from marshall_x.vault.pg_store import PostgresVaultStore

    gov = get_governor()
    policy = gov.find_policy("payment.transfer")
    signer = Ed25519VaultSigner()
    run_id = uuid.uuid4().hex[:6]
    lat: list[float] = []
    lock = threading.Lock()
    per = requests // workers

    def worker(w: int) -> None:
        store = PostgresVaultStore(dsn, tenant_id=f"load{run_id}-{w % tenants}")
        mine = []
        for i in range(per):
            t0 = time.perf_counter()
            case = f"case_{w}_{i}"
            facts = [Fact(type="payment_ctx", value={"amount": 100 + i % 50, "verified": True,
                                                     "dual_control": False}, provenance="collector:attested")]
            b = EvidenceBundle(case_id=case, facts=facts)
            b.compute_hash()
            store.append(VaultEventType.EVIDENCE_FIXED, case, {"bundle_hash": b.bundle_hash})
            d = gov.govern(b, [], policy)
            rec = {"case_id": case, "verdict": d.verdict.value, "rule": d.matched_rule}
            sig = signer.sign(rec)
            store.append(VaultEventType.DECISION, case, {**rec, "sig": sig.signature_b64})
            mine.append((time.perf_counter() - t0) * 1000)
        with lock:
            lat.extend(mine)

    t0 = time.perf_counter()
    th = [threading.Thread(target=worker, args=(w,)) for w in range(workers)]
    [t.start() for t in th]
    [t.join() for t in th]
    wall = time.perf_counter() - t0
    s = sorted(lat)
    check = PostgresVaultStore(dsn, tenant_id=f"load{run_id}-0")
    return {"workers": workers, "tenants": tenants, "requests": len(s), "seconds": round(wall, 2),
            "rps": round(len(s) / wall, 1),
            "latency_ms": {"p50": round(statistics.median(s), 2), "p95": round(s[int(.95 * (len(s) - 1))], 2),
                           "p99": round(s[int(.99 * (len(s) - 1))], 2), "max": round(s[-1], 2)},
            "chain_valid_tenant0": check.verify_chain()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--requests", type=int, default=2000)
    ap.add_argument("--tenants", type=int, default=4)
    a = ap.parse_args(argv)
    print(json.dumps(run(a.dsn, a.workers, a.requests, a.tenants), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
