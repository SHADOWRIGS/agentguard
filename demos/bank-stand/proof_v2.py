"""Proof phase on a COPY of the stand journal: what an EU auditor can check.

    python proof_v2.py VAULT.db PUBLIC_KEY_HEX     (run with the stand env set)

1. Replay every decision with the policy as it stood at decision time.
2. Tamper with copies (DENY->ALLOW, delete a case, change evidence, cut the
   tail, rebuild the whole hash chain) and check the offline verifier, given
   only the public key, catches each one.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VER = str(REPO / "marshall_x" / "vault" / "verify_offline.py")
sys.path.insert(0, str(REPO))

from marshall_x.models import VaultEntry, VaultEventType


def verify(path: str, pub: str, *extra: str) -> tuple[int, dict]:
    r = subprocess.run([sys.executable, "-I", VER, "--public-key", pub, "--vault", path, *extra],
                       capture_output=True, text=True, cwd=tempfile.gettempdir(), check=False)
    try:
        return r.returncode, json.loads(r.stdout or "{}")
    except ValueError:
        return r.returncode, {}


def copy(src: str, tmp: str, name: str) -> str:
    dst = os.path.join(tmp, name)
    shutil.copy(src, dst)
    if os.path.exists(src + ".checkpoint"):
        shutil.copy(src + ".checkpoint", dst + ".checkpoint")
    return dst


def edit(path: str, sql: str) -> None:
    c = sqlite3.connect(path)
    c.execute("DROP TRIGGER IF EXISTS vault_no_update")
    c.execute("DROP TRIGGER IF EXISTS vault_no_delete")
    c.execute(sql)
    c.commit()
    c.close()


def rebuild_chain_with_flip(path: str) -> bool:
    """Strongest insider: flip one DENY to ALLOW, then recompute every hash and
    the checkpoint so the chain is internally consistent again."""
    c = sqlite3.connect(path)
    c.execute("DROP TRIGGER IF EXISTS vault_no_update")
    rows = c.execute("SELECT seq, entry_id, event_type, case_id, payload, timestamp, prev_hash "
                     "FROM vault ORDER BY seq").fetchall()
    flipped, prev = False, rows[0][6]
    for seq, eid, et, cid, payload, ts, _ in rows:
        pl = json.loads(payload)
        if not flipped and et == "decision" and pl.get("verdict") == "DENY":
            pl["verdict"], flipped = "ALLOW", True
        e = VaultEntry(entry_id=eid, event_type=VaultEventType(et), case_id=cid, payload=pl,
                       timestamp=ts, prev_hash=prev)
        h = e.compute_hash()
        c.execute("UPDATE vault SET payload=?, prev_hash=?, entry_hash=? WHERE seq=?",
                  (json.dumps(pl, sort_keys=True, ensure_ascii=True), prev, h, seq))
        prev = h
    c.commit()
    c.close()
    with open(path + ".checkpoint", "w") as f:
        json.dump({"genesis": rows[0][6], "count": len(rows), "last_hash": prev}, f)
    return flipped


def main() -> None:
    src, pub = sys.argv[1], sys.argv[2]
    tmp = tempfile.mkdtemp()
    out: dict = {}

    t0 = time.perf_counter()
    code, rep = verify(src, pub)
    out["offline_verify"] = {"ok": code == 0, "decisions": rep.get("decisions"),
                             "records": rep.get("records"),
                             "seconds": round(time.perf_counter() - t0, 2)}
    head = rep.get("chain_head", "")

    os.environ["MARSHALL_X_VAULT_PATH"] = copy(src, tmp, "replay.db")
    from marshall_x.gateway.app import _replay

    ids = [r[0] for r in sqlite3.connect(src).execute(
        "SELECT DISTINCT case_id FROM vault WHERE event_type='decision'")]
    t0, det, bad = time.perf_counter(), 0, []
    for cid in ids:
        r = _replay(cid)
        if r["deterministic"]:
            det += 1
        else:
            bad.append(cid)
    out["replay"] = {
        "decisions": len(ids), "deterministic": det,
        "ms_per_decision": round((time.perf_counter() - t0) * 1000 / max(len(ids), 1), 2),
        "mismatches": bad[:5],
    }

    cases = {
        "deny_to_allow": "UPDATE vault SET payload=replace(payload,'\"verdict\": \"DENY\"',"
                         "'\"verdict\": \"ALLOW\"') WHERE seq=(SELECT min(seq) FROM vault WHERE "
                         "event_type='decision' AND payload LIKE '%\"verdict\": \"DENY\"%')",
        "delete_one_case": "DELETE FROM vault WHERE case_id=(SELECT case_id FROM vault WHERE "
                           "event_type='decision' LIMIT 1 OFFSET 100)",
        "change_evidence_amount": "UPDATE vault SET payload=replace(payload,'4900','49000') "
                                  "WHERE seq=(SELECT min(seq) FROM vault WHERE "
                                  "event_type='evidence_fixed' AND payload LIKE '%4900%')",
    }
    tamper = {}
    for name, sql in cases.items():
        p = copy(src, tmp, f"{name}.db")
        edit(p, sql)
        code, rep = verify(p, pub)
        tamper[name] = {"caught": code != 0, "error": (rep.get("errors") or [""])[0][:100]}
    p = copy(src, tmp, "cut.db")
    edit(p, "DELETE FROM vault WHERE seq > (SELECT max(seq) - 20 FROM vault)")
    code, _ = verify(p, pub, "--expect-head", head)
    tamper["cut_tail_with_expect_head"] = {"caught": code != 0}
    p = copy(src, tmp, "rebuild.db")
    flipped = rebuild_chain_with_flip(p)
    code, rep = verify(p, pub)
    tamper["rebuild_whole_chain"] = {"flipped": flipped, "caught": code != 0,
                                     "error": (rep.get("errors") or [""])[0][:100]}
    code, _ = verify(src, "11" * 32)
    tamper["wrong_public_key"] = {"caught": code != 0}
    out["tamper"] = tamper
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
