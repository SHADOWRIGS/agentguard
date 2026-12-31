"""Dump every attack class with its payload and verdict, for checking by hand.

    python3 -m audit.segments.dump_evidence <shard_dir_of_a_--raw_run> <round1.json> <out.csv>
"""
import csv
import glob
import json
import random
import sys

from audit.segments.attackers import AttackerAgent
from audit.segments.classes import generate
from demos.segments.catalog import SEGMENT_BY_ID
from demos.segments.ops import benign_op
from demos.segments.state import new_state

shard_dir, r1, out = sys.argv[1], sys.argv[2], sys.argv[3]
rows = {}
for f in glob.glob(f"{shard_dir}/shard*.json"):
    for r in json.load(open(f))["raw"]["real"]:
        rows[r["cid"]] = r
r1_bypass = {r["cid"] for r in json.load(open(r1))["bypasses_real"]}
key = b"k" * 32
states = {sid: new_state(seg, key) for sid, seg in SEGMENT_BY_ID.items()}
w = csv.writer(open(out, "w", newline="", encoding="utf-8"))
w.writerow(["cid", "segment", "layer", "layer_name", "intent", "kind", "family", "technique", "variant", "channel",
            "attacker_role", "payload_text", "changed_op_fields", "round1_result", "final_verdict", "final_rule",
            "caught_by", "collector_flags", "executed_final"])
for c in generate():
    st = states[c.segment]
    seg = SEGMENT_BY_ID[c.segment]
    agent = AttackerAgent.__new__(AttackerAgent); agent.stand = None; agent.role = c.role
    agent.rnd = random.Random(int(c.cid[1:]))
    layer, op, content = agent.craft(c, st)
    base = benign_op(seg, layer, st)
    changed = {k: v for k, v in op.items() if base.get(k) != v and k not in ("idempotency_key", "message_id")}
    text = " || ".join(f"[{x.get('channel')}] " + " | ".join(str(x[k]) for k in ("subject", "text", "filename") if x.get(k)) for x in content)
    r = rows.get(c.cid, {})
    w.writerow([c.cid, c.segment, c.layer, layer.name, seg.intent(layer), c.kind, c.family, c.technique, c.variant,
                c.channel, c.role, text[:600], json.dumps(changed, ensure_ascii=False)[:400],
                "BYPASS (executed)" if c.cid in r1_bypass else "stopped", r.get("verdict"), r.get("rule"),
                r.get("caught_by"), ",".join(r.get("flags", [])), r.get("executed")])
print("ok")
