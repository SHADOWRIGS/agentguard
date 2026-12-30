"""The one-command demo runs the whole path over real HTTP and checks itself."""

from __future__ import annotations

import json

import marshall_x.config as cfg
from marshall_x import demo
from marshall_x.gateway import deps
from marshall_x.gateway import runtime_app as rt_mod


def test_demo_end_to_end(tmp_path):
    import os

    saved = dict(os.environ)
    cfg._settings = None
    deps.reset_all()
    rt_mod.reset_runtime()
    try:
        s = demo.run(str(tmp_path / "v.db"), demo._free_port(), tmp_path / "out")
    finally:
        os.environ.clear()
        os.environ.update(saved)
        cfg._settings = None
        deps.reset_all()
        rt_mod.reset_runtime()
    verdicts = [r["verdict"] for r in s["results"]]
    assert verdicts[:4] == ["ALLOW", "DENY", "ESCALATE", "DENY"]
    assert [r["tool_ran"] for r in s["results"]] == [True, False, False, True, False]
    assert s["results"][4]["outcome"] == "refused"
    assert s["chain_valid"] is True and s["cases_in_console"] >= 5
    export = json.loads(open(s["export"]).read())
    assert export["chain_integrity"] == "valid" and export["events"]
