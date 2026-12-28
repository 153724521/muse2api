"""Proxy pool import, assignment, cooldown and rotation regression checks."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

with tempfile.TemporaryDirectory(prefix="muse-proxy-pool-") as home:
    os.environ.update(
        MUSE2API_HOME=home,
        MUSE2API_PROFILE_ROOT=home,
        MUSE2API_KEY="test-only",
        MUSE2API_PROXY_POOL_COOLDOWN="60",
    )
    import app
    from proxy import parse_proxy_pool_text

    parsed = parse_proxy_pool_text(
        "# comment\n"
        "US-1 | http://user:pass@proxy1.example:8080\n"
        "socks5h://user2:p%40ss@proxy2.example:1080\n"
    )
    assert len(parsed) == 2
    assert parsed[0]["label"] == "US-1"
    assert parsed[0]["server"] == "http://proxy1.example:8080"
    assert parsed[1]["username"] == "user2"
    assert parsed[1]["password"] == "p@ss"
    print("PASS: proxy pool text parser")

    imported = app.import_proxy_pool(app.ProxyPoolImportRequest(
        text=(
            "US-1 | http://user:pass@proxy1.example:8080\n"
            "US-2 | socks5h://user2:p%40ss@proxy2.example:1080\n"
        ),
        auto_assign=False,
    ))
    assert imported["added"] == 2 and imported["stats"]["total"] == 2
    rendered = json.dumps(imported)
    assert '"password"' not in rendered and "p@ss" not in rendered
    print("PASS: proxy pool import is redacted and persisted")

    accounts = [
        app.store.add_account({"hatch_sess": f"cookie-{i}"}, f"account-{i}")
        for i in range(2)
    ]
    assigned = app.assign_proxy_pool(app.ProxyPoolAssignRequest(only_missing=True))
    assert assigned["assigned"] == 2, assigned
    for account in accounts:
        stored = app.store.get_account(account["id"])
        assert stored and stored.get("proxy_pool_id")
        assert stored["proxy"]["server"].startswith(("http://", "socks5h://"))
    assert len({app.store.get_account(a["id"])["proxy_pool_id"] for a in accounts}) == 2
    print("PASS: unconfigured accounts receive distinct sticky pool proxies")

    first, second = [app.store.get_account(a["id"]) for a in accounts]
    same_gateway_a = {"proxy": {"server": "http://gateway.example:8080",
                                "username": "session-a", "password": "x"}}
    same_gateway_b = {"proxy": {"server": "http://gateway.example:8080",
                                "username": "session-b", "password": "x"}}
    assert app.store._account_proxy_key(same_gateway_a) != app.store._account_proxy_key(same_gateway_b)
    print("PASS: same gateway with distinct usernames is treated as distinct sessions")

    app.import_proxy_pool(app.ProxyPoolImportRequest(
        text="US-3 | http://proxy3.example:8080\n", auto_assign=False))
    failure = app.store.record_proxy_failure(first["id"], "connect timeout")
    assert failure and failure["fail_count"] == 1
    rotated = app.store.rotate_account_proxy(first["id"])
    assert rotated["rotated"], rotated
    refreshed = app.store.get_account(first["id"])
    assert refreshed["proxy_pool_id"] == rotated["to_proxy_id"]
    assert refreshed["proxy"]["server"] == "http://proxy3.example:8080"
    assert app.store.record_proxy_success(first["id"])
    print("PASS: failed route cools down and account rotates to a healthy unused node")

    app.store.update_account(first["id"], enabled=False)
    cooling_pid = failure["proxy_id"]
    third = app.store.add_account({"hatch_sess": "cookie-cooling"}, "cooling-account")
    cooling_entry = next(p for p in app.store.proxy_pool if p["id"] == cooling_pid)
    app.store.update_account(
        third["id"],
        proxy=app.store._pool_proxy(cooling_entry),
        proxy_pool_id=cooling_pid,
        last_used=1.0,
    )
    app.store.update_account(second["id"], last_used=100.0)
    picked = app.store.pick_account(record_use=False)
    assert picked and picked["id"] == second["id"], picked
    print("PASS: scheduler deprioritizes cooling pool routes")

    app.import_proxy_pool(app.ProxyPoolImportRequest(
        text="US-4 | http://proxy4.example:8080\n", auto_assign=False))
    auto = app.add_account(app.AccountRequest(
        cookies={"hatch_sess": "cookie-auto"}, label="auto-account"))
    assert auto["proxy_pool_assignment"]["assigned"] == 1, auto
    auto_account = app.store.get_account(auto["added"][0]["id"])
    assert auto_account.get("proxy_pool_id")
    print("PASS: new account import auto-assigns an unused pool proxy")

    busy_id = second["id"]
    before_busy = dict(app.store.get_account(busy_id)["proxy"])
    app.ACCOUNT_POOL.busy_accounts.add(busy_id)
    try:
        app.assign_proxy_pool(app.ProxyPoolAssignRequest(
            only_missing=False, overwrite_manual=True))
    finally:
        app.ACCOUNT_POOL.busy_accounts.discard(busy_id)
    assert app.store.get_account(busy_id)["proxy"] == before_busy
    print("PASS: busy accounts are never reassigned while a task owns them")

    assigned_pid = auto_account["proxy_pool_id"]
    try:
        app.store.delete_proxy_pool(assigned_pid)
    except ValueError:
        pass
    else:
        raise AssertionError("assigned proxy deletion must be refused")
    print("PASS: deleting an assigned proxy requires explicit force")

print("ALL PROXY POOL TESTS PASSED")
