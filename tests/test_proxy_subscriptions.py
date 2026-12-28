"""Proxy subscription import, refresh and safety regression checks."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

with tempfile.TemporaryDirectory(prefix="muse-proxy-subscriptions-") as home:
    os.environ.update(
        MUSE2API_HOME=home,
        MUSE2API_PROFILE_ROOT=home,
        MUSE2API_KEY="test-only",
    )
    import app
    import proxy as proxy_module
    from proxy import (MUSE_SUPPORTED_REGION_CODES, ProxySubscriptionError,
                       infer_proxy_region, is_supported_muse_region,
                       parse_proxy_subscription, validate_subscription_url)

    expected_regions = {
        "US", "CA", "MX", "BR",
        "GB", "CH", "NO", "IS", "LI",
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
        "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
        "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        "JP", "KR", "TW", "HK", "SG", "AE", "SA", "QA", "KW", "OM",
        "BH", "IL", "IN", "AU", "NZ", "EU",
    }
    assert MUSE_SUPPORTED_REGION_CODES == expected_regions
    for label, code, supported in (
        ("US-Node", "US", True),
        ("德国 01", "DE", True),
        ("🇯🇵 Tokyo", "JP", True),
        ("South Korea 01", "KR", True),
        ("EU-01", "EU", True),
        ("NO-01", "NO", True),
        ("No.1 Node", "", False),
        ("No", "", False),
        ("Join us", "", False),
        ("North Korea 01", "", False),
        ("Unknown-Node", "", False),
    ):
        inferred = infer_proxy_region(label)
        assert inferred == code, (label, inferred)
        assert is_supported_muse_region(inferred) is supported, label
    assert is_supported_muse_region("UK") and is_supported_muse_region("GB")
    assert is_supported_muse_region("DE") and is_supported_muse_region("EU")
    assert not is_supported_muse_region("RU")
    assert not is_supported_muse_region("CN")
    print("PASS: Muse region allowlist and label inference")

    clash = """proxies:
  - name: US-HTTP
    type: http
    server: proxy-us.example
    port: 8080
    username: user-us
    password: pass-us
  - name: JP-SOCKS
    type: socks5
    server: proxy-jp.example
    port: 1080
  - name: Unsupported-VMess
    type: vmess
    server: proxy-vmess.example
    port: 443
"""
    parsed = parse_proxy_subscription(clash)
    assert len(parsed["items"]) == 2, parsed
    assert parsed["unsupported"] == 1, parsed
    assert parsed["format"] == "clash-yaml"
    assert parsed["items"][0]["server"] == "http://proxy-us.example:8080"
    assert parsed["items"][0]["username"] == "user-us"
    assert parsed["items"][1]["server"] == "socks5://proxy-jp.example:1080"
    print("PASS: Clash YAML subscription parser")

    plain = (
        "SG-1 | socks5h://user:pass@proxy-sg.example:1080#ignored\n"
        "vmess://unsupported-node\n"
        "http://proxy-hk.example:8080\n"
    )
    encoded = base64.b64encode(plain.encode()).decode()
    parsed = parse_proxy_subscription(encoded)
    assert len(parsed["items"]) == 2, parsed
    assert parsed["unsupported"] == 1, parsed
    assert parsed["format"] == "base64+plain"
    assert parsed["items"][0]["label"] == "SG-1"
    assert parsed["items"][1]["server"] == "http://proxy-hk.example:8080"
    print("PASS: Base64 and plain subscription parser")

    sing_box = json.dumps({
        "outbounds": [
            {"type": "socks", "tag": "JSON-SOCKS", "server": "proxy-json.example",
             "server_port": 1080, "username": "u", "password": "p"},
            {"type": "vless", "tag": "Unsupported", "server": "proxy-vless.example",
             "server_port": 443},
        ],
    })
    parsed = parse_proxy_subscription(sing_box)
    assert len(parsed["items"]) == 1, parsed
    assert parsed["items"][0]["server"] == "socks5h://proxy-json.example:1080"
    assert parsed["format"] == "sing-box-json"
    print("PASS: sing-box JSON subscription parser")

    try:
        validate_subscription_url("http://127.0.0.1:8080/subscribe")
    except ProxySubscriptionError:
        pass
    else:
        raise AssertionError("private subscription URL must be rejected by default")
    assert validate_subscription_url(
        "http://127.0.0.1:8080/subscribe", allow_private=True
    ) == "http://127.0.0.1:8080/subscribe"
    print("PASS: subscription URL SSRF validation")

    class SubscriptionHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"socks5h://user:pass@proxy-local.example:1080\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", '"local-v1"')
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), SubscriptionHandler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        local_url = f"http://127.0.0.1:{server.server_address[1]}/subscribe"
        fetched = proxy_module.fetch_proxy_subscription(
            local_url, allow_private=True, max_bytes=4096)
        assert not fetched["not_modified"]
        assert "proxy-local.example" in fetched["content"]
        assert fetched["etag"] == '"local-v1"'
        try:
            proxy_module.fetch_proxy_subscription(
                local_url, allow_private=True, max_bytes=8)
        except ProxySubscriptionError:
            pass
        else:
            raise AssertionError("oversized subscription must be rejected")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
    print("PASS: real subscription HTTP fetch and size cap")

    subscription, created = app.store.upsert_proxy_subscription(
        url="https://sub.example/feed",
        label="Primary",
        interval_minutes=60,
        auto_assign=True,
    )
    assert created
    sid = subscription["id"]
    items = [
        {"label": "US-Node-A", "server": "http://proxy-a.example:8080",
         "username": "a", "password": "pa"},
        {"label": "JP-Node-B", "server": "socks5h://proxy-b.example:1080",
         "username": "b", "password": "pb"},
    ]
    applied = app.store.apply_proxy_subscription(sid, items)
    assert applied["added"] == 2, applied
    assert all(
        sid in entry.get("subscription_ids", [])
        for entry in app.store.proxy_pool
    )
    applied = app.store.apply_proxy_subscription(sid, items)
    assert applied["added"] == 0 and len(app.store.proxy_pool) == 2, applied
    print("PASS: subscription nodes persist and deduplicate")

    unknown = app.store.import_proxy_pool([{
        "label": "Unknown-Node",
        "server": "http://proxy-unknown.example:8080",
        "username": "",
        "password": "",
    }])
    assert unknown["added"] == 1
    account = app.store.add_account({"hatch_sess": "subscription-cookie"}, "sub-account")
    assigned = app.store.assign_proxy_pool(
        account_ids=[account["id"]], only_missing=True, allow_share=False)
    assert assigned["assigned"] == 1, assigned
    old_pid = app.store.get_account(account["id"])["proxy_pool_id"]
    old_entry = next(entry for entry in app.store.proxy_pool if entry["id"] == old_pid)
    assert old_entry["region_supported"] is True, old_entry
    assert old_entry["server"] != "http://proxy-unknown.example:8080"
    changed_items = [dict(item) for item in items]
    for item in changed_items:
        if item["server"] == old_entry["server"]:
            item["password"] = "changed-password"
    app.ACCOUNT_POOL.busy_accounts.add(account["id"])
    try:
        app.store.apply_proxy_subscription(
            sid, changed_items, protected_account_ids=app.ACCOUNT_POOL.busy_accounts)
    finally:
        app.ACCOUNT_POOL.busy_accounts.discard(account["id"])
    assert app.store.get_account(account["id"])["proxy"]["password"] == "pa"
    assert old_entry["account_sync_pending"] is True
    app.store.reconcile_proxy_pool_accounts()
    assert app.store.get_account(account["id"])["proxy"]["password"] == "changed-password"
    assert old_entry["account_sync_pending"] is False
    print("PASS: busy accounts defer subscription credential updates")
    remaining = [item for item in items if item["server"] != old_entry["server"]]
    applied = app.store.apply_proxy_subscription(sid, remaining)
    assert applied["removed"] == 1, applied
    assert account["id"] in applied["orphaned_accounts"], applied
    orphan = next(entry for entry in app.store.proxy_pool if entry["id"] == old_pid)
    assert orphan["enabled"] is False
    assert orphan["last_error"] == "订阅已移除该节点"
    rotated = app.store.rotate_orphaned_proxy_accounts()
    assert rotated and rotated[0]["account_id"] == account["id"], rotated
    assert app.store.get_account(account["id"])["proxy_pool_id"] != old_pid
    print("PASS: removed assigned subscription node is disabled safely")

    app.CFG.proxy_subscription_allow_private = True
    payload = {
        "not_modified": False,
        "content": "US-Fake | http://proxy-fake.example:8080\n",
        "content_type": "text/plain",
        "etag": '"v1"',
        "last_modified": "",
        "userinfo": "upload=1; download=2; total=10",
        "final_url": "https://sub.example/feed",
    }

    def fake_fetch(url, **kwargs):
        return dict(payload)

    app.fetch_proxy_subscription = fake_fetch
    response = app.add_proxy_subscription(app.ProxySubscriptionRequest(
        url="https://sub.example/api",
        label="API Feed",
        interval_minutes=60,
        enabled=True,
        auto_assign=True,
        refresh_now=True,
    ))
    assert response["created"] and response["refresh"]["ok"], response
    api_sid = response["subscription"]["id"]
    assert response["subscription"]["node_count"] == 1
    assert response["subscription"]["url_hint"] == "https://sub.example/…"
    print("PASS: subscription API fetch and node import")

    payload.update({
        "not_modified": True,
        "content": "",
        "etag": '"v1"',
    })
    refreshed = app.refresh_proxy_subscription(api_sid)
    assert refreshed["ok"] and refreshed["not_modified"], refreshed
    print("PASS: conditional subscription refresh")

    payload.update({
        "not_modified": False,
        "content": "JP-Fake | http://proxy-fake-2.example:8080\n",
        "etag": '"v2"',
    })
    refreshed = app.refresh_proxy_subscription(api_sid)
    assert refreshed["ok"] and refreshed["applied"]["added"] == 1, refreshed
    assert any(
        entry.get("server") == "http://proxy-fake-2.example:8080"
        for entry in app.store.list_proxy_pool()["proxies"]
    )
    unknown_entry = next(entry for entry in app.store.proxy_pool
                         if entry["server"] == "http://proxy-unknown.example:8080")
    app.store.update_account(
        account["id"],
        proxy=app.store._pool_proxy(unknown_entry),
        proxy_pool_id=unknown_entry["id"],
    )
    rotated = app.store.rotate_account_proxy(account["id"])
    assert rotated["rotated"] and rotated["to_proxy_id"] != unknown_entry["id"]
    assert app.store.get_account(account["id"])["proxy"]["server"] != unknown_entry["server"]
    print("PASS: subscription refresh replaces pool content")

    original_probe = app._probe_proxy_exit_region
    app._probe_proxy_exit_region = lambda proxy: {
        "region_code": "US",
        "region_supported": True,
        "exit_ip": "203.0.113.10",
        "source": "test",
    }
    try:
        probed = app.probe_proxy_pool_region(unknown_entry["id"])
    finally:
        app._probe_proxy_exit_region = original_probe
    assert probed["ok"] and probed["region_code"] == "US"
    refreshed_unknown = app.store.get_proxy_pool_entry(unknown_entry["id"])
    assert refreshed_unknown["region_supported"] is True
    assert refreshed_unknown["region_source"] == "probe"
    assert refreshed_unknown["exit_ip"] == "203.0.113.10"
    print("PASS: explicit proxy region probe updates allocation metadata")

    next(
        item for item in app.store.proxy_subscriptions if item["id"] == api_sid
    )["next_check_at"] = 0
    due = app.store.due_proxy_subscriptions()
    assert any(item["id"] == api_sid for item in due), due
    print("PASS: due subscription scheduling state")

    # Keep one subscription node bound, then verify deletion protection.
    node = next(entry for entry in app.store.proxy_pool
                if api_sid in (entry.get("subscription_ids") or []))
    app.store.update_account(
        account["id"],
        proxy=app.store._pool_proxy(node),
        proxy_pool_id=node["id"],
    )
    try:
        app.delete_proxy_subscription(api_sid, force=False)
    except app.HTTPException as exc:
        assert exc.status_code == 409
    else:
        raise AssertionError("assigned subscription deletion must be refused")
    print("PASS: assigned subscription deletion protection")

print("ALL PROXY SUBSCRIPTION TESTS PASSED")
