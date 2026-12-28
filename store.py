"""账号池与任务存储（JSON 落盘，原子写）。"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit

from proxy import (infer_proxy_region, is_supported_muse_region,
                   normalize_region_code, public_proxy)

_LOCK = threading.RLock()

# 登录会话存在性检查；可用性仍须经上游认证（与 engine 一致）
# hatch_vml 是可选工作区令牌，缺失不能据此拒绝会话导入
ESSENTIAL_COOKIES = ("hatch_sess",)
ONE_TAP_COOKIE = "__Host-hatch_one_tap"
DEVICE_COOKIE = "hatch_native_auth_device"

# 登录态瞬时握手 cookie（仅在 /api/auth/native/* 10 分钟窗口内使用，落盘保存会残留负有效期垃圾）
EPHEMERAL_AUTH_COOKIES = frozenset({
    "hatch_native_auth_csrf",
    "hatch_native_auth_state",
    "hatch_native_auth_temp",
    "hatch_native_auth_save_login",
    "hatch_native_auth_provider_sso",
    "hatch_native_auth_provider_disclosure",
    "hatch_native_auth_provider_completion",
    "oauth_csrf_token",
    "hatch_post_login_oauth_url",
})

# One-Tap 静默免密续签提前量：
#   - hatch_sess 寿命 30 天（/api/session 仅续签 48h hatch_vml，不延长 hatch_sess），剩 <15 天提前续签
#   - hatch_native_auth_device 寿命 30 天，剩 <15 天提前续签
#   - __Host-hatch_one_tap 寿命 90 天，剩 <30 天提前续签
SESS_RENEW_THRESHOLD = 15 * 86400
DEVICE_RENEW_THRESHOLD = 15 * 86400
ONETAP_RENEW_THRESHOLD = 30 * 86400


def _is_pos(v) -> bool:
    try:
        return int(v) > 0
    except (TypeError, ValueError):
        return False


def clean_auth_cookies(cookies: dict | None,
                       cookies_exp: dict | None = None) -> tuple[dict, dict]:
    """清理瞬时认证握手 cookie 与无效过期时间戳，保留有效业务及免密续签凭据。"""
    ck = {k: v for k, v in (cookies or {}).items()
          if v and k not in EPHEMERAL_AUTH_COOKIES}
    ce = {k: int(v) for k, v in (cookies_exp or {}).items()
          if _is_pos(v) and k not in EPHEMERAL_AUTH_COOKIES}
    return ck, ce


def needs_one_tap_renewal(cookies: dict | None,
                          cookies_exp: dict | None = None,
                          now: float | None = None) -> bool:
    """判断账号是否具备 __Host-hatch_one_tap 且已进入静默免密续签窗口。"""
    ck = cookies or {}
    if not ck.get(ONE_TAP_COOKIE):
        return False
    ce = cookies_exp or {}
    now_ts = int(time.time() if now is None else now)
    ot_exp = ce.get(ONE_TAP_COOKIE)
    if _is_pos(ot_exp) and int(ot_exp) <= now_ts:
        return False
    if not ck.get("hatch_sess"):
        return True
    sess_exp = ce.get("hatch_sess")
    if _is_pos(sess_exp) and (int(sess_exp) - now_ts) < SESS_RENEW_THRESHOLD:
        return True
    dev_exp = ce.get(DEVICE_COOKIE)
    if ck.get(DEVICE_COOKIE) and _is_pos(dev_exp) and (int(dev_exp) - now_ts) < DEVICE_RENEW_THRESHOLD:
        return True
    if _is_pos(ot_exp) and (int(ot_exp) - now_ts) < ONETAP_RENEW_THRESHOLD:
        return True
    return False


# hatch_vml 固定约 2 天（由 /api/session 续签），hatch_sess 固定 30 天（由 One-Tap 免密续签）。
# 账号实际可用截止时间取决于两者中较早到期的一条，避免 hatch_sess 临期时仍虚报「剩 48 小时」。
VML_TTL = 2 * 86400


def min_expiry(cookies_exp: dict | None) -> int | None:
    """核心 cookie 里最早过期的那个（通用兜底，不区分哪条决定寿命）。"""
    if not cookies_exp:
        return None
    vals = []
    for name in ESSENTIAL_COOKIES:
        v = cookies_exp.get(name)
        try:
            v = int(v)
        except (TypeError, ValueError):
            continue
        if v > 0:
            vals.append(v)
    if not vals:
        for v in cookies_exp.values():
            try:
                v = int(v)
            except (TypeError, ValueError):
                continue
            if v > 0:
                vals.append(v)
    return min(vals) if vals else None


def account_expiry(cookies_exp: dict | None,
                   base_ts: int | None = None) -> int | None:
    """账号实际失效时间。

    优先级：
      1) hatch_vml 的真实 expires（最准）；
      2) 拿不到就用 base_ts(导入/同步时刻) + VML_TTL 估算 —— 因为寿命就是 2 天；
      3) 都没有再退回核心 cookie 最早过期。
    """
    ce = cookies_exp or {}
    vml = ce.get("hatch_vml")
    sess = ce.get("hatch_sess")
    if _is_pos(vml):
        exp = int(vml)
    elif base_ts:
        exp = int(base_ts) + VML_TTL
    else:
        exp = min_expiry(ce)
    if _is_pos(sess):
        sess_ts = int(sess)
        exp = min(exp, sess_ts) if exp is not None else sess_ts
    return exp


def _read(path: str, default):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return default


def _write(path: str, obj):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self._last_task_disk_write = 0.0
        self.accounts: list[dict] = _read(cfg.accounts_file, [])
        for a in self.accounts:
            ck, ce = clean_auth_cookies(a.get("cookies"), a.get("cookies_exp"))
            a["cookies"] = ck
            a["cookies_exp"] = ce
            if _is_pos(ce.get("hatch_vml")) or _is_pos(ce.get("hatch_sess")):
                a["expires_at"] = account_expiry(
                    ce, a.get("expiry_anchor") or a.get("created_at"))
        self.tasks: dict[str, dict] = _read(cfg.tasks_file, {})
        raw_pool = _read(cfg.proxy_pool_file, [])
        self.proxy_pool: list[dict] = raw_pool if isinstance(raw_pool, list) else []
        for entry in self.proxy_pool:
            if not isinstance(entry, dict):
                continue
            entry.setdefault("id", "px_" + uuid.uuid4().hex[:12])
            entry.setdefault("label", "")
            entry.setdefault("username", "")
            entry.setdefault("password", "")
            entry.setdefault("enabled", True)
            entry.setdefault("created_at", int(time.time()))
            entry.setdefault("last_used", None)
            entry.setdefault("use_count", 0)
            entry.setdefault("fail_count", 0)
            entry.setdefault("cooldown_until", 0)
            entry.setdefault("last_error", "")
            entry.setdefault("last_ok", None)
            entry.setdefault("last_checked_at", None)
            entry.setdefault("manual", True)
            entry.setdefault("subscription_ids", [])
            entry.setdefault("account_sync_pending", False)
            entry.setdefault("account_sync_note", "")
            entry.setdefault("region_code", "")
            entry.setdefault("region_source", "")
            entry.setdefault("region_checked_at", None)
            entry.setdefault("region_error", "")
            entry.setdefault("exit_ip", "")
            if not entry.get("region_code"):
                inferred = infer_proxy_region(entry.get("label") or "")
                if inferred:
                    entry["region_code"] = inferred
                    entry["region_source"] = "label"
            else:
                entry["region_code"] = (
                    normalize_region_code(entry.get("region_code"))
                    or str(entry.get("region_code") or "").strip().upper()
                )
            entry["region_supported"] = is_supported_muse_region(
                entry.get("region_code"))
        self.proxy_pool = [p for p in self.proxy_pool
                           if isinstance(p, dict) and p.get("server")]
        raw_subscriptions = _read(cfg.proxy_subscriptions_file, [])
        self.proxy_subscriptions: list[dict] = (
            raw_subscriptions if isinstance(raw_subscriptions, list) else []
        )
        for subscription in self.proxy_subscriptions:
            if not isinstance(subscription, dict):
                continue
            subscription.setdefault("id", "sub_" + uuid.uuid4().hex[:12])
            subscription.setdefault("label", subscription.get("url") or "subscription")
            subscription.setdefault("url", "")
            subscription.setdefault("enabled", True)
            subscription.setdefault("auto_assign", True)
            subscription.setdefault(
                "interval_minutes",
                max(5, int(getattr(cfg, "proxy_subscription_refresh", 3600) or 3600) // 60),
            )
            subscription.setdefault("created_at", int(time.time()))
            subscription.setdefault("updated_at", subscription["created_at"])
            subscription.setdefault("last_checked_at", None)
            subscription.setdefault("last_success_at", None)
            subscription.setdefault("next_check_at", 0)
            subscription.setdefault("last_error", "")
            subscription.setdefault("node_count", 0)
            subscription.setdefault("last_added", 0)
            subscription.setdefault("last_updated", 0)
            subscription.setdefault("last_removed", 0)
            subscription.setdefault("last_unsupported", 0)
            subscription.setdefault("last_invalid", 0)
            subscription.setdefault("last_format", "")
            subscription.setdefault("userinfo", "")
            subscription.setdefault("etag", "")
            subscription.setdefault("last_modified", "")
        self.proxy_subscriptions = [
            subscription for subscription in self.proxy_subscriptions
            if isinstance(subscription, dict) and subscription.get("url")
        ]
        self.seed_video_history_from_tasks()

    # ---------- 账号 ----------
    def add_account(self, cookies: dict, label: str = "",
                    cookies_exp: dict | None = None) -> dict:
        with _LOCK:
            aid = uuid.uuid4().hex[:12]
            ck, exp = clean_auth_cookies(cookies, cookies_exp)
            now = int(time.time())
            acc = {"id": aid, "label": label or aid, "cookies": ck,
                   "cookies_exp": exp, "expires_at": account_expiry(exp, now),
                   "expiry_anchor": None,
                   "enabled": True, "created_at": now,
                   "last_used": None, "last_keepalive": None, "use_count": 0,
                   "ok": None, "note": "", "synced_at": None}
            self.accounts.append(acc)
            _write(self.cfg.accounts_file, self.accounts)
            return acc

    @staticmethod
    def public_account(account: dict) -> dict:
        item = {k: v for k, v in account.items() if k not in ("cookies", "proxy")}
        item["proxy"] = public_proxy(account.get("proxy"))
        item["cookie_count"] = len(account.get("cookies", {}))
        return item

    def list_accounts(self) -> list[dict]:
        with _LOCK:
            now = int(time.time())
            out = []
            for a in self.accounts:
                item = self.public_account(a)
                ck = a.get("cookies") or {}
                ce = a.get("cookies_exp") or {}
                if _is_pos(ce.get("hatch_vml")) or _is_pos(ce.get("hatch_sess")):
                    item["expires_at"] = account_expiry(
                        ce, a.get("expiry_anchor") or a.get("created_at"))
                item["vml_expires_at"] = int(ce["hatch_vml"]) if _is_pos(ce.get("hatch_vml")) else None
                item["sess_expires_at"] = int(ce["hatch_sess"]) if _is_pos(ce.get("hatch_sess")) else None
                item["onetap_expires_at"] = int(ce[ONE_TAP_COOKIE]) if _is_pos(ce.get(ONE_TAP_COOKIE)) else None
                item["device_expires_at"] = int(ce[DEVICE_COOKIE]) if _is_pos(ce.get(DEVICE_COOKIE)) else None
                item["one_tap_ready"] = bool(ck.get(ONE_TAP_COOKIE)) and (
                    not _is_pos(ce.get(ONE_TAP_COOKIE)) or int(ce[ONE_TAP_COOKIE]) > now
                )
                item["one_tap_due"] = needs_one_tap_renewal(ck, ce, now)
                item["cookie_count"] = len(ck)
                item["essential_ok"] = all(ck.get(n) for n in ESSENTIAL_COOKIES)
                # 有效期是 hatch_vml 的实测 expires，还是按「2 天寿命」推算的
                item["expires_estimated"] = not _is_pos(ce.get("hatch_vml"))
                vts = self._prune_video_ts(a, now)
                v_until = int(a.get("video_cooldown_until") or 0)
                item["video_24h_count"] = len(vts)
                item["video_next_slot_at"] = (min(vts) + 86400) if vts else None
                item["video_cooldown_until"] = v_until if v_until > now else None
                item["video_cooldown_left"] = max(0, v_until - now)
                item["video_cooldown_reason"] = (a.get("video_cooldown_reason") or "") if v_until > now else ""
                out.append(item)
            return out

    def delete_account(self, aid: str) -> bool:
        with _LOCK:
            n = len(self.accounts)
            self.accounts = [a for a in self.accounts if a["id"] != aid]
            _write(self.cfg.accounts_file, self.accounts)
            return len(self.accounts) != n

    # ---------- 代理池 ----------
    def _write_proxy_pool(self):
        _write(self.cfg.proxy_pool_file, self.proxy_pool)

    def _write_proxy_subscriptions(self):
        _write(self.cfg.proxy_subscriptions_file, self.proxy_subscriptions)

    @staticmethod
    def _pool_proxy(entry: dict) -> dict:
        return {"server": entry["server"], "username": entry.get("username", ""),
                "password": entry.get("password", "")}

    @staticmethod
    def _pool_identity(server: str, username: str = "") -> tuple[str, str]:
        return str(server or "").strip().lower(), str(username or "")

    @staticmethod
    def _apply_label_region(entry: dict, label: str,
                            clear_unknown: bool = False) -> bool:
        if entry.get("region_source") == "probe":
            return False
        inferred = infer_proxy_region(label)
        if inferred:
            changed = entry.get("region_code") != inferred
            entry["region_code"] = inferred
            entry["region_source"] = "label"
            entry["region_supported"] = is_supported_muse_region(inferred)
            entry["region_error"] = ""
            return changed
        if clear_unknown and entry.get("region_source") == "label":
            changed = bool(entry.get("region_code"))
            entry["region_code"] = ""
            entry["region_source"] = ""
            entry["region_supported"] = False
            return changed
        return False

    def list_proxy_pool(self) -> dict:
        with _LOCK:
            now = int(time.time())
            subscription_labels = {
                subscription["id"]: subscription.get("label") or subscription["id"]
                for subscription in self.proxy_subscriptions
            }
            assignments: dict[str, list[dict]] = {}
            for account in self.accounts:
                pid = account.get("proxy_pool_id")
                if pid:
                    assignments.setdefault(pid, []).append({
                        "id": account["id"],
                        "label": account.get("label") or account["id"],
                        "enabled": bool(account.get("enabled", True)),
                    })
            proxies = []
            for entry in self.proxy_pool:
                cooldown_left = max(0, int(entry.get("cooldown_until") or 0) - now)
                healthy = (bool(entry.get("enabled", True))
                           and cooldown_left == 0
                           and entry.get("region_supported") is True)
                proxies.append({
                    "id": entry["id"],
                    "label": entry.get("label") or entry["id"],
                    "server": entry.get("server", ""),
                    "username": entry.get("username", ""),
                    "has_password": bool(entry.get("password")),
                    "enabled": bool(entry.get("enabled", True)),
                    "created_at": entry.get("created_at"),
                    "last_used": entry.get("last_used"),
                    "use_count": int(entry.get("use_count") or 0),
                    "fail_count": int(entry.get("fail_count") or 0),
                    "cooldown_until": int(entry.get("cooldown_until") or 0),
                    "cooldown_left": cooldown_left,
                    "last_error": entry.get("last_error") or "",
                    "last_ok": entry.get("last_ok"),
                    "last_checked_at": entry.get("last_checked_at"),
                    "healthy": healthy,
                    "manual": bool(entry.get("manual", True)),
                    "subscription_ids": list(entry.get("subscription_ids") or []),
                    "subscription_labels": [
                        subscription_labels[sid]
                        for sid in (entry.get("subscription_ids") or [])
                        if sid in subscription_labels
                    ],
                    "region_code": entry.get("region_code") or "",
                    "region_supported": bool(entry.get("region_supported")),
                    "region_source": entry.get("region_source") or "",
                    "region_checked_at": entry.get("region_checked_at"),
                    "region_error": entry.get("region_error") or "",
                    "exit_ip": entry.get("exit_ip") or "",
                    "assigned_accounts": assignments.get(entry["id"], []),
                })
            stats = {
                "total": len(proxies),
                "enabled": sum(1 for p in proxies if p["enabled"]),
                "healthy": sum(1 for p in proxies if p["healthy"]),
                "cooling": sum(1 for p in proxies if p["cooldown_left"] > 0),
                "assigned": sum(1 for p in proxies if p["assigned_accounts"]),
                "supported_regions": sum(1 for p in proxies if p["region_supported"]),
            }
            return {"proxies": proxies, "stats": stats}

    def get_proxy_pool_entry(self, pid: str) -> dict | None:
        with _LOCK:
            entry = next((item for item in self.proxy_pool
                          if item["id"] == pid), None)
            return dict(entry) if entry else None

    @staticmethod
    def _public_subscription(subscription: dict, now: int | None = None) -> dict:
        now = int(time.time() if now is None else now)
        parsed = urlsplit(str(subscription.get("url") or ""))
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            host = f"{host}:{port}"
        url_hint = f"{parsed.scheme}://{host}/…" if host else ""
        return {
            "id": subscription["id"],
            "label": subscription.get("label") or subscription["id"],
            "url_hint": url_hint,
            "enabled": bool(subscription.get("enabled", True)),
            "auto_assign": bool(subscription.get("auto_assign", True)),
            "interval_minutes": int(subscription.get("interval_minutes") or 60),
            "created_at": subscription.get("created_at"),
            "updated_at": subscription.get("updated_at"),
            "last_checked_at": subscription.get("last_checked_at"),
            "last_success_at": subscription.get("last_success_at"),
            "next_check_at": int(subscription.get("next_check_at") or 0),
            "refresh_due": bool(
                subscription.get("enabled", True)
                and int(subscription.get("next_check_at") or 0) <= now
            ),
            "last_error": subscription.get("last_error") or "",
            "node_count": int(subscription.get("node_count") or 0),
            "last_added": int(subscription.get("last_added") or 0),
            "last_updated": int(subscription.get("last_updated") or 0),
            "last_removed": int(subscription.get("last_removed") or 0),
            "last_unsupported": int(subscription.get("last_unsupported") or 0),
            "last_invalid": int(subscription.get("last_invalid") or 0),
            "last_format": subscription.get("last_format") or "",
            "userinfo": subscription.get("userinfo") or "",
        }

    def list_proxy_subscriptions(self) -> dict:
        with _LOCK:
            now = int(time.time())
            subscriptions = [
                self._public_subscription(subscription, now)
                for subscription in self.proxy_subscriptions
            ]
            return {
                "subscriptions": subscriptions,
                "stats": {
                    "total": len(subscriptions),
                    "enabled": sum(1 for item in subscriptions if item["enabled"]),
                    "errors": sum(1 for item in subscriptions if item["last_error"]),
                    "nodes": sum(item["node_count"] for item in subscriptions),
                },
            }

    def get_proxy_subscription(self, sid: str) -> dict | None:
        with _LOCK:
            subscription = next(
                (item for item in self.proxy_subscriptions if item["id"] == sid), None)
            return dict(subscription) if subscription else None

    def upsert_proxy_subscription(self, *, url: str, label: str = "",
                                  interval_minutes: int | None = None,
                                  enabled: bool = True,
                                  auto_assign: bool = True) -> tuple[dict, bool]:
        with _LOCK:
            now = int(time.time())
            existing = next(
                (item for item in self.proxy_subscriptions
                 if item.get("url") == url), None)
            default_interval = max(
                5, int(getattr(self.cfg, "proxy_subscription_refresh", 3600) or 3600) // 60)
            interval = max(5, min(10080, int(interval_minutes or default_interval)))
            if existing:
                changed = False
                if label and existing.get("label") != label:
                    existing["label"] = label
                    changed = True
                if existing.get("enabled", True) != enabled:
                    existing["enabled"] = enabled
                    changed = True
                if existing.get("auto_assign", True) != auto_assign:
                    existing["auto_assign"] = auto_assign
                    changed = True
                if int(existing.get("interval_minutes") or 0) != interval:
                    existing["interval_minutes"] = interval
                    changed = True
                if changed:
                    existing["updated_at"] = now
                    self._write_proxy_subscriptions()
                return dict(existing), False
            parsed = urlsplit(url)
            subscription = {
                "id": "sub_" + uuid.uuid4().hex[:12],
                "label": label or parsed.hostname or "subscription",
                "url": url,
                "enabled": bool(enabled),
                "auto_assign": bool(auto_assign),
                "interval_minutes": interval,
                "created_at": now,
                "updated_at": now,
                "last_checked_at": None,
                "last_success_at": None,
                "next_check_at": 0,
                "last_error": "",
                "node_count": 0,
                "last_added": 0,
                "last_updated": 0,
                "last_removed": 0,
                "last_unsupported": 0,
                "last_invalid": 0,
                "last_format": "",
                "userinfo": "",
                "etag": "",
                "last_modified": "",
            }
            self.proxy_subscriptions.append(subscription)
            self._write_proxy_subscriptions()
            return dict(subscription), True

    def update_proxy_subscription(self, sid: str, **fields) -> dict | None:
        allowed = {"label", "url", "interval_minutes", "enabled", "auto_assign"}
        with _LOCK:
            subscription = next(
                (item for item in self.proxy_subscriptions if item["id"] == sid), None)
            if not subscription:
                return None
            changed = False
            if "url" in fields and fields["url"]:
                url = str(fields["url"]).strip()
                if url != subscription.get("url"):
                    duplicate = next(
                        (item for item in self.proxy_subscriptions
                         if item["id"] != sid and item.get("url") == url), None)
                    if duplicate:
                        raise ValueError("该订阅链接已存在")
                    subscription["url"] = url
                    subscription["etag"] = ""
                    subscription["last_modified"] = ""
                    subscription["next_check_at"] = 0
                    subscription["last_error"] = ""
                    changed = True
            for key in allowed - {"url"}:
                if key not in fields or fields[key] is None:
                    continue
                value = fields[key]
                if key == "interval_minutes":
                    value = max(5, min(10080, int(value)))
                elif key in ("enabled", "auto_assign"):
                    value = bool(value)
                elif key == "label":
                    value = str(value).strip()
                if subscription.get(key) != value:
                    subscription[key] = value
                    changed = True
            if changed:
                subscription["updated_at"] = int(time.time())
                self._write_proxy_subscriptions()
            return dict(subscription)

    def mark_proxy_subscription_refresh(self, sid: str, *, ok: bool, error: str = "",
                                        node_count: int | None = None,
                                        added: int = 0, updated: int = 0,
                                        removed: int = 0, unsupported: int = 0,
                                        invalid: int = 0, fmt: str = "",
                                        etag: str | None = None,
                                        last_modified: str | None = None,
                                        userinfo: str | None = None,
                                        not_modified: bool = False) -> dict | None:
        with _LOCK:
            subscription = next(
                (item for item in self.proxy_subscriptions if item["id"] == sid), None)
            if not subscription:
                return None
            now = int(time.time())
            subscription["last_checked_at"] = now
            if ok:
                subscription["last_success_at"] = now
                subscription["last_error"] = ""
                interval = max(5, int(subscription.get("interval_minutes") or 60))
                subscription["next_check_at"] = now + interval * 60
                if not not_modified:
                    if node_count is not None:
                        subscription["node_count"] = int(node_count)
                    subscription["last_added"] = int(added)
                    subscription["last_updated"] = int(updated)
                    subscription["last_removed"] = int(removed)
                    subscription["last_unsupported"] = int(unsupported)
                    subscription["last_invalid"] = int(invalid)
                    subscription["last_format"] = str(fmt or "")
                if etag is not None:
                    subscription["etag"] = str(etag or "")
                if last_modified is not None:
                    subscription["last_modified"] = str(last_modified or "")
                if userinfo is not None:
                    subscription["userinfo"] = str(userinfo or "")[:500]
            else:
                subscription["last_error"] = str(error or "订阅刷新失败")[:300]
                interval = max(5, int(subscription.get("interval_minutes") or 60))
                subscription["next_check_at"] = now + max(60, min(interval * 60, 300))
            self._write_proxy_subscriptions()
            return dict(subscription)

    def due_proxy_subscriptions(self, now: int | None = None) -> list[dict]:
        current = int(time.time() if now is None else now)
        with _LOCK:
            return [
                dict(subscription) for subscription in self.proxy_subscriptions
                if subscription.get("enabled", True)
                and int(subscription.get("next_check_at") or 0) <= current
            ]

    def delete_proxy_subscription(self, sid: str, force: bool = False) -> bool:
        with _LOCK:
            subscription = next(
                (item for item in self.proxy_subscriptions if item["id"] == sid), None)
            if not subscription:
                return False
            exclusive = [
                entry for entry in self.proxy_pool
                if sid in (entry.get("subscription_ids") or [])
                and not entry.get("manual", True)
                and len(entry.get("subscription_ids") or []) == 1
            ]
            assigned = [
                account for account in self.accounts
                if account.get("proxy_pool_id") in {entry["id"] for entry in exclusive}
            ]
            if assigned and not force:
                raise ValueError("该订阅的节点仍被账号使用，请先轮换或强制删除")
            if force:
                for account in assigned:
                    account["proxy"] = {}
                    account["proxy_pool_id"] = ""
                    account["enabled"] = False
                    account["ok"] = None
                    account["proxy_status"] = {}
                    account["note"] = "代理订阅已删除；为避免直连，账号已禁用"
                if assigned:
                    _write(self.cfg.accounts_file, self.accounts)
            remove_ids = {entry["id"] for entry in exclusive}
            self.proxy_pool = [
                entry for entry in self.proxy_pool
                if entry["id"] not in remove_ids
            ]
            for entry in self.proxy_pool:
                subscription_ids = entry.get("subscription_ids") or []
                if sid in subscription_ids:
                    entry["subscription_ids"] = [
                        item for item in subscription_ids if item != sid
                    ]
            self.proxy_subscriptions = [
                item for item in self.proxy_subscriptions if item["id"] != sid
            ]
            self._write_proxy_pool()
            self._write_proxy_subscriptions()
            return True

    def _upsert_proxy_pool_items(self, items: list[dict],
                                 subscription_id: str = "",
                                 protected_account_ids: set[str] | list[str] | None = None
                                 ) -> dict:
        with _LOCK:
            by_key = {self._pool_identity(p.get("server"), p.get("username")): p
                      for p in self.proxy_pool}
            added = updated = 0
            accounts_changed = False
            now = int(time.time())
            for item in items:
                server = str(item.get("server") or "").strip()
                username = str(item.get("username") or "")
                password = str(item.get("password") or "")
                label = str(item.get("label") or "").strip()
                if not server:
                    continue
                key = self._pool_identity(server, username)
                existing = by_key.get(key)
                if existing:
                    changed = False
                    label_changed = bool(
                        label and existing.get("label") != label)
                    if subscription_id:
                        source_ids = existing.setdefault("subscription_ids", [])
                        if subscription_id not in source_ids:
                            source_ids.append(subscription_id)
                            changed = True
                        if existing.get("password") != password:
                            existing["password"] = password
                            existing["fail_count"] = 0
                            existing["cooldown_until"] = 0
                            existing["last_error"] = ""
                            accounts_changed |= self._sync_pool_account_proxy(
                                existing, "订阅节点认证已更新，请重新测试",
                                protected_account_ids)
                            changed = True
                        if label and existing.get("label") != label:
                            existing["label"] = label
                            changed = True
                        if label:
                            changed |= self._apply_label_region(
                                existing, label,
                                clear_unknown=label_changed)
                        if not existing.get("enabled", True):
                            existing["enabled"] = True
                            existing["cooldown_until"] = 0
                            existing["last_error"] = ""
                            changed = True
                    else:
                        existing["manual"] = True
                        if password and existing.get("password") != password:
                            existing["password"] = password
                            accounts_changed |= self._sync_pool_account_proxy(
                                existing, "代理池节点认证已更新，请重新测试",
                                protected_account_ids)
                            changed = True
                        if label and existing.get("label") != label:
                            existing["label"] = label
                            changed = True
                        if label:
                            changed |= self._apply_label_region(
                                existing, label,
                                clear_unknown=label_changed)
                        if not existing.get("enabled", True):
                            existing["enabled"] = True
                            changed = True
                        if int(existing.get("cooldown_until") or 0) > now:
                            existing["cooldown_until"] = 0
                            existing["last_error"] = ""
                            changed = True
                    if changed:
                        updated += 1
                    continue
                explicit_region = normalize_region_code(item.get("region_code"))
                region_code = explicit_region or infer_proxy_region(label)
                entry = {
                    "id": "px_" + uuid.uuid4().hex[:12],
                    "label": label or f"proxy-{len(self.proxy_pool) + 1}",
                    "server": server,
                    "username": username,
                    "password": password,
                    "enabled": True,
                    "created_at": now,
                    "last_used": None,
                    "use_count": 0,
                    "fail_count": 0,
                    "cooldown_until": 0,
                    "last_error": "",
                    "last_ok": None,
                    "last_checked_at": None,
                    "manual": not bool(subscription_id),
                    "subscription_ids": [subscription_id] if subscription_id else [],
                    "account_sync_pending": False,
                    "account_sync_note": "",
                    "region_code": region_code,
                    "region_supported": is_supported_muse_region(region_code),
                    "region_source": ("probe" if explicit_region
                                      else ("label" if region_code else "")),
                    "region_checked_at": None,
                    "region_error": "",
                    "exit_ip": "",
                }
                self.proxy_pool.append(entry)
                by_key[key] = entry
                added += 1
            self._write_proxy_pool()
            if accounts_changed:
                _write(self.cfg.accounts_file, self.accounts)
            return {"added": added, "updated": updated, "total": len(self.proxy_pool)}

    def import_proxy_pool(self, items: list[dict],
                          protected_account_ids: set[str] | list[str] | None = None
                          ) -> dict:
        return self._upsert_proxy_pool_items(
            items, protected_account_ids=protected_account_ids)

    def apply_proxy_subscription(self, sid: str, items: list[dict],
                                 protected_account_ids: set[str] | list[str] | None = None
                                 ) -> dict:
        with _LOCK:
            subscription = next(
                (item for item in self.proxy_subscriptions if item["id"] == sid), None)
            if not subscription:
                raise ValueError("代理订阅不存在")
            result = self._upsert_proxy_pool_items(
                items, subscription_id=sid,
                protected_account_ids=protected_account_ids)
            desired = {
                self._pool_identity(item.get("server"), item.get("username"))
                for item in items if item.get("server")
            }
            removed = 0
            orphaned_accounts = []
            for entry in list(self.proxy_pool):
                source_ids = list(entry.get("subscription_ids") or [])
                if sid not in source_ids:
                    continue
                key = self._pool_identity(entry.get("server"), entry.get("username"))
                if key in desired:
                    continue
                source_ids = [item for item in source_ids if item != sid]
                entry["subscription_ids"] = source_ids
                removed += 1
                has_other_source = bool(source_ids) or bool(entry.get("manual", True))
                if has_other_source:
                    continue
                assigned = [
                    account for account in self.accounts
                    if account.get("proxy_pool_id") == entry["id"]
                ]
                if assigned:
                    entry["enabled"] = False
                    entry["cooldown_until"] = 0
                    entry["last_error"] = "订阅已移除该节点"
                    orphaned_accounts.extend(account["id"] for account in assigned)
                else:
                    self.proxy_pool = [
                        candidate for candidate in self.proxy_pool
                        if candidate["id"] != entry["id"]
                    ]
            for entry in list(self.proxy_pool):
                if entry.get("manual", True) or entry.get("subscription_ids"):
                    continue
                if any(account.get("proxy_pool_id") == entry["id"]
                       for account in self.accounts):
                    continue
                self.proxy_pool = [
                    candidate for candidate in self.proxy_pool
                    if candidate["id"] != entry["id"]
                ]
            self._write_proxy_pool()
            return {**result, "removed": removed,
                    "orphaned_accounts": orphaned_accounts}

    def _assign_pool_proxy(self, account: dict, entry: dict, now: int):
        account["proxy"] = self._pool_proxy(entry)
        account["proxy_pool_id"] = entry["id"]
        account["ok"] = None
        account["checked_at"] = 0
        account["last_keepalive"] = 0
        account["synced_at"] = 0
        account["proxy_status"] = {}
        account["note"] = "代理池已分配，请重新测试"
        if self.is_region_video_reason(str(account.get("video_cooldown_reason") or "")):
            account["video_cooldown_until"] = 0
            account["video_cooldown_reason"] = ""
            account["video_cooldown_cleared_at"] = now
        entry["last_used"] = now
        entry["use_count"] = int(entry.get("use_count") or 0) + 1

    def _sync_pool_account_proxy(self, entry: dict, note: str,
                                 protected_account_ids: set[str] | list[str] | None = None
                                 ) -> bool:
        proxy = self._pool_proxy(entry)
        protected = set(protected_account_ids or ())
        changed = False
        pending = False
        for account in self.accounts:
            if account.get("proxy_pool_id") != entry["id"]:
                continue
            if account.get("proxy") == proxy:
                continue
            if account["id"] in protected:
                pending = True
                continue
            account["proxy"] = dict(proxy)
            account["ok"] = None
            account["checked_at"] = 0
            account["last_keepalive"] = 0
            account["synced_at"] = 0
            account["proxy_status"] = {}
            account["note"] = note
            changed = True
        entry["account_sync_pending"] = pending
        entry["account_sync_note"] = note if pending else ""
        return changed

    def reconcile_proxy_pool_accounts(self,
                                      exclude_ids: set[str] | list[str] | None = None
                                      ) -> int:
        """Apply deferred pool credential updates once accounts are no longer busy."""
        with _LOCK:
            protected = set(exclude_ids or ())
            changed = 0
            pool_changed = False
            for entry in self.proxy_pool:
                if not entry.get("account_sync_pending"):
                    continue
                before = bool(entry.get("account_sync_pending"))
                changed += int(self._sync_pool_account_proxy(
                    entry, entry.get("account_sync_note") or "代理池认证已更新，请重新测试",
                    protected))
                if before != bool(entry.get("account_sync_pending")):
                    pool_changed = True
            if changed:
                _write(self.cfg.accounts_file, self.accounts)
            if pool_changed:
                self._write_proxy_pool()
            return changed

    def assign_proxy_pool(self, *, only_missing: bool = True,
                          overwrite_manual: bool = False,
                          allow_share: bool = False,
                          account_ids: set[str] | list[str] | None = None,
                          exclude_ids: set[str] | list[str] | None = None) -> dict:
        """Assign healthy pool routes; default keeps one account per exit."""
        with _LOCK:
            now = int(time.time())
            wanted = set(account_ids) if account_ids is not None else None
            excluded = set(exclude_ids or ())
            targets = []
            for account in self.accounts:
                if not account.get("cookies"):
                    continue
                if wanted is not None and account["id"] not in wanted:
                    continue
                if account["id"] in excluded:
                    continue
                if only_missing:
                    if account.get("proxy"):
                        pid = account.get("proxy_pool_id")
                        if not pid:
                            continue
                        entry = next((p for p in self.proxy_pool
                                      if p["id"] == pid), None)
                        if entry and entry.get("region_supported") is True:
                            continue
                elif (account.get("proxy") and not account.get("proxy_pool_id")
                      and not overwrite_manual):
                    continue
                targets.append(account)
            if not targets:
                return {"assigned": 0, "unchanged": 0, "unassigned": 0, "details": []}

            target_ids = {a["id"] for a in targets}
            used: set[str] = set()
            for account in self.accounts:
                if account["id"] in target_ids:
                    continue
                pid = account.get("proxy_pool_id")
                if pid:
                    used.add(pid)
            candidates = [p for p in self.proxy_pool
                          if p.get("enabled", True)
                          and p.get("region_supported") is True
                          and int(p.get("cooldown_until") or 0) <= now]
            assigned = unchanged = 0
            details = []
            pool_changed = False
            for account in targets:
                choices = [p for p in candidates
                           if allow_share or p["id"] not in used]
                if not choices:
                    continue
                entry = min(choices, key=lambda p: (
                    1 if p["id"] in used else 0,
                    int(p.get("fail_count") or 0),
                    int(p.get("use_count") or 0),
                    float(p.get("last_used") or 0),
                    int(p.get("created_at") or 0),
                ))
                same = (account.get("proxy_pool_id") == entry["id"]
                        and (account.get("proxy") or {}) == self._pool_proxy(entry))
                if same:
                    unchanged += 1
                else:
                    self._assign_pool_proxy(account, entry, now)
                    pool_changed = True
                    assigned += 1
                used.add(entry["id"])
                details.append({"account_id": account["id"], "proxy_id": entry["id"]})
            if assigned:
                _write(self.cfg.accounts_file, self.accounts)
            if pool_changed:
                self._write_proxy_pool()
            return {"assigned": assigned, "unchanged": unchanged,
                    "unassigned": len(targets) - assigned - unchanged,
                    "details": details}

    def rotate_account_proxy(self, aid: str,
                             exclude_pids: set[str] | list[str] | None = None) -> dict:
        with _LOCK:
            account = next((a for a in self.accounts if a["id"] == aid), None)
            if not account:
                return {"rotated": False, "reason": "account_not_found"}
            current = account.get("proxy_pool_id")
            if not current:
                return {"rotated": False, "reason": "account_not_in_pool"}
            now = int(time.time())
            blocked = set(exclude_pids or ()) | {current}
            other_assigned = {a.get("proxy_pool_id") for a in self.accounts
                              if a["id"] != aid and a.get("proxy_pool_id")}
            candidates = [p for p in self.proxy_pool
                          if p.get("enabled", True)
                          and p.get("region_supported") is True
                          and int(p.get("cooldown_until") or 0) <= now
                          and p["id"] not in blocked
                          and p["id"] not in other_assigned]
            if not candidates:
                return {"rotated": False, "reason": "no_available_proxy",
                        "from_proxy_id": current}
            entry = min(candidates, key=lambda p: (
                int(p.get("fail_count") or 0),
                int(p.get("use_count") or 0),
                float(p.get("last_used") or 0),
                int(p.get("created_at") or 0),
            ))
            self._assign_pool_proxy(account, entry, now)
            _write(self.cfg.accounts_file, self.accounts)
            self._write_proxy_pool()
            return {"rotated": True, "from_proxy_id": current,
                    "to_proxy_id": entry["id"], "account": self.public_account(account)}

    def rotate_orphaned_proxy_accounts(self,
                                       exclude_ids: set[str] | list[str] | None = None
                                       ) -> list[dict]:
        """Retry rotation for accounts left on a node removed by a subscription."""
        with _LOCK:
            protected = set(exclude_ids or ())
            results = []
            for account in list(self.accounts):
                if account["id"] in protected:
                    continue
                entry = next((item for item in self.proxy_pool
                              if item["id"] == account.get("proxy_pool_id")), None)
                if (not entry or entry.get("manual", True)
                        or entry.get("subscription_ids")
                        or entry.get("last_error") != "订阅已移除该节点"):
                    continue
                result = self.rotate_account_proxy(account["id"])
                if result.get("rotated"):
                    results.append({
                        "account_id": account["id"],
                        "from_proxy_id": result.get("from_proxy_id"),
                        "to_proxy_id": result.get("to_proxy_id"),
                    })
            return results

    def rotate_unsupported_region_accounts(self,
                                           exclude_ids: set[str] | list[str] | None = None
                                           ) -> list[dict]:
        """Move idle accounts off nodes whose exit region is not Muse-supported."""
        with _LOCK:
            protected = set(exclude_ids or ())
            results = []
            for account in list(self.accounts):
                if account["id"] in protected:
                    continue
                entry = next((item for item in self.proxy_pool
                              if item["id"] == account.get("proxy_pool_id")), None)
                if not entry or entry.get("region_supported") is True:
                    continue
                result = self.rotate_account_proxy(account["id"])
                if result.get("rotated"):
                    results.append({
                        "account_id": account["id"],
                        "from_proxy_id": result.get("from_proxy_id"),
                        "to_proxy_id": result.get("to_proxy_id"),
                    })
            return results

    def set_proxy_pool_region(self, pid: str, *, region_code: str = "",
                              exit_ip: str = "", error: str = "") -> dict | None:
        with _LOCK:
            entry = next((item for item in self.proxy_pool
                          if item["id"] == pid), None)
            if not entry:
                return None
            now = int(time.time())
            entry["region_checked_at"] = now
            if region_code:
                code = normalize_region_code(region_code)
                if not code:
                    raise ValueError("地区代码必须是两位 ISO 国家/地区代码")
                entry["region_code"] = code
                entry["region_supported"] = is_supported_muse_region(code)
                entry["region_source"] = "probe"
                entry["region_error"] = ""
                entry["exit_ip"] = str(exit_ip) if exit_ip else ""
            else:
                entry["region_error"] = str(error or "地区检测失败")[:240]
            self._write_proxy_pool()
            return dict(entry)

    def record_proxy_failure(self, aid: str, reason: str = "") -> dict | None:
        with _LOCK:
            account = next((a for a in self.accounts if a["id"] == aid), None)
            pid = account.get("proxy_pool_id") if account else None
            entry = next((p for p in self.proxy_pool if p["id"] == pid), None)
            if not entry:
                return None
            now = int(time.time())
            entry["fail_count"] = int(entry.get("fail_count") or 0) + 1
            base = max(30, int(getattr(self.cfg, "proxy_pool_cooldown", 600) or 600))
            cooldown = min(3600, base * (2 ** min(entry["fail_count"] - 1, 3)))
            entry["cooldown_until"] = max(int(entry.get("cooldown_until") or 0), now + cooldown)
            entry["last_error"] = str(reason or "")[:240]
            entry["last_ok"] = False
            entry["last_checked_at"] = now
            self._write_proxy_pool()
            return {"proxy_id": pid, "cooldown_until": entry["cooldown_until"],
                    "fail_count": entry["fail_count"]}

    def record_proxy_success(self, aid: str) -> bool:
        with _LOCK:
            account = next((a for a in self.accounts if a["id"] == aid), None)
            pid = account.get("proxy_pool_id") if account else None
            entry = next((p for p in self.proxy_pool if p["id"] == pid), None)
            if not entry:
                return False
            entry["fail_count"] = 0
            entry["cooldown_until"] = 0
            entry["last_error"] = ""
            entry["last_ok"] = True
            entry["last_checked_at"] = int(time.time())
            self._write_proxy_pool()
            return True

    def delete_proxy_pool(self, pid: str, force: bool = False) -> bool:
        with _LOCK:
            entry = next((p for p in self.proxy_pool if p["id"] == pid), None)
            if not entry:
                return False
            assigned = [a for a in self.accounts if a.get("proxy_pool_id") == pid]
            if assigned and not force:
                raise ValueError("代理仍被账号使用，请先轮换或解除账号绑定")
            for account in assigned:
                account["proxy"] = {}
                account["proxy_pool_id"] = ""
                account["enabled"] = False
                account["ok"] = None
                account["proxy_status"] = {}
                account["note"] = "代理池节点已删除；为避免直连，账号已禁用"
            self.proxy_pool = [p for p in self.proxy_pool if p["id"] != pid]
            if assigned:
                _write(self.cfg.accounts_file, self.accounts)
            self._write_proxy_pool()
            return True

    def _proxy_pool_bad(self, account: dict, now: int) -> int:
        pid = account.get("proxy_pool_id")
        if not pid:
            return 0
        entry = next((p for p in self.proxy_pool if p["id"] == pid), None)
        if not entry:
            return 1
        return 0 if (entry.get("enabled", True)
                     and entry.get("region_supported") is True
                     and int(entry.get("cooldown_until") or 0) <= now) else 1

    def _proxy_pool_region_ok(self, account: dict) -> bool:
        pid = account.get("proxy_pool_id")
        if not pid:
            return True
        entry = next((item for item in self.proxy_pool if item["id"] == pid), None)
        return bool(entry and entry.get("region_supported") is True)

    VIDEO_WINDOW_SEC = 86400
    VIDEO_WEEKLY_COOLDOWN_SEC = 7 * 86400  # 命中过去/最近 7 天视频额度上限时冷却 7 天
    VIDEO_REGION_COOLDOWN_SEC = 12 * 3600  # 命中账号/出口地区不支持视频生成时冷却 12 小时（改代理自动解除）
    VIDEO_QUOTA_MIN_COOLDOWN = 1800      # 至少冷却 30 分钟
    VIDEO_QUOTA_MAX_COOLDOWN = 6 * 3600  # 普通 24h 额度单次最长冷却 6 小时后自动复探
    VIDEO_QUOTA_BUFFER_SEC = 300         # 超过 24h 最旧记录再多留 5 分钟缓冲
    VIDEO_TIMEOUT_SHORT_COOLDOWN = 1200  # 新号偶发超时冷却 20 分钟
    VIDEO_TIMEOUT_HIGH_USAGE = 25        # 24h 已跑 >=25 条再超时视为大概率额度满

    _WEEKLY_QUOTA_RE = re.compile(
        r"(?:过去|最近|近|滚动)?\s*7\s*天|一周|本周|每周|"
        r"(?:past|last|rolling)\s*7\s*days?|\b7[\s-]*days?\b|\bweekly\b",
        re.I,
    )
    _QUOTA_TEXT_RE = re.compile(
        r"额度已达|达(?:到)?[^。！？!?\n]{0,16}上限|额度[^。！？!?\n]{0,12}(?:耗尽|用完|用尽|上限|已满|不足)|"
        r"限额|耗尽|用完|budget_exhausted|limit\s*(?:reached|已用完|用完)|quota\s*(?:exhausted|exceeded|reached)",
        re.I,
    )

    @classmethod
    def is_weekly_video_quota_reason(cls, reason: str) -> bool:
        return bool(reason and cls._WEEKLY_QUOTA_RE.search(reason))

    _REGION_VIDEO_RE = re.compile(
        r"(?:国家|(?:所在|当前)[^。！？!?\n]{0,8}地区)[^。！？!?\n]{0,28}(?:不支持|不提供|不可用|暂不支持|未开放|无法使用)|"
        r"返回(?:了)?地区限制|地区(?:受限|限制)|"
        r"\b(?:country|region)\b[^.\n]{0,48}\b(?:not\s+(?:supported|available)|unavailable|unsupported|restricted)\b|"
        r"\b(?:not\s+(?:supported|available)|unavailable)\s+in\s+(?:your\s+|this\s+)?(?:country|region)\b",
        re.I,
    )

    @classmethod
    def is_region_video_reason(cls, reason: str) -> bool:
        return bool(reason and cls._REGION_VIDEO_RE.search(reason))

    @staticmethod
    def format_cooldown_wake(until: int, now: int | None = None) -> str:
        cur = int(now if now is not None else time.time())
        fmt = "%m-%d %H:%M" if (until - cur) >= 20 * 3600 else "%H:%M"
        return time.strftime(fmt, time.localtime(until))

    @classmethod
    def _prune_video_ts(cls, acc: dict, now: float | None = None) -> list[int]:
        cur = int(now if now is not None else time.time())
        cutoff = cur - cls.VIDEO_WINDOW_SEC
        raw = acc.get("video_timestamps") or []
        cleaned = sorted(int(x) for x in raw if isinstance(x, (int, float)) and int(x) > cutoff)
        return cleaned

    @staticmethod
    def _weekly_reset_ts(acc: dict) -> int:
        """Parse the account quota snapshot's weekly reset date to a timestamp."""
        quota = acc.get("quota") or {}
        text = str(quota.get("weekly_reset") or "").strip()
        if not text:
            return 0
        text = text.rstrip(".")
        now_dt = _dt.datetime.now()
        fmts = ("%b %d, %Y", "%B %d, %Y", "%b %d", "%B %d",
                "%Y-%m-%d", "%Y/%m/%d", "%m-%d", "%m/%d")
        for fmt in fmts:
            try:
                parsed = _dt.datetime.strptime(text, fmt)
            except ValueError:
                continue
            if "%Y" not in fmt:
                parsed = parsed.replace(year=now_dt.year)
                if (now_dt - parsed).days > 1:
                    parsed = parsed.replace(year=now_dt.year + 1)
            return int(parsed.timestamp())
        return 0

    def is_video_cooling(self, acc: dict, now: float | None = None) -> bool:
        cur = now if now is not None else time.time()
        return (acc.get("video_cooldown_until") or 0) > cur

    def earliest_video_cooldown(self, exclude_ids: set[str] | None = None) -> int | None:
        with _LOCK:
            now = int(time.time())
            excl = set(exclude_ids or [])
            live = [a for a in self.accounts
                    if a.get("enabled", True) and a.get("cookies")
                    and a.get("ok") is not False and a["id"] not in excl]
            if not live:
                return None
            if any((a.get("video_cooldown_until") or 0) <= now for a in live):
                return 0
            return min(int(a.get("video_cooldown_until") or 0) for a in live)

    def has_non_cooling_video_account(self, exclude_ids: set[str] | None = None) -> bool:
        with _LOCK:
            now = time.time()
            excl = set(exclude_ids or [])
            return any(
                a.get("enabled", True) and a.get("cookies")
                and a.get("ok") is not False
                and a["id"] not in excl
                and (a.get("video_cooldown_until") or 0) <= now
                for a in self.accounts
            )

    def record_video_success(self, aid: str) -> int:
        with _LOCK:
            now = int(time.time())
            for a in self.accounts:
                if a["id"] == aid:
                    vts = self._prune_video_ts(a, now)
                    vts.append(now)
                    a["video_timestamps"] = vts
                    a["video_cooldown_until"] = 0
                    a["video_cooldown_reason"] = ""
                    a["video_quota_streak"] = 0
                    a["video_timeout_streak"] = 0
                    break
            _write(self.cfg.accounts_file, self.accounts)
            return now

    def mark_video_cooldown(self, aid: str, reason: str, mode: str = "quota") -> int:
        with _LOCK:
            now = int(time.time())
            until = now + self.VIDEO_QUOTA_MIN_COOLDOWN
            for a in self.accounts:
                if a["id"] != aid:
                    continue
                vts = self._prune_video_ts(a, now)
                a["video_timestamps"] = vts
                rolling_wake = (min(vts) + self.VIDEO_WINDOW_SEC + self.VIDEO_QUOTA_BUFFER_SEC) if vts else 0

                is_weekly = (mode == "weekly") or (mode == "quota" and self.is_weekly_video_quota_reason(reason))
                if mode == "region":
                    until = now + self.VIDEO_REGION_COOLDOWN_SEC
                elif is_weekly:
                    streak = int(a.get("video_quota_streak") or 0) + 1
                    a["video_quota_streak"] = streak
                    reset_ts = self._weekly_reset_ts(a)
                    if reset_ts and reset_ts > now:
                        until = max(now + self.VIDEO_QUOTA_MIN_COOLDOWN,
                                    min(reset_ts, now + self.VIDEO_WEEKLY_COOLDOWN_SEC))
                    else:
                        until = now + self.VIDEO_WEEKLY_COOLDOWN_SEC
                elif mode == "quota":
                    streak = int(a.get("video_quota_streak") or 0) + 1
                    a["video_quota_streak"] = streak
                    esc = (3600, 7200, 14400, 21600)[min(streak - 1, 3)]
                    if streak == 1 and rolling_wake > now:
                        until = max(now + self.VIDEO_QUOTA_MIN_COOLDOWN,
                                    min(rolling_wake, now + self.VIDEO_QUOTA_MAX_COOLDOWN))
                    else:
                        cand = max(now + esc, rolling_wake) if rolling_wake > now else (now + esc)
                        until = min(cand, now + self.VIDEO_QUOTA_MAX_COOLDOWN)
                else:
                    t_streak = int(a.get("video_timeout_streak") or 0) + 1
                    a["video_timeout_streak"] = t_streak
                    if len(vts) >= self.VIDEO_TIMEOUT_HIGH_USAGE or t_streak >= 2:
                        if rolling_wake > now:
                            until = max(now + 3600, min(rolling_wake, now + self.VIDEO_QUOTA_MAX_COOLDOWN))
                        else:
                            until = now + (3600 if t_streak == 1 else 7200)
                    else:
                        until = now + self.VIDEO_TIMEOUT_SHORT_COOLDOWN

                a["video_cooldown_until"] = int(until)
                a["video_cooldown_reason"] = (reason or "")[:200]
                wake_str = self.format_cooldown_wake(int(until), now)
                if mode == "region":
                    tag = "地区受限冷却"
                elif is_weekly:
                    tag = "7天额度冷却"
                elif mode == "quota":
                    tag = "额度冷却"
                else:
                    tag = "超时冷却"
                a["ok"] = True
                a["note"] = f"⏳ 视频{tag}至 {wake_str}（24h已出 {len(vts)} 条）: {(reason or '')[:140]}"
                a["checked_at"] = now
                break
            _write(self.cfg.accounts_file, self.accounts)
            return int(until)

    def clear_video_cooldown(self, aid: str) -> bool:
        with _LOCK:
            now = int(time.time())
            changed = False
            for a in self.accounts:
                if a["id"] == aid:
                    a["video_cooldown_until"] = 0
                    a["video_cooldown_reason"] = ""
                    a["video_quota_streak"] = 0
                    a["video_timeout_streak"] = 0
                    a["video_cooldown_cleared_at"] = now
                    if (a.get("note") or "").startswith("⏳ 视频"):
                        a["note"] = "已手动解除视频冷却"
                    changed = True
                    break
            if changed:
                _write(self.cfg.accounts_file, self.accounts)
            return changed

    def seed_video_history_from_tasks(self):
        """启动时从历史 tasks.json 自动回填各账号滚动 24h 视频次数与冷却状态。"""
        with _LOCK:
            now = int(time.time())
            cutoff = now - self.VIDEO_WINDOW_SEC
            by_acc_ok: dict[str, list[tuple[int, int]]] = {}
            by_acc_latest: dict[str, dict] = {}
            tasks_iter = self.tasks.values() if isinstance(self.tasks, dict) else (self.tasks or [])
            for t in tasks_iter:
                if not isinstance(t, dict) or t.get("kind") != "video":
                    continue
                aid = t.get("account")
                if not aid:
                    continue
                created = int(t.get("created_at") or 0)
                ts = int(t.get("video_completed_at") or t.get("updated_at") or created)
                st = t.get("status")
                if st == "completed" and ts > cutoff:
                    by_acc_ok.setdefault(aid, []).append((ts, created))
                if st not in ("completed", "failed"):
                    continue
                err_s = str(t.get("error") or "")
                if st == "failed" and any(ign in err_s for ign in ("服务重启中断", "已取消", "另一路并行生成已先出片")):
                    continue
                prev = by_acc_latest.get(aid)
                if prev is None or ts > int(prev.get("video_completed_at") or prev.get("updated_at") or prev.get("created_at") or 0):
                    by_acc_latest[aid] = t

            changed = False
            for a in self.accounts:
                aid = a["id"]
                existing = self._prune_video_ts(a, now)
                # Match each success once. Older versions also seeded created_at.
                # Preserve unrelated events and distinct jobs finishing the same second.
                successes = sorted(by_acc_ok.get(aid, []))
                merged = [end for end, _ in successes]
                unmatched = list(existing)
                for end in merged:
                    if end in unmatched:
                        unmatched.remove(end)
                    else:
                        # Pre-1.6.18 completion was recorded just before updated_at.
                        near = next((v for v in reversed(unmatched) if end - 5 <= v < end), None)
                        if near is not None:
                            unmatched.remove(near)
                for end, start in successes:
                    if start < end - 5 and start in unmatched and start not in merged:
                        unmatched.remove(start)
                merged = sorted(merged + unmatched)
                if merged != (a.get("video_timestamps") or []):
                    a["video_timestamps"] = merged
                    changed = True

                cleared_at = int(a.get("video_cooldown_cleared_at") or 0)
                cur_until = int(a.get("video_cooldown_until") or 0)

                latest = by_acc_latest.get(aid)
                if latest and latest.get("status") == "failed":
                    fts = int(latest.get("updated_at") or latest.get("created_at") or 0)
                    err_txt = str(latest.get("error") or "")
                    weekly = err_txt.startswith("视频周额度已耗尽")
                    is_quota = weekly or (bool(self._QUOTA_TEXT_RE.search(err_txt)) and "已恢复" not in err_txt)
                    is_weekly = weekly or (is_quota and self.is_weekly_video_quota_reason(err_txt))
                    is_hi_timeout = ("等待生成超时" in err_txt and len(merged) >= self.VIDEO_TIMEOUT_HIGH_USAGE)
                    if is_weekly and now - fts <= self.VIDEO_WEEKLY_COOLDOWN_SEC and fts > cleared_at:
                        until = fts + self.VIDEO_WEEKLY_COOLDOWN_SEC
                        if until > now and cur_until < until - 60:
                            a["video_cooldown_until"] = int(until)
                            a["video_cooldown_reason"] = err_txt[:200]
                            a["video_quota_streak"] = max(1, int(a.get("video_quota_streak") or 0))
                            wake_str = self.format_cooldown_wake(int(until), now)
                            a["note"] = f"⏳ 视频7天额度冷却至 {wake_str}（24h已出 {len(merged)} 条）: {err_txt[:130]}"
                            cur_until = int(until)
                            changed = True
                    elif now - fts <= 6 * 3600 and fts > cleared_at and cur_until <= now:
                        if is_quota or is_hi_timeout:
                            rolling_wake = (min(merged) + self.VIDEO_WINDOW_SEC + self.VIDEO_QUOTA_BUFFER_SEC) if merged else 0
                            until = max(now + self.VIDEO_QUOTA_MIN_COOLDOWN,
                                        min(rolling_wake, now + self.VIDEO_QUOTA_MAX_COOLDOWN)) if rolling_wake > now else (fts + 2 * 3600)
                            if until > now:
                                a["video_cooldown_until"] = int(until)
                                a["video_cooldown_reason"] = err_txt[:200]
                                a["video_quota_streak"] = max(1, int(a.get("video_quota_streak") or 0))
                                wake_str = self.format_cooldown_wake(int(until), now)
                                a["note"] = f"⏳ 视频额度冷却至 {wake_str}（24h已出 {len(merged)} 条）: {err_txt[:130]}"
                                cur_until = int(until)
                                changed = True

                # 若账号自身已记录 7 天限额冷却原因（例如任务内换号成功未落入 tasks.json 失败项），
                # 且旧版本只给了 <=6h 冷却，则升级补足至 7 天。
                saved_reason = str(a.get("video_cooldown_reason") or "")
                checked_at = int(a.get("checked_at") or 0)
                if (saved_reason and self.is_weekly_video_quota_reason(saved_reason)
                        and self._QUOTA_TEXT_RE.search(saved_reason)
                        and checked_at > cleared_at and now - checked_at <= self.VIDEO_WEEKLY_COOLDOWN_SEC):
                    # 若在 checked_at 之后有成功视频，说明额度已恢复，不重复冷却
                    newest_ok = max(merged) if merged else 0
                    if newest_ok <= checked_at:
                        until = checked_at + self.VIDEO_WEEKLY_COOLDOWN_SEC
                        if until > now and cur_until < until - 60:
                            a["video_cooldown_until"] = int(until)
                            a["video_quota_streak"] = max(1, int(a.get("video_quota_streak") or 0))
                            wake_str = self.format_cooldown_wake(int(until), now)
                            a["note"] = f"⏳ 视频7天额度冷却至 {wake_str}（24h已出 {len(merged)} 条）: {saved_reason[:130]}"
                            changed = True
            if changed:
                _write(self.cfg.accounts_file, self.accounts)

    @staticmethod
    def _account_proxy_key(acc: dict) -> str:
        pr = acc.get("proxy")
        if isinstance(pr, dict):
            srv = str(pr.get("server") or pr.get("url") or "").strip().lower()
            status = acc.get("proxy_status") or {}
            if status.get("proxy_reachable") is True and status.get("exit_ip"):
                try:
                    checked_at = int(status.get("checked_at") or 0)
                except (TypeError, ValueError):
                    checked_at = 0
                if checked_at and time.time() - checked_at <= 3600:
                    return "ip:" + str(status["exit_ip"])
            username = str(pr.get("username") or "")
            if username:
                digest = hashlib.sha256(username.encode("utf-8")).hexdigest()[:12]
                return f"{srv or '__direct__'}|u:{digest}"
            return srv or "__direct__"
        if isinstance(pr, str) and pr.strip():
            return pr.strip().lower()
        return "__direct__"

    def pick_account(self, preferred_id: str | None = None, rotate: bool = True,
                     force_rotate: bool = False, exclude_id: str | None = None,
                     exclude_ids: set[str] | list[str] | None = None,
                     avoid_proxies: set[str] | list[str] | None = None,
                     record_use: bool = True, kind: str | None = None) -> dict | None:
        """选择可用账号：视频任务自动跳过处于 24h 额度冷却的账号，并优先按 24h 已出片数最少均摊负载。
        exclude_ids: 需要排除的账号 ID 集合（例如正在被其他并发线程占用或本次已尝试失败的账号）。"""
        with _LOCK:
            now = time.time()
            live = [
                a for a in self.accounts
                if a.get("enabled", True) and a.get("cookies")
                and self._proxy_pool_region_ok(a)
            ]
            if not live:
                return None
            blocked = set(exclude_ids or [])
            if exclude_id:
                blocked.add(exclude_id)
            if blocked:
                available = [a for a in live if a["id"] not in blocked]
                if available:
                    live = available
                elif exclude_ids is not None:
                    return None
                elif len(live) > 1:
                    live = [a for a in live if a["id"] != exclude_id] or live

            is_video = (kind == "video")
            if is_video:
                ready = [a for a in live if a.get("ok") is not False and (a.get("video_cooldown_until") or 0) <= now]
                if not ready:
                    return None
                candidates = ready
            else:
                if preferred_id and not rotate and not force_rotate:
                    for a in live:
                        if a["id"] == preferred_id and a.get("ok") is not False:
                            self._sticky_id = preferred_id
                            self._sticky_count = 1
                            if record_use:
                                a["last_used"] = now
                                a["use_count"] = a.get("use_count", 0) + 1
                                _write(self.cfg.accounts_file, self.accounts)
                            return a
                healthy = [a for a in live if a.get("ok") is not False]
                candidates = healthy if healthy else live

            avoid_p = set(avoid_proxies or ())
            if is_video:
                candidates.sort(key=lambda a: (
                    1 if self._proxy_pool_bad(a, int(now)) else 0,
                    1 if (avoid_p and self._account_proxy_key(a) in avoid_p) else 0,
                    a.get("last_used") or 0.0,
                    len(self._prune_video_ts(a, now)),
                    a.get("use_count") or 0,
                ))
            else:
                candidates.sort(key=lambda a: (
                    1 if self._proxy_pool_bad(a, int(now)) else 0,
                    1 if (avoid_p and self._account_proxy_key(a) in avoid_p) else 0,
                    a.get("last_used") or 0.0,
                    a.get("use_count") or 0,
                ))

            acc = candidates[0]
            self._sticky_id = acc["id"]
            self._sticky_count = 1
            if record_use:
                acc["last_used"] = now
                acc["use_count"] = acc.get("use_count", 0) + 1
                _write(self.cfg.accounts_file, self.accounts)
            return acc

    def touch_keepalive(self, aid: str, ok: bool | None = True, note: str = ""):
        """ok=None 仅记录未确认的检测；保留上次账号状态、成功保活时间和有效期。"""
        with _LOCK:
            now_ts = int(time.time())
            for a in self.accounts:
                if a["id"] == aid:
                    if ok is not None:
                        a["ok"] = ok
                    if ok is True:
                        a["last_keepalive"] = now_ts
                        # ponytail: 只信实际 Cookie 到期时间或原导入锚点，不凭检测成功虚推 48h。
                        a["expires_at"] = account_expiry(
                            a.get("cookies_exp"), a.get("expiry_anchor") or a.get("created_at"))
                    if note:
                        a["note"] = note[:300]
                    a["checked_at"] = now_ts
            _write(self.cfg.accounts_file, self.accounts)

    def mark(self, aid: str, ok: bool, note: str = ""):
        with _LOCK:
            for a in self.accounts:
                if a["id"] == aid:
                    a["ok"] = ok
                    a["note"] = note[:300]
                    a["checked_at"] = int(time.time())
            _write(self.cfg.accounts_file, self.accounts)

    def get_account(self, aid: str) -> dict | None:
        with _LOCK:
            for a in self.accounts:
                if a["id"] == aid:
                    return a
            return None

    def update_account(self, aid: str, **kw) -> dict | None:
        """更新标签 / 启用状态 / cookies / 有效期等；值为 None 的字段跳过。

        传了 cookies_exp 会自动重算 expires_at，不用调用方自己算。
        估算锚点 expiry_anchor 的维护规则（避免有效期被反复虚推）：
          - 读到了 hatch_vml 的真实 expires  -> 清空锚点，直接用真值；
          - 读不到且锚点为空                -> 把锚点钉在当下（只钉一次）；
          - 补入全新会话 cookie（重登）      -> 调用方显式传 expiry_anchor=now 重置。
        """
        with _LOCK:
            for a in self.accounts:
                if a["id"] == aid:
                    if "cookies" in kw and kw["cookies"] is not None:
                        kw["cookies"], _ = clean_auth_cookies(kw["cookies"], None)
                    if "cookies_exp" in kw and kw["cookies_exp"] is not None:
                        _, kw["cookies_exp"] = clean_auth_cookies(None, kw["cookies_exp"])
                    for k, v in kw.items():
                        if v is not None or k == "ok":
                            a[k] = v
                    if "cookies_exp" in kw and kw["cookies_exp"] is not None:
                        ce = a["cookies_exp"]
                        if _is_pos(ce.get("hatch_vml")):
                            a["expiry_anchor"] = None
                        elif not a.get("expiry_anchor"):
                            a["expiry_anchor"] = int(time.time())
                        a["expires_at"] = account_expiry(
                            ce, a.get("expiry_anchor") or a.get("created_at"))
                    _write(self.cfg.accounts_file, self.accounts)
                    return a
        return None

    def stats(self) -> dict:
        with _LOCK:
            now = int(time.time())
            total = len(self.accounts)
            enabled = sum(1 for a in self.accounts if a.get("enabled", True))
            bad = sum(1 for a in self.accounts
                      if a.get("enabled", True) and a.get("ok") is False)
            healthy = sum(1 for a in self.accounts
                          if a.get("enabled", True) and a.get("ok") is True)
            expiring = sum(1 for a in self.accounts
                           if a.get("enabled", True)
                           and a.get("expires_at")
                           and a["expires_at"] - now < 3 * 86400)
            expired = sum(1 for a in self.accounts
                          if a.get("enabled", True)
                          and a.get("expires_at") and a["expires_at"] <= now)
            return {"total": total, "enabled": enabled, "disabled": total - enabled,
                    "healthy": healthy, "error": bad,
                    "expiring": expiring, "expired": expired}

    # ---------- 任务 ----------
    def create_task(self, kind: str, prompt: str) -> dict:
        with _LOCK:
            tid = "task_" + uuid.uuid4().hex[:20]
            t = {"id": tid, "object": "task", "kind": kind, "prompt": prompt,
                 "status": "queued", "created_at": int(time.time()),
                 "updated_at": int(time.time()), "result": None, "error": None}
            self.tasks[tid] = t
            _write(self.cfg.tasks_file, self.tasks)
            self._last_task_disk_write = time.monotonic()
            return t

    def update_task(self, tid: str, **kw):
        with _LOCK:
            t = self.tasks.get(tid)
            if not t:
                return None
            old_progress = t.get("progress") or 0
            t.update(kw)
            t["updated_at"] = int(time.time())
            progress_only = bool(kw) and set(kw.keys()) <= {"progress", "queue_elapsed"}
            now_mono = time.monotonic()
            new_progress = t.get("progress") or 0
            should_flush = (
                not progress_only
                or abs(float(new_progress) - float(old_progress)) >= 10
                or (now_mono - self._last_task_disk_write) >= 3.0
            )
            if should_flush:
                _write(self.cfg.tasks_file, self.tasks)
                self._last_task_disk_write = now_mono
            return t

    def get_task(self, tid: str) -> dict | None:
        with _LOCK:
            return self.tasks.get(tid)

    def list_tasks(self, limit: int = 50) -> list[dict]:
        with _LOCK:
            items = sorted(self.tasks.values(),
                           key=lambda t: t.get("created_at") or 0, reverse=True)
            return items[:limit]

    def delete_task(self, tid: str) -> bool:
        with _LOCK:
            if tid in self.tasks:
                del self.tasks[tid]
                _write(self.cfg.tasks_file, self.tasks)
                return True
            return False

    def clear_tasks(self, keep: int = 0) -> int:
        with _LOCK:
            items = sorted(self.tasks.values(),
                           key=lambda t: t.get("created_at") or 0, reverse=True)
            keep_ids = {t["id"] for t in items[:keep]}
            removed = len(self.tasks) - len(keep_ids)
            self.tasks = {k: v for k, v in self.tasks.items() if k in keep_ids}
            _write(self.cfg.tasks_file, self.tasks)
            return max(0, removed)
