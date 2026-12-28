"""Per-account HTTP proxies and a loopback authentication relay for Chromium."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import ipaddress
import json
import re
import select
import socket
import socketserver
import threading
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

import requests


class ProxySubscriptionError(ValueError):
    """A subscription could not be fetched or parsed safely."""


def normalize_server(value: str) -> str:
    """Accept HTTP or SOCKS5 proxy origins; credentials use separate fields."""
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port if parsed.port is not None else (1080 if parsed.scheme in ("socks5", "socks5h") else 80)
        host = parsed.hostname
        if (parsed.scheme not in ("http", "socks5", "socks5h") or not host or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment or not 1 <= port <= 65535
                or any(c.isspace() or ord(c) < 32 for c in value)
                or any(c in host for c in "/\\@%")):
            raise ValueError
        host = f"[{host}]" if ":" in host else host.encode("idna").decode("ascii")
        return f"{parsed.scheme}://{host}:{port}"
    except (ValueError, UnicodeError):
        raise ValueError("Use http://host:port, socks5://host:port or socks5h://host:port") from None


def split_proxy_url(value: dict) -> dict:
    """Normalize a pasted proxy URL before field validation; URL credentials take precedence."""
    raw = value.get("server")
    if not isinstance(raw, str):
        return value
    try:
        parsed = urlsplit(raw.strip())
        if parsed.username is None and parsed.password is None:
            return value
        origin = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1]).geturl()
        return {**value, "server": normalize_server(origin),
                "username": unquote(parsed.username or "", errors="strict"),
                "password": unquote(parsed.password or "", errors="strict")}
    except (ValueError, UnicodeError):
        raise ValueError("Invalid proxy URL; use http://user:password@host:port or socks5://user:password@host:port") from None


def parse_proxy_pool_text(text: str) -> list[dict]:
    """Parse one proxy per line; an optional ``label |`` prefix is supported."""
    items = []
    for line_no, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        label = ""
        if "|" in line:
            left, right = line.split("|", 1)
            if not left.strip() or not right.strip():
                raise ValueError(f"代理池第 {line_no} 行格式无效")
            label, line = left.strip(), right.strip()
        try:
            parsed = split_proxy_url({"server": line})
            server = normalize_server(parsed["server"])
        except ValueError:
            raise ValueError(f"代理池第 {line_no} 行格式无效") from None
        items.append({
            "label": label,
            "server": server,
            "username": parsed.get("username", ""),
            "password": parsed.get("password", ""),
        })
    return items


_SUBSCRIPTION_PROXY_SCHEMES = frozenset(("http", "socks5", "socks5h"))
_UNSUPPORTED_SUBSCRIPTION_SCHEMES = frozenset((
    "https", "vmess", "vless", "trojan", "ss", "ssr", "hysteria",
    "hysteria2", "tuic", "wireguard", "naive+https", "anytls",
))
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_CLASH_PROXIES_RE = re.compile(r"(?m)^\s*proxies\s*:")


_EU_MEMBER_CODES = frozenset((
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE",
    "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT",
    "RO", "SK", "SI", "ES", "SE",
))
MUSE_SUPPORTED_REGION_CODES = frozenset((
    "US", "CA", "MX", "BR",
    "GB", "CH", "NO", "IS", "LI",
    "JP", "KR", "TW", "HK", "SG", "AE", "SA", "QA", "KW", "OM",
    "BH", "IL", "IN",
    "AU", "NZ", "EU",
)) | _EU_MEMBER_CODES

# Country/region names and common abbreviations used by subscription providers.
# Ambiguous names such as "Europe" or "America" are deliberately not accepted.
_MUSE_REGION_ALIASES = {
    "US": ("US", "USA", "United States", "United States of America", "美国", "美利坚"),
    "CA": ("CA", "CAN", "Canada", "加拿大"),
    "MX": ("MX", "MEX", "Mexico", "墨西哥"),
    "BR": ("BR", "BRA", "Brazil", "巴西"),
    "GB": ("GB", "GBR", "UK", "United Kingdom", "Great Britain", "Britain",
           "England", "英国", "英格兰", "大不列颠"),
    "CH": ("CH", "CHE", "Switzerland", "瑞士"),
    "NO": ("NO", "NOR", "Norway", "挪威"),
    "IS": ("IS", "ISL", "Iceland", "冰岛"),
    "LI": ("LI", "LIE", "Liechtenstein", "列支敦士登"),
    "AT": ("AT", "AUT", "Austria", "奥地利"),
    "BE": ("BE", "BEL", "Belgium", "比利时"),
    "BG": ("BG", "BGR", "Bulgaria", "保加利亚"),
    "HR": ("HR", "HRV", "Croatia", "克罗地亚"),
    "CY": ("CY", "CYP", "Cyprus", "塞浦路斯"),
    "CZ": ("CZ", "CZE", "Czechia", "Czech Republic", "捷克"),
    "DK": ("DK", "DNK", "Denmark", "丹麦"),
    "EE": ("EE", "EST", "Estonia", "爱沙尼亚"),
    "FI": ("FI", "FIN", "Finland", "芬兰"),
    "FR": ("FR", "FRA", "France", "法国"),
    "DE": ("DE", "DEU", "Germany", "德国"),
    "GR": ("GR", "GRC", "Greece", "希腊"),
    "HU": ("HU", "HUN", "Hungary", "匈牙利"),
    "IE": ("IE", "IRL", "Ireland", "爱尔兰"),
    "IT": ("IT", "ITA", "Italy", "意大利"),
    "LV": ("LV", "LVA", "Latvia", "拉脱维亚"),
    "LT": ("LT", "LTU", "Lithuania", "立陶宛"),
    "LU": ("LU", "LUX", "Luxembourg", "卢森堡"),
    "MT": ("MT", "MLT", "Malta", "马耳他"),
    "NL": ("NL", "NLD", "Netherlands", "Holland", "荷兰"),
    "PL": ("PL", "POL", "Poland", "波兰"),
    "PT": ("PT", "PRT", "Portugal", "葡萄牙"),
    "RO": ("RO", "ROU", "Romania", "罗马尼亚"),
    "SK": ("SK", "SVK", "Slovakia", "Slovak Republic", "斯洛伐克"),
    "SI": ("SI", "SVN", "Slovenia", "斯洛文尼亚"),
    "ES": ("ES", "ESP", "Spain", "西班牙"),
    "SE": ("SE", "SWE", "Sweden", "瑞典"),
    "EU": ("EU", "European Union", "欧盟"),
    "JP": ("JP", "JPN", "Japan", "日本"),
    "KR": ("KR", "KOR", "South Korea", "Republic of Korea", "韩国", "南韩"),
    "TW": ("TW", "TWN", "Taiwan", "台湾", "台灣"),
    "HK": ("HK", "HKG", "Hong Kong", "香港"),
    "SG": ("SG", "SGP", "Singapore", "新加坡", "狮城"),
    "AE": ("AE", "ARE", "UAE", "United Arab Emirates", "阿联酋",
           "阿拉伯联合酋长国"),
    "SA": ("SA", "SAU", "Saudi Arabia", "沙特", "沙特阿拉伯"),
    "QA": ("QA", "QAT", "Qatar", "卡塔尔"),
    "KW": ("KW", "KWT", "Kuwait", "科威特"),
    "OM": ("OM", "OMN", "Oman", "阿曼"),
    "BH": ("BH", "BHR", "Bahrain", "巴林"),
    "IL": ("IL", "ISR", "Israel", "以色列"),
    "IN": ("IN", "IND", "India", "印度"),
    "AU": ("AU", "AUS", "Australia", "澳大利亚", "澳洲"),
    "NZ": ("NZ", "NZL", "New Zealand", "新西兰"),
}
_REGION_CODE_ALIASES = {
    "UK": "GB", "GBR": "GB", "USA": "US", "CAN": "CA", "MEX": "MX",
    "BRA": "BR", "CHE": "CH", "NOR": "NO", "ISL": "IS", "LIE": "LI",
    "AUT": "AT", "BEL": "BE", "BGR": "BG", "HRV": "HR", "CYP": "CY",
    "CZE": "CZ", "DNK": "DK", "EST": "EE", "FIN": "FI", "FRA": "FR",
    "DEU": "DE", "GRC": "GR", "HUN": "HU", "IRL": "IE", "ITA": "IT",
    "LVA": "LV", "LTU": "LT", "LUX": "LU", "MLT": "MT", "NLD": "NL",
    "POL": "PL", "PRT": "PT", "ROU": "RO", "SVK": "SK", "SVN": "SI",
    "ESP": "ES", "SWE": "SE", "JPN": "JP", "KOR": "KR", "TWN": "TW",
    "HKG": "HK", "SGP": "SG", "ARE": "AE", "SAU": "SA", "QAT": "QA",
    "KWT": "KW", "OMN": "OM", "BHR": "BH", "ISR": "IL", "IND": "IN",
    "AUS": "AU", "NZL": "NZ",
}
_AMBIGUOUS_REGION_CODES = frozenset((
    "AT", "BE", "IL", "IN", "IS", "IT", "NO", "OM", "SA", "AU", "US",
))


def normalize_region_code(value: str | None) -> str:
    """Normalize an ISO country/region code and common UK/USA aliases."""
    raw = str(value or "").strip().upper()
    if not raw:
        return ""
    raw = _REGION_CODE_ALIASES.get(raw, raw)
    return raw if len(raw) == 2 and raw.isalpha() else ""


def _flag_region_code(text: str) -> str:
    for index in range(max(0, len(text) - 1)):
        first = ord(text[index]) - 0x1F1E6
        second = ord(text[index + 1]) - 0x1F1E6
        if 0 <= first < 26 and 0 <= second < 26:
            return chr(65 + first) + chr(65 + second)
    return ""


def infer_proxy_region(label: str | None) -> str:
    """Infer a region code from a node label without network access."""
    text = str(label or "").strip()
    if not text:
        return ""
    flagged = _flag_region_code(text)
    if flagged:
        return flagged
    if len(text) == 2 and text.isalpha():
        exact = text.upper()
        if exact not in _AMBIGUOUS_REGION_CODES or text == exact:
            return normalize_region_code(exact)
    lower = text.lower()
    aliases = sorted(
        ((alias, code) for code, names in _MUSE_REGION_ALIASES.items()
         for alias in names),
        key=lambda item: len(item[0]),
        reverse=True,
    )
    for alias, code in aliases:
        needle = alias.lower()
        if needle.isascii():
            if len(alias) == 2 and alias in _AMBIGUOUS_REGION_CODES:
                if not re.search(
                        rf"(?<![A-Za-z]){re.escape(alias)}(?![A-Za-z])", text):
                    continue
            elif not re.search(
                    rf"(?<![a-z]){re.escape(needle)}(?![a-z])", lower):
                continue
            return code
        elif needle in lower:
            return code
    return ""


def is_supported_muse_region(value: str | None) -> bool:
    code = normalize_region_code(value)
    return bool(code and code in MUSE_SUPPORTED_REGION_CODES)


def _subscription_proxy(scheme: str, host: str, port, username="", password="",
                        label: str = "") -> dict | None:
    scheme = str(scheme or "").strip().lower()
    if scheme == "socks":
        scheme = "socks5h"
    if scheme not in _SUBSCRIPTION_PROXY_SCHEMES:
        return None
    host = str(host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not host or not 1 <= port <= 65535:
        return None
    host_part = f"[{host}]" if ":" in host else host
    try:
        server = normalize_server(f"{scheme}://{host_part}:{port}")
        username = str(username or "")
        password = str(password or "")
        username.encode("latin-1")
        password.encode("latin-1")
    except (ValueError, UnicodeError):
        return None
    return {"label": str(label or "").strip(), "server": server,
            "username": username, "password": password}


def _parse_subscription_uri(line: str, label_override: str = "") -> tuple[dict | None, str]:
    """Return (item, status), where status is ok/unsupported/invalid."""
    try:
        parsed = urlsplit(line)
        scheme = parsed.scheme.lower()
        if scheme == "socks":
            scheme = "socks5h"
        if scheme in _UNSUPPORTED_SUBSCRIPTION_SCHEMES:
            return None, "unsupported"
        if scheme not in _SUBSCRIPTION_PROXY_SCHEMES:
            return None, "invalid"
        label = label_override or unquote(parsed.fragment or "")
        clean = parsed._replace(fragment="").geturl()
        split = split_proxy_url({"server": clean})
        item = _subscription_proxy(
            scheme,
            urlsplit(split["server"]).hostname,
            urlsplit(split["server"]).port,
            split.get("username", ""),
            split.get("password", ""),
            label,
        )
        if not item:
            return None, "invalid"
        return item, "ok"
    except (ValueError, UnicodeError):
        return None, "invalid"


def _structured_node(node) -> tuple[dict | None, str]:
    if not isinstance(node, dict):
        return None, "invalid"
    node_type = str(node.get("type") or "").strip().lower()
    if node_type not in ("http", "socks", "socks5"):
        return None, "unsupported"
    tls = node.get("tls")
    if tls is True or (isinstance(tls, dict) and tls.get("enabled") is True):
        return None, "unsupported"
    item = _subscription_proxy(
        node_type,
        node.get("server") or node.get("host"),
        node.get("port") if node.get("port") is not None else node.get("server_port"),
        node.get("username") or node.get("user") or "",
        node.get("password") or node.get("pass") or "",
        node.get("name") or node.get("tag") or "",
    )
    return (item, "ok") if item else (None, "invalid")


def _collect_structured_nodes(data) -> tuple[list[dict], int, int, str]:
    nodes = None
    fmt = ""
    if isinstance(data, dict):
        if isinstance(data.get("proxies"), list):
            nodes = data["proxies"]
            fmt = "clash-yaml"
        elif isinstance(data.get("outbounds"), list):
            nodes = data["outbounds"]
            fmt = "sing-box-json"
        elif isinstance(data.get("proxy"), list):
            nodes = data["proxy"]
            fmt = "json"
    elif isinstance(data, list):
        nodes = data
        fmt = "json"
    if nodes is None:
        return [], 0, 0, ""
    items = []
    unsupported = invalid = 0
    seen = set()
    for node in nodes:
        item, status = _structured_node(node)
        if status == "unsupported":
            unsupported += 1
        elif status == "invalid":
            invalid += 1
        elif item:
            key = (item["server"], item["username"])
            if key in seen:
                continue
            seen.add(key)
            items.append(item)
    return items, unsupported, invalid, fmt


def _decode_subscription_base64(text: str) -> str:
    compact = "".join((text or "").split())
    if len(compact) < 16 or not _BASE64_RE.fullmatch(compact):
        return ""
    try:
        raw = compact.replace("-", "+").replace("_", "/")
        raw += "=" * (-len(raw) % 4)
        decoded = base64.b64decode(raw, validate=True).decode("utf-8-sig")
    except (ValueError, UnicodeError, base64.binascii.Error):
        return ""
    if "://" in decoded or _CLASH_PROXIES_RE.search(decoded) or decoded.lstrip().startswith(("{", "[")):
        return decoded
    return ""


def parse_proxy_subscription(text: str, content_type: str = "") -> dict:
    """Parse common subscription payloads into the supported proxy-pool routes.

    HTTP/SOCKS5 nodes are accepted. VMess/VLESS/Trojan/Shadowsocks nodes are
    counted as unsupported because the browser transport in this project only
    supports HTTP and SOCKS5 proxy endpoints.
    """
    raw = (text or "").lstrip("\ufeff").strip()
    if not raw:
        return {"items": [], "format": "empty", "unsupported": 0,
                "invalid": 0, "duplicates": 0}

    decoded = _decode_subscription_base64(raw)
    base64_wrapped = bool(decoded)
    if decoded:
        raw = decoded.strip()

    structured = None
    stripped = raw.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            structured = json.loads(stripped)
        except (TypeError, ValueError):
            structured = None
    if structured is None and (_CLASH_PROXIES_RE.search(raw)
                              or re.search(r"(?m)^\s*outbounds\s*:", raw)):
        try:
            import yaml
        except ModuleNotFoundError as exc:
            raise ProxySubscriptionError("解析 Clash 订阅需要安装 PyYAML") from exc
        try:
            structured = yaml.safe_load(raw)
        except Exception as exc:  # noqa: BLE001
            raise ProxySubscriptionError("订阅 YAML 格式无效") from exc

    if structured is not None:
        items, unsupported, invalid, fmt = _collect_structured_nodes(structured)
        if fmt:
            if base64_wrapped:
                fmt = "base64+" + fmt
            return {"items": items, "format": fmt, "unsupported": unsupported,
                    "invalid": invalid, "duplicates": 0}

    items = []
    unsupported = invalid = duplicates = 0
    seen = set()
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        label = ""
        if "|" in line:
            left, right = line.split("|", 1)
            if left.strip() and right.strip():
                label, line = left.strip(), right.strip()
        if not _SCHEME_RE.match(line):
            invalid += 1
            continue
        item, status = _parse_subscription_uri(line, label)
        if status == "unsupported":
            unsupported += 1
            continue
        if not item:
            invalid += 1
            continue
        key = (item["server"], item["username"])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        items.append(item)
    fmt = "base64+plain" if base64_wrapped else "plain"
    return {"items": items, "format": fmt, "unsupported": unsupported,
            "invalid": invalid, "duplicates": duplicates}


def _is_public_address(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return bool(address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ))


def validate_subscription_url(value: str, allow_private: bool = False) -> str:
    """Validate a subscription URL and optionally reject private/reserved targets."""
    raw = str(value or "").strip()
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        parsed_port = parsed.port
        port = parsed_port if parsed_port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        raise ProxySubscriptionError("订阅链接格式无效") from None
    if (scheme not in ("http", "https") or not host or not 1 <= port <= 65535
            or any(c.isspace() or ord(c) < 32 for c in raw)):
        raise ProxySubscriptionError("订阅链接仅支持 http:// 或 https://")
    if not allow_private:
        try:
            addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise ProxySubscriptionError("无法解析订阅链接域名") from None
        resolved = []
        for info in addresses:
            try:
                address = ipaddress.ip_address(info[4][0])
            except ValueError:
                continue
            resolved.append(address)
        if not resolved or any(not _is_public_address(a) for a in resolved):
            raise ProxySubscriptionError(
                "订阅链接指向内网或保留地址；如确认可信，请设置 "
                "MUSE2API_PROXY_SUBSCRIPTION_ALLOW_PRIVATE=1"
            )
    clean = parsed._replace(fragment="")
    return urlunsplit(clean)


def fetch_proxy_subscription(url: str, *, timeout: int = 15, max_bytes: int = 2_000_000,
                             user_agent: str = "clash.meta",
                             allow_private: bool = False, etag: str = "",
                             last_modified: str = "") -> dict:
    """Fetch a subscription with redirect-hop SSRF checks and a hard size cap."""
    current = validate_subscription_url(url, allow_private=allow_private)
    headers = {"User-Agent": user_agent or "clash.meta", "Accept": "*/*"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    for redirect_count in range(6):
        response = None
        try:
            response = requests.get(
                current,
                headers=headers,
                timeout=(5, max(1, int(timeout))),
                stream=True,
                allow_redirects=False,
            )
            status = int(response.status_code)
            if status in (301, 302, 303, 307, 308):
                location = response.headers.get("Location")
                if not location:
                    raise ProxySubscriptionError("订阅服务器返回了无效重定向")
                current = validate_subscription_url(
                    urljoin(current, location), allow_private=allow_private)
                headers.pop("If-None-Match", None)
                headers.pop("If-Modified-Since", None)
                continue
            if status == 304:
                return {"not_modified": True, "content": "", "content_type": "",
                        "etag": response.headers.get("ETag", etag),
                        "last_modified": response.headers.get("Last-Modified", last_modified),
                        "userinfo": response.headers.get("Subscription-Userinfo", ""),
                        "final_url": current}
            if not 200 <= status < 300:
                raise ProxySubscriptionError(f"订阅服务器返回 HTTP {status}")
            length = response.headers.get("Content-Length")
            if length:
                try:
                    if int(length) > max_bytes:
                        raise ProxySubscriptionError("订阅内容超过大小限制")
                except ValueError:
                    pass
            chunks = []
            total = 0
            for chunk in response.iter_content(65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise ProxySubscriptionError("订阅内容超过大小限制")
                chunks.append(chunk)
            raw = b"".join(chunks)
            try:
                content = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                encoding = response.encoding or "utf-8"
                try:
                    content = raw.decode(encoding)
                except (LookupError, UnicodeDecodeError):
                    content = raw.decode("utf-8", errors="replace")
            return {
                "not_modified": False,
                "content": content,
                "content_type": response.headers.get("Content-Type", ""),
                "etag": response.headers.get("ETag", ""),
                "last_modified": response.headers.get("Last-Modified", ""),
                "userinfo": response.headers.get("Subscription-Userinfo", ""),
                "final_url": current,
            }
        except requests.RequestException as exc:
            raise ProxySubscriptionError("订阅下载失败：网络请求错误") from exc
        finally:
            if response is not None:
                response.close()
    raise ProxySubscriptionError("订阅重定向次数过多")


def public_proxy(proxy: dict | None) -> dict | None:
    if not proxy:
        return None
    return {"server": proxy["server"], "username": proxy.get("username", ""),
            "has_password": bool(proxy.get("password"))}


def request_proxies(proxy: dict | None) -> dict:
    if not proxy:
        return {}
    parsed = urlsplit(proxy["server"])
    auth = ""
    if proxy.get("username") or proxy.get("password"):
        auth = quote(proxy.get("username", ""), safe="") + ":" + quote(proxy.get("password", ""), safe="") + "@"
    url = f"http://{auth}{parsed.netloc}"
    return {"proxies": {"http": url, "https": url}}


@contextmanager
def request_proxy_context(proxy: dict | None):
    """requests uses its native HTTP path or a short-lived local SOCKS adapter."""
    if proxy and urlsplit(proxy["server"]).scheme in ("socks5", "socks5h"):
        relay = HTTPProxyRelay(proxy)
        try:
            yield {"proxies": {"http": relay.url, "https": relay.url}}
        finally:
            relay.close()
    else:
        yield request_proxies(proxy)


class _RelayServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):
        # Socket errors must never print headers or credentials.
        pass


class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        relay = self.server.relay
        client = self.request
        upstream = None
        try:
            if not relay.track(client):
                return
            client.settimeout(15)
            # Read exactly through the header boundary: TLS bytes after CONNECT
            # must remain available for the bidirectional tunnel.
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                byte = client.recv(1)
                if not byte:
                    return
                head.extend(byte)
                if len(head) > 65536:
                    return
            lines = bytes(head[:-4]).split(b"\r\n")
            method, target, version = lines[0].split(b" ", 2)
            if method != b"CONNECT" and urlsplit(target.decode("ascii")).scheme != "http":
                return
            headers = [line for line in lines[1:]
                       if line.split(b":", 1)[0].lower() not in
                       (b"proxy-authorization", b"proxy-connection", b"connection")]
            if relay.scheme in ("socks5", "socks5h"):
                parsed = urlsplit(("//" if method == b"CONNECT" else "") + target.decode("ascii"))
                host = parsed.hostname
                port = parsed.port or (443 if method == b"CONNECT" else 80)
                if not host or parsed.username is not None or not 1 <= port <= 65535:
                    return
                upstream = relay.connect_socks(host, port)
                if not relay.track(upstream):
                    return
                if method == b"CONNECT":
                    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    path = parsed.path or "/"
                    if parsed.query:
                        path += "?" + parsed.query
                    request_line = b" ".join((method, path.encode("ascii"), version))
                    headers.append(b"Connection: close")
                    upstream.sendall(b"\r\n".join([request_line, *headers]) + b"\r\n\r\n")
            else:
                upstream = socket.create_connection(relay.address, timeout=15)
                if not relay.track(upstream):
                    return
                if relay.authorization:
                    headers.append(b"Proxy-Authorization: " + relay.authorization)
                if method != b"CONNECT":
                    headers.append(b"Connection: close")
                upstream.sendall(b"\r\n".join([lines[0], *headers]) + b"\r\n\r\n")
            client.settimeout(30)
            upstream.settimeout(30)
            while not relay.closed:
                readable, _, _ = select.select([client, upstream], [], [], 1)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is client else client).sendall(data)
        except (OSError, ValueError, UnicodeError):
            # A failed proxy must never trigger a direct connection.
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
        finally:
            for sock in (client, upstream):
                if sock:
                    relay.untrack(sock)
                    sock.close()


class HTTPProxyRelay:
    """Forward Chrome's requests to one authenticated HTTP proxy, never direct."""
    def __init__(self, proxy: dict):
        parsed = urlsplit(normalize_server(proxy["server"]))
        self.address = (parsed.hostname, parsed.port)
        self.scheme = parsed.scheme
        self.username = proxy.get("username", "").encode("latin-1")
        self.password = proxy.get("password", "").encode("latin-1")
        if self.scheme in ("socks5", "socks5h") and (len(self.username) > 255 or len(self.password) > 255):
            raise ValueError("SOCKS5 credentials must not exceed 255 bytes")
        self.authorization = None
        if proxy.get("username") or proxy.get("password"):
            credentials = (proxy.get("username", "") + ":" + proxy.get("password", "")).encode("latin-1")
            self.authorization = b"Basic " + base64.b64encode(credentials)
        self.closed = False
        self._sockets = set()
        self._lock = threading.Lock()
        self.server = _RelayServer(("127.0.0.1", 0), _RelayHandler)
        self.server.relay = self
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    @staticmethod
    def _read_exact(sock, size):
        data = bytearray()
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise OSError("SOCKS5 proxy closed the connection")
            data.extend(chunk)
        return bytes(data)

    def connect_socks(self, host, port):
        sock = socket.create_connection(self.address, timeout=15)
        try:
            method = 2 if self.username or self.password else 0
            sock.sendall(bytes((5, 1, method)))
            if self._read_exact(sock, 2) != bytes((5, method)):
                raise OSError("SOCKS5 authentication method rejected")
            if method == 2:
                sock.sendall(bytes((1, len(self.username))) + self.username
                             + bytes((len(self.password),)) + self.password)
                if self._read_exact(sock, 2) != bytes((1, 0)):
                    raise OSError("SOCKS5 authentication failed")
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                domain = host.encode("idna")
                if not 1 <= len(domain) <= 255:
                    raise OSError("SOCKS5 hostname is invalid")
                destination = bytes((3, len(domain))) + domain
            else:
                destination = bytes((1 if address.version == 4 else 4,)) + address.packed
            sock.sendall(bytes((5, 1, 0)) + destination + int(port).to_bytes(2, "big"))
            reply = self._read_exact(sock, 4)
            if reply[:3] != bytes((5, 0, 0)):
                raise OSError("SOCKS5 connection rejected")
            length = {1: 4, 4: 16}.get(reply[3])
            if reply[3] == 3:
                length = self._read_exact(sock, 1)[0]
            if length is None:
                raise OSError("SOCKS5 response is invalid")
            self._read_exact(sock, length + 2)
            return sock
        except Exception:
            sock.close()
            raise

    def track(self, sock):
        with self._lock:
            if self.closed:
                sock.close()
                return False
            self._sockets.add(sock)
            return True

    def untrack(self, sock):
        with self._lock:
            self._sockets.discard(sock)

    def close(self):
        with self._lock:
            if self.closed:
                return
            self.closed = True
            for sock in self._sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
            self._sockets.clear()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
