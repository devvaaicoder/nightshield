"""One authorized HEAD request, no credentials, redirects or body."""
import http.client
import http.cookies
import ipaddress
import ssl
from urllib.parse import urlsplit, urlunsplit
import re

def target_url(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        raise ValueError("Enter a valid HTTP(S) URL.")
    value = value.strip()
    if any(ord(c) < 33 or ord(c) > 126 for c in value) or "\\" in value:
        raise ValueError("Use an ASCII URL without spaces or control characters.")
    p = urlsplit(value)
    if p.scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or "?" in value or "#" in value:
        raise ValueError("Use HTTPS without userinfo, query or fragment.")
    host = p.hostname.lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or ".." in host:
            raise ValueError("Invalid hostname.")
    port = p.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port.")
    if p.scheme == "http" and host == "localhost":
        host = "127.0.0.1"
        ip = ipaddress.ip_address(host)
    if p.scheme == "http" and not (ip and ip.is_loopback):
        raise ValueError("Plain HTTP is permitted only for a local laboratory.")
    netloc = ("[" + host + "]" if ip and ip.version == 6 else host) + (":" + str(port) if port is not None else "")
    return urlunsplit((p.scheme, netloc, p.path or "/", "", ""))

def observations(headers, scheme):
    h = {}
    for k, v in headers:
        if isinstance(k, str) and isinstance(v, str):
            h.setdefault(k.lower(), []).append(v)
    def get(k):
        return ", ".join(h.get(k, []))
    f = []
    for k, rule in [
        ("content-security-policy", "http.csp_missing"),
        ("x-content-type-options", "http.nosniff_missing"),
        ("referrer-policy", "http.referrer_policy_missing"),
    ]:
        if not get(k).strip():
            f.append(rule)
    if scheme == "https" and not get("strict-transport-security").strip():
        f.append("http.hsts_missing")
    if scheme == "http":
        f.append("http.unencrypted_local")
    if not get("x-frame-options") and not re.search(r"(?:^|;)\s*frame-ancestors\s", get("content-security-policy"), re.I):
        f.append("http.framing_policy_missing")
    if get("x-content-type-options") and get("x-content-type-options").strip().lower() != "nosniff":
        f.append("http.nosniff_review")
    if get("access-control-allow-origin").strip() == "*" and get("access-control-allow-credentials").strip().lower() == "true":
        f.append("http.cors_wildcard_credentials_review")
    cookie_counts = {"parsed": 0, "unparsed": 0, "missing_secure": 0,
                     "missing_httponly": 0, "missing_samesite": 0, "none_without_secure": 0}
    for raw in h.get("set-cookie", []):
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw)
        except (http.cookies.CookieError, ValueError):
            cookie_counts["unparsed"] += 1
            continue
        if not c:
            cookie_counts["unparsed"] += 1
        for m in c.values():
            cookie_counts["parsed"] += 1
            if not m["secure"]: cookie_counts["missing_secure"] += 1
            if not m["httponly"]: cookie_counts["missing_httponly"] += 1
            if not m["samesite"]: cookie_counts["missing_samesite"] += 1
            if m["samesite"].lower() == "none" and not m["secure"]:
                cookie_counts["none_without_secure"] += 1
    for k in ("missing_secure", "missing_httponly", "missing_samesite", "none_without_secure", "unparsed"):
        if cookie_counts[k]:
            f.append("cookie." + k)
    return {"findings": sorted(set(f)), "cookies": cookie_counts}

def audit(url):
    url = target_url(url)
    p = urlsplit(url)
    conn = (http.client.HTTPSConnection(p.hostname, p.port, timeout=10, context=ssl.create_default_context())
            if p.scheme == "https" else http.client.HTTPConnection(p.hostname, p.port, timeout=10))
    try:
        conn.request("HEAD", p.path, headers={"User-Agent": "Nightshield/0.7 security configuration audit",
                                               "Connection": "close", "Accept": "*/*"})
        # TLS metadata after the verified connection, before the response may close it.
        tls = {"verified": True, "protocol": conn.sock.version()} if p.scheme == "https" and isinstance(conn.sock, ssl.SSLSocket) else None
        with conn.getresponse() as r:
            result = observations(r.getheaders(), p.scheme)
            # Do not store paths, redirect locations, server banners, Cookie values or bodies.
            result.update({"kind": "web", "origin": p.scheme + "://" + p.netloc, "status": r.status,
                           "tls": tls, "requests": 1, "method": "HEAD",
                           "note": "Header presence is contextual, not proof of vulnerability; no redirects or authenticated requests."})
            return result
    finally:
        conn.close()
