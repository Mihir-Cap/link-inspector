from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

TIMEOUT_SECONDS = 10
MAX_REDIRECTS = 5
MAX_BYTES = 1_000_000

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "password", "wallet", "bank", "update", "account", "confirm", "limited",
    "urgent", "bonus", "free", "reward", "gift", "unlock", "recovery"
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".msi", ".bat", ".cmd", ".scr", ".ps1", ".vbs", ".js", ".jse",
    ".jar", ".apk", ".dmg", ".pkg", ".lnk", ".hta", ".iso", ".zip", ".rar"
}

COMMON_COMPOUND_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
}

SECURITY_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "strict-transport-security",
]


class InspectionError(Exception):
    pass


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise InspectionError("Please paste a link.")

    # Accept bare domains/links without scheme
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        raise InspectionError("Only http and https links are allowed.")
    if not parsed.netloc:
        raise InspectionError("That link does not look valid.")
    return parsed.geturl()


def is_localhost_like(host: str) -> bool:
    host = (host or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost")


def is_punycode_or_unicode(host: str) -> bool:
    host = host or ""
    return host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host)


def get_base_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host:
        return host

    # IP or localhost stays as-is
    try:
        ipaddress.ip_address(host)
        return host
    except Exception:
        pass

    parts = host.split(".")
    if len(parts) <= 2:
        return host

    last2 = ".".join(parts[-2:])
    last3 = ".".join(parts[-3:])

    if last2 in COMMON_COMPOUND_TLDS and len(parts) >= 3:
        return last3

    return last2


def is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_hostname(host: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise InspectionError(f"Could not resolve host: {host}") from e

    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)

    if not ips:
        raise InspectionError(f"Could not resolve host: {host}")

    for ip in ips:
        try:
            if not is_public_ip(ip):
                raise InspectionError("Private or local network addresses are blocked.")
        except ValueError:
            raise InspectionError("Invalid IP address detected.")

    return ips


def extract_text_preview(soup: BeautifulSoup) -> str:
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    text = " ".join(soup.stripped_strings)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:900]


def get_meta_content(soup: BeautifulSoup, name: str = None, prop: str = None) -> str:
    if name:
        tag = soup.find("meta", attrs={"name": name})
        if tag and tag.get("content"):
            return tag["content"].strip()
    if prop:
        tag = soup.find("meta", attrs={"property": prop})
        if tag and tag.get("content"):
            return tag["content"].strip()
    return ""


def get_certificate_info(host: str) -> Dict[str, Any] | None:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT_SECONDS) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            return None

        info: Dict[str, Any] = {
            "subject": cert.get("subject", []),
            "issuer": cert.get("issuer", []),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
        }

        if cert.get("notAfter"):
            # Example format: 'Jun 15 12:00:00 2027 GMT'
            dt = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            info["expires_at"] = dt.replace(tzinfo=timezone.utc).isoformat()

        return info
    except Exception:
        return None


def add_check(checks: List[Dict[str, Any]], name: str, ok: bool, detail: str, critical: bool = False) -> None:
    checks.append(
        {
            "name": name,
            "ok": bool(ok),
            "detail": detail,
            "critical": critical,
        }
    )


def inspect_link(raw_url: str) -> Dict[str, Any]:
    original_url = normalize_url(raw_url)
    parsed0 = urlparse(original_url)

    if parsed0.username or parsed0.password:
        raise InspectionError("Links with embedded usernames/passwords are blocked.")

    if not parsed0.hostname:
        raise InspectionError("That link does not look valid.")

    if is_localhost_like(parsed0.hostname):
        raise InspectionError("Localhost links are blocked.")

    # Resolve before touching the page
    initial_host = parsed0.hostname.lower()
    initial_ips = resolve_hostname(initial_host)

    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": "Mozilla/5.0 (LinkInspector/1.0)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8",
        }
    )

    chain: List[Dict[str, Any]] = []
    redirects = 0
    current_url = original_url
    final_response = None

    while True:
        parsed = urlparse(current_url)
        host = parsed.hostname
        if not host:
            raise InspectionError("Invalid redirect destination.")

        if parsed.username or parsed.password:
            raise InspectionError("Redirected to a link containing credentials, which is blocked.")

        if is_localhost_like(host):
            raise InspectionError("Redirected to localhost/private target, which is blocked.")

        resolve_hostname(host.lower())

        try:
            resp = session.get(
                current_url,
                allow_redirects=False,
                timeout=TIMEOUT_SECONDS,
                stream=True,
            )
        except requests.exceptions.SSLError:
            raise InspectionError("TLS/SSL certificate check failed.")
        except requests.RequestException as e:
            raise InspectionError(f"Could not fetch the link: {e.__class__.__name__}")

        chain.append(
            {
                "url": current_url,
                "host": host.lower(),
                "status": resp.status_code,
                "content_type": resp.headers.get("Content-Type", ""),
            }
        )

        if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
            redirects += 1
            if redirects > MAX_REDIRECTS:
                raise InspectionError("Too many redirects.")
            next_url = urljoin(current_url, resp.headers["Location"])
            next_parsed = urlparse(next_url)
            if next_parsed.scheme not in {"http", "https"}:
                raise InspectionError("Redirected to a non-web protocol, which is blocked.")
            current_url = next_url
            continue

        final_response = resp
        break

    if final_response is None:
        raise InspectionError("Could not retrieve the page.")

    final_url = current_url
    parsed_final = urlparse(final_url)
    final_host = (parsed_final.hostname or "").lower()

    # Read a capped amount of data only
    raw = b""
    try:
        for chunk in final_response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            raw += chunk
            if len(raw) >= MAX_BYTES:
                break
    except Exception:
        pass

    content_type = (final_response.headers.get("Content-Type", "") or "").lower()
    mime = content_type.split(";")[0].strip()
    encoding = final_response.encoding or "utf-8"
    text = raw.decode(encoding, errors="replace")

    soup = BeautifulSoup(text, "html.parser") if ("html" in mime or "xml" in mime or mime.startswith("text/") or not mime) else None

    title = ""
    description = ""
    og_title = ""
    og_description = ""
    og_image = ""
    canonical = ""
    content_preview = ""

    if soup is not None:
        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else ""
        description = get_meta_content(soup, name="description")
        og_title = get_meta_content(soup, prop="og:title")
        og_description = get_meta_content(soup, prop="og:description")
        og_image = get_meta_content(soup, prop="og:image")
        canonical_tag = soup.find("link", rel=lambda v: v and "canonical" in v.lower())  # type: ignore[arg-type]
        if canonical_tag and canonical_tag.get("href"):
            canonical = canonical_tag["href"].strip()
        content_preview = extract_text_preview(soup)
    else:
        content_preview = f"Non-HTML content detected ({mime or 'unknown'}). Preview not shown."

    if og_image and parsed_final.scheme in {"http", "https"}:
        og_image = urljoin(final_url, og_image)

    # Security headers
    headers_lower = {k.lower(): v for k, v in final_response.headers.items()}
    security_headers = {h: bool(headers_lower.get(h)) for h in SECURITY_HEADERS}

    # Risk checks
    checks: List[Dict[str, Any]] = []
    score = 0
    critical_fail = False

    # HTTPS
    https_ok = parsed0.scheme == "https"
    add_check(
        checks,
        "HTTPS",
        https_ok,
        "Uses HTTPS." if https_ok else "Not HTTPS. Avoid entering credentials or payment details.",
        critical=False,
    )
    if not https_ok:
        score += 2

    # Public host
    try:
        initial_ips = resolve_hostname(initial_host)
        public_ok = True
        public_detail = ", ".join(initial_ips)
    except InspectionError as e:
        public_ok = False
        public_detail = str(e)
        critical_fail = True
    add_check(checks, "Public network target", public_ok, public_detail, critical=True)
    if not public_ok:
        score += 5

    # Punycode / Unicode lookalike risk
    puny_ok = not is_punycode_or_unicode(initial_host)
    add_check(
        checks,
        "No punycode / Unicode lookalike",
        puny_ok,
        "Looks normal." if puny_ok else "Possible lookalike domain characters detected.",
        critical=False,
    )
    if not puny_ok:
        score += 2

    # Credentials in URL
    creds_ok = not (parsed0.username or parsed0.password)
    add_check(
        checks,
        "No credentials in URL",
        creds_ok,
        "No embedded username/password." if creds_ok else "Credentials found in the link.",
        critical=True,
    )
    if not creds_ok:
        score += 4

    # Redirect count
    redirect_ok = redirects <= 2
    add_check(
        checks,
        "Redirects are limited",
        redirect_ok,
        f"{redirects} redirect(s) followed." if redirects else "No redirects.",
        critical=False,
    )
    if not redirect_ok:
        score += 2

    # Cross-domain redirect
    initial_base = get_base_domain(initial_host)
    final_base = get_base_domain(final_host) if final_host else ""
    same_base_ok = (initial_base == final_base) or (not final_base)
    add_check(
        checks,
        "Same site family after redirect",
        same_base_ok,
        f"{initial_base} → {final_base}" if final_base else "No final domain detected.",
        critical=False,
    )
    if not same_base_ok:
        score += 1

    # Response code
    status_ok = 200 <= final_response.status_code < 300
    add_check(
        checks,
        "Page returned a normal status",
        status_ok,
        f"HTTP {final_response.status_code}.",
        critical=False,
    )
    if not status_ok:
        score += 1

    # Content type
    page_like_ok = ("html" in mime) or mime.startswith("text/") or ("xml" in mime)
    add_check(
        checks,
        "Looks like a web page",
        page_like_ok,
        mime or "Unknown content type",
        critical=False,
    )
    if not page_like_ok:
        score += 1

    # Title/metadata
    title_ok = bool(title or og_title)
    add_check(
        checks,
        "Has title / preview metadata",
        title_ok,
        title or og_title or "No title found.",
        critical=False,
    )
    if not title_ok:
        score += 1

    # Password form
    has_password_field = False
    if soup is not None:
        has_password_field = bool(soup.find("input", attrs={"type": re.compile("^password$", re.I)}))
    add_check(
        checks,
        "No password field on preview page",
        not has_password_field,
        "Password field found." if has_password_field else "No password field detected.",
        critical=False,
    )
    if has_password_field:
        score += 2

    # Suspicious keywords
    suspicious_hits = set()
    haystack = " ".join(
        [
            original_url.lower(),
            final_url.lower(),
            title.lower() if title else "",
            description.lower() if description else "",
            og_title.lower() if og_title else "",
            og_description.lower() if og_description else "",
        ]
    )
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in haystack:
            suspicious_hits.add(kw)

    suspicious_ok = len(suspicious_hits) == 0
    add_check(
        checks,
        "No obvious phishing keywords",
        suspicious_ok,
        "Keywords: " + ", ".join(sorted(suspicious_hits)) if suspicious_hits else "None found.",
        critical=False,
    )
    if not suspicious_ok:
        score += min(3, len(suspicious_hits))

    # Dangerous file extension
    path_lower = (parsed_final.path or "").lower()
    ext_bad = any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS)
    add_check(
        checks,
        "No dangerous file extension",
        not ext_bad,
        path_lower if ext_bad else "No risky file extension.",
        critical=False,
    )
    if ext_bad:
        score += 3

    # Security headers
    for header_name, present in security_headers.items():
        add_check(
            checks,
            header_name.upper().replace("-", " "),
            present,
            "Present." if present else "Missing.",
            critical=False,
        )
        if not present:
            score += 0.25

    # Certificate info for HTTPS
    certificate = None
    if parsed_final.scheme == "https" and final_host and not is_localhost_like(final_host):
        certificate = get_certificate_info(final_host)
        cert_ok = certificate is not None
        add_check(
            checks,
            "HTTPS certificate readable",
            cert_ok,
            "Certificate could be read." if cert_ok else "Could not read the certificate.",
            critical=False,
        )
        if not cert_ok:
            score += 1

    if critical_fail:
        risk_level = "high"
    elif score <= 1.5:
        risk_level = "low"
    elif score <= 4:
        risk_level = "medium"
    else:
        risk_level = "high"

    if risk_level == "low":
        verdict = "Likely safe"
        safe_to_open = True
    elif risk_level == "medium":
        verdict = "Use caution"
        safe_to_open = False
    else:
        verdict = "Unsafe"
        safe_to_open = False

    return {
        "input_url": original_url,
        "final_url": final_url,
        "redirect_chain": chain,
        "metadata": {
            "title": title,
            "description": description,
            "og_title": og_title,
            "og_description": og_description,
            "og_image": og_image,
            "canonical": canonical,
            "content_type": content_type,
            "content_preview": content_preview,
        },
        "domain": {
            "initial_host": initial_host,
            "final_host": final_host,
            "initial_base_domain": initial_base,
            "final_base_domain": final_base,
            "initial_ips": initial_ips,
            "punycode_or_unicode_risk": is_punycode_or_unicode(initial_host),
        },
        "certificate": certificate,
        "security_headers": security_headers,
        "checks": checks,
        "risk": {
            "score": round(score, 2),
            "level": risk_level,
            "verdict": verdict,
            "safe_to_open": safe_to_open,
        },
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/inspect", methods=["POST"])
def api_inspect():
    data = request.get_json(silent=True) or {}
    raw_url = (data.get("url") or "").strip()

    try:
        result = inspect_link(raw_url)
        return jsonify({"ok": True, "result": result})
    except InspectionError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"ok": False, "error": "Unexpected server error while inspecting the link."}), 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)