"""IP geolocation and network intelligence resolution."""
from __future__ import annotations

import ipaddress
import json
import threading
import urllib.request
from datetime import datetime
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo

_GEO_CACHE: Dict[str, Dict[str, Any]] = {}
_GEO_LOCK = threading.Lock()


def is_private_ip(ip: str) -> bool:
    """Check if an IP is loopback, RFC1918 private, link-local, or reserved."""
    clean = (ip or "").strip()
    if not clean:
        return True
    try:
        addr = ipaddress.ip_address(clean)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)
    except ValueError:
        return False


def get_local_time(tz_name: str) -> str:
    """Calculate the target's current local time from their IANA timezone name."""
    if not tz_name or not isinstance(tz_name, str):
        return ""
    try:
        now_dt = datetime.now(ZoneInfo(tz_name.strip()))
        return now_dt.strftime("%Y-%m-%d %H:%M:%S (%Z, UTC%z)")
    except Exception:
        return ""


def lookup_ip(ip: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Resolve geolocation, ISP, ASN, timezone, and connection type for an IP.

    Uses an in-memory cache and falls back gracefully to Cloudflare headers or
    safe defaults on private/unreachable networks.
    """
    clean_ip = (ip or "").strip()
    if not clean_ip:
        clean_ip = "127.0.0.1"

    with _GEO_LOCK:
        if clean_ip in _GEO_CACHE:
            return dict(_GEO_CACHE[clean_ip])

    headers = headers or {}
    cf_country = (headers.get("CF-IPCountry") or headers.get("cf-ipcountry") or "").upper().strip()
    cf_city = headers.get("CF-IPCity") or headers.get("cf-ipcity") or ""
    cf_lat = headers.get("CF-IPLatitude") or headers.get("cf-iplatitude") or ""
    cf_lon = headers.get("CF-IPLongitude") or headers.get("cf-iplongitude") or ""
    cf_tz = headers.get("CF-Timezone") or headers.get("cf-timezone") or ""
    cf_zip = headers.get("CF-Postal-Code") or headers.get("cf-postal-code") or ""

    # Handle local / private addresses immediately
    if is_private_ip(clean_ip):
        res: Dict[str, Any] = {
            "ip": clean_ip,
            "country": cf_country or "Local",
            "country_code": cf_country or "LAN",
            "region": "",
            "city": cf_city or "Local Network",
            "zip": cf_zip or "",
            "lat": float(cf_lat) if cf_lat else None,
            "lon": float(cf_lon) if cf_lon else None,
            "timezone": cf_tz or "",
            "local_time": get_local_time(cf_tz) if cf_tz else "",
            "isp": "Localhost / LAN",
            "org": "Internal Network",
            "as_number": "",
            "connection_type": "Local LAN",
            "is_mobile": False,
            "is_proxy": False,
            "is_hosting": False,
            "maps_url": f"https://www.google.com/maps?q={cf_lat},{cf_lon}" if (cf_lat and cf_lon) else "",
            "ipinfo_url": f"https://ipinfo.io/{clean_ip}",
        }
        with _GEO_LOCK:
            _GEO_CACHE[clean_ip] = res
        return dict(res)

    # Query public GeoIP service (ip-api.com) with a strict 1.5s timeout
    api_url = (
        f"http://ip-api.com/json/{clean_ip}?"
        "fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query"
    )

    data: Dict[str, Any] = {}
    try:
        req = urllib.request.Request(api_url, headers={"User-Agent": "CanaryPDF/1.0"})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status == 200:
                body = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(body)
                if parsed.get("status") == "success":
                    data = parsed
    except Exception:
        data = {}

    country = data.get("country") or cf_country or ""
    country_code = data.get("countryCode") or cf_country or ""
    region = data.get("regionName") or ""
    city = data.get("city") or cf_city or ""
    zip_code = data.get("zip") or cf_zip or ""
    lat = data.get("lat") or (float(cf_lat) if cf_lat else None)
    lon = data.get("lon") or (float(cf_lon) if cf_lon else None)
    timezone = data.get("timezone") or cf_tz or ""
    isp = data.get("isp") or ""
    org = data.get("org") or ""
    as_number = data.get("as") or ""
    is_mobile = bool(data.get("mobile", False))
    is_proxy = bool(data.get("proxy", False))
    is_hosting = bool(data.get("hosting", False))

    if is_mobile:
        conn_type = "Mobile Cellular (4G/5G/LTE)"
    elif is_hosting:
        conn_type = "Datacenter / Hosting / VPN"
    elif is_proxy:
        conn_type = "Proxy / Anonymizer"
    elif isp:
        conn_type = "Broadband / Wi-Fi"
    else:
        conn_type = "Unknown"

    maps_url = f"https://www.google.com/maps?q={lat},{lon}" if (lat and lon) else ""
    local_time = get_local_time(timezone)

    result: Dict[str, Any] = {
        "ip": clean_ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "zip": zip_code,
        "lat": lat,
        "lon": lon,
        "timezone": timezone,
        "local_time": local_time,
        "isp": isp,
        "org": org,
        "as_number": as_number,
        "connection_type": conn_type,
        "is_mobile": is_mobile,
        "is_proxy": is_proxy,
        "is_hosting": is_hosting,
        "maps_url": maps_url,
        "ipinfo_url": f"https://ipinfo.io/{clean_ip}",
    }

    with _GEO_LOCK:
        _GEO_CACHE[clean_ip] = result

    return dict(result)


def format_location(geo: Dict[str, Any]) -> str:
    """Format human-friendly location string."""
    parts = []
    if geo.get("city"):
        parts.append(geo["city"])
    if geo.get("region") and geo.get("region") != geo.get("city"):
        parts.append(geo["region"])
    if geo.get("country"):
        parts.append(geo["country"])
    elif geo.get("country_code"):
        parts.append(geo["country_code"])
    return ", ".join(parts) if parts else "Unknown Location"
