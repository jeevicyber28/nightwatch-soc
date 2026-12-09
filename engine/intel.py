import ipaddress
from datetime import datetime, timezone
import requests


def classify_indicator(indicator: str) -> tuple[str, str]:
    val = (indicator or "").strip()
    try:
        ip_obj = ipaddress.ip_address(val)
        # Check RFC 5737 TEST-NET before is_private (Python 3.11+ sets is_private on TEST-NET)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
            if ip_obj in ipaddress.ip_network(net):
                return "IP", "Documentation TEST-NET (Synthetic Lab)"
        if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
            return "IP", "Internal / RFC1918"
        return "IP", "Public IPv4/IPv6"
    except ValueError:
        if val.startswith("http://") or val.startswith("https://"):
            return "URL", "Public URL"
        if "." in val:
            return "Domain", "Hostname / Domain"
        return "Indicator", "Custom String"


def enrich_indicator(indicator: str, allow_network: bool = True) -> dict:
    """
    Zero-cost threat intelligence enrichment:
      - RFC1918/private/TEST-NET classification via Python stdlib ipaddress
      - Optional free keyless Geo/ASN via ip-api.com and Abuse.ch URLhaus checks with safe fast fallback
    """
    ind = (indicator or "").strip()
    ind_type, scope = classify_indicator(ind)
    now_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    result = {
        "indicator": ind,
        "type": ind_type,
        "reputation": "Clean" if scope == "Internal / RFC1918" else "Unknown",
        "risk_score": 5 if scope == "Internal / RFC1918" else 35,
        "first_seen": now_date,
        "last_seen": now_date,
        "related_alerts": 0,
        "context": f"Scope: {scope}",
        "sources": ["local-ipaddress-classifier"],
    }

    if scope == "Documentation TEST-NET (Synthetic Lab)":
        result["reputation"] = "Lab Simulator"
        result["risk_score"] = 60
        result["context"] = "RFC 5737 TEST-NET address used for safe red-team telemetry drills."
        return result

    if not allow_network or scope == "Internal / RFC1918":
        return result

    # 1. Free keyless Geo / ASN / Hosting check for Public IPs (ip-api.com)
    if ind_type == "IP":
        try:
            r = requests.get(
                f"http://ip-api.com/json/{ind}?fields=status,country,isp,org,as,proxy,hosting",
                timeout=2.2,
            )
            if r.status_code == 200 and r.json().get("status") == "success":
                d = r.json()
                is_proxy = bool(d.get("proxy"))
                is_hosting = bool(d.get("hosting"))
                asn_info = f"{d.get('country','?')} | {d.get('org') or d.get('isp','?')} ({d.get('as','?')})"
                result["sources"].append("ip-api-free")
                result["context"] = asn_info
                if is_proxy:
                    result["reputation"] = "Suspicious"
                    result["risk_score"] = max(result["risk_score"], 75)
                    result["context"] += " [Proxy/Exit Flag]"
                elif is_hosting:
                    result["risk_score"] = max(result["risk_score"], 48)
                    result["context"] += " [Datacenter/VPS ASN]"
        except Exception:
            pass

    # 2. Free Abuse.ch URLhaus public lookup for public host/domain/IP
    try:
        r2 = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": ind},
            timeout=2.2,
        )
        if r2.status_code == 200:
            q_stat = r2.json().get("query_status")
            result["sources"].append("abuse.ch-urlhaus")
            if q_stat == "ok" and r2.json().get("urls"):
                url_cnt = len(r2.json()["urls"])
                result["reputation"] = "Malicious"
                result["risk_score"] = 95
                result["context"] += f" | Abuse.ch URLhaus hit ({url_cnt} malware URLs)"
    except Exception:
        pass

    return result
