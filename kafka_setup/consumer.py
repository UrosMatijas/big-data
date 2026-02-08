import json
import os
import signal
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pandas as pd

from config import Settings
from kafka_producer_consumer import make_consumer

def iso_now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def extract_cvss_fields(cve: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV3", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            m = arr[0] or {}
            cvss = m.get("cvssData") or {}
            return {
                "cvss_metric_key": key,
                "cvss_version": cvss.get("version"),
                "cvss_vector": cvss.get("vectorString"),
                "cvss_score": cvss.get("baseScore"),
                "cvss_severity": m.get("baseSeverity") or cvss.get("baseSeverity"),
                "attackVector": cvss.get("attackVector") or cvss.get("accessVector"),
                "attackComplexity": cvss.get("attackComplexity") or cvss.get("accessComplexity"),
                "privilegesRequired": cvss.get("privilegesRequired"),
                "userInteraction": cvss.get("userInteraction") or cvss.get("userInteractionRequired"),
                "scope": cvss.get("scope"),
                "confidentialityImpact": cvss.get("confidentialityImpact"),
                "integrityImpact": cvss.get("integrityImpact"),
                "availabilityImpact": cvss.get("availabilityImpact"),
            }
    return {
        "cvss_metric_key": None,
        "cvss_version": None,
        "cvss_vector": None,
        "cvss_score": None,
        "cvss_severity": None,
        "attackVector": None,
        "attackComplexity": None,
        "privilegesRequired": None,
        "userInteraction": None,
        "scope": None,
        "confidentialityImpact": None,
        "integrityImpact": None,
        "availabilityImpact": None,
    }

def extract_english_description(cve: Dict[str, Any]) -> Optional[str]:
    for d in (cve.get("descriptions") or []):
        if d.get("lang") == "en":
            return d.get("value")
    return None

def extract_cwe_ids(cve: Dict[str, Any]) -> List[str]:
    out = []
    for w in (cve.get("weaknesses") or []):
        for d in (w.get("description") or []):
            v = d.get("value")
            if v:
                out.append(v)
    return sorted(set(out))

def extract_cpe_criteria(cve: Dict[str, Any]) -> List[str]:
    out = []
    for conf in (cve.get("configurations") or []):
        for node in (conf.get("nodes") or []):
            for cm in (node.get("cpeMatch") or []):
                crit = cm.get("criteria")
                if crit:
                    out.append(crit)
    return out

def parse_vendor_product_from_cpe(cpe: str) -> Dict[str, Optional[str]]:
    # cpe:2.3:a:vendor:product:version:...
    parts = cpe.split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        return {"vendor": parts[3], "product": parts[4]}
    return {"vendor": None, "product": None}

def flatten_event(event: Dict[str, Any]) -> Dict[str, Any]:
    cve = event.get("cve") or {}
    cpes = extract_cpe_criteria(cve)

    vendors = []
    products = []
    for cpe in cpes:
        vp = parse_vendor_product_from_cpe(cpe)
        if vp["vendor"]:
            vendors.append(vp["vendor"])
        if vp["product"]:
            products.append(vp["product"])

    row = {
        "ingest_ts": iso_now_utc(),
        "source": event.get("source"),
        "fetchedAt": event.get("fetchedAt"),
        "window_start": (event.get("window") or {}).get("lastModStartDate"),
        "window_end": (event.get("window") or {}).get("lastModEndDate"),
        "cve_id": cve.get("id") or cve.get("cveId"),
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "vulnStatus": cve.get("vulnStatus"),
        "description_en": extract_english_description(cve),
        "cwe_ids": extract_cwe_ids(cve),
        "cpe_criteria": cpes,
        "vendors": sorted(set(vendors)),
        "products": sorted(set(products)),
    }
    row.update(extract_cvss_fields(cve))
    return row

def write_parquet(rows: List[Dict[str, Any]], out_dir: str) -> None:
    if not rows:
        return

    df = pd.DataFrame(rows)

    # particionisanje po ingest datumu
    ingest_date = df["ingest_ts"].iloc[0][:10]  # YYYY-MM-DD
    part_dir = os.path.join(out_dir, f"ingest_date={ingest_date}")
    os.makedirs(part_dir, exist_ok=True)

    filename = f"part-{int(time.time())}-{uuid.uuid4().hex[:8]}.parquet"
    path = os.path.join(part_dir, filename)

    df.to_parquet(path, index=False)
    print(f"[WRITE] {len(df)} rows -> {path}")

def main():
    s = Settings()
    c = make_consumer(s.kafka_bootstrap, s.kafka_group_id)

    out_dir = os.getenv("OUT_DIR", "data/cve_parquet")

    flush_every = int(os.getenv("FLUSH_EVERY", "1000"))

    os.makedirs(out_dir, exist_ok=True)

    running = True

    def handle_sig(_sig, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    c.subscribe([s.kafka_topic])
    print(f"Consuming topic={s.kafka_topic} group={s.kafka_group_id}")
    print(f"Writing parquet to: {os.path.abspath(out_dir)} | flush_every={flush_every}")

    buffer: List[Dict[str, Any]] = []

    try:
        while running:
            msg = c.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                print(f"Error - {msg.error()}")
                continue

            event = json.loads(msg.value().decode("utf-8"))
            buffer.append(flatten_event(event))

            if len(buffer) >= flush_every:
                write_parquet(buffer, out_dir)
                buffer.clear()

    finally:
        write_parquet(buffer, out_dir)
        c.close()
        print("[INFO] Consumer closed.")

if __name__ == "__main__":
    main()
