import os
from datetime import datetime, timezone
from dateutil import parser as dtparser

def iso_utc(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def load_checkpoint(path: str) -> datetime | None:
    if not os.path.exists(path):
        return None
    raw = open(path, "r", encoding="utf-8").read().strip()
    if not raw:
        return None
    return dtparser.isoparse(raw)

def save_checkpoint(path: str, dt: datetime) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(iso_utc(dt))
    os.replace(tmp, path)
