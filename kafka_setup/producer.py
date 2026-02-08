import json
import signal
import time
from datetime import datetime, timedelta, timezone

from config import Settings
from checkpoint import load_checkpoint, save_checkpoint, iso_utc
from kafka_producer_consumer import make_producer, delivery_report
from api_client import NvdClient

def main():
    s = Settings()
    prod = make_producer(s.kafka_bootstrap)
    nvd = NvdClient(
        api_key=s.nvd_api_key,
        timeout=s.request_timeout,
        sleep_between_requests=s.sleep_between_requests,
        results_per_page=s.results_per_page,
    )

    stop = False
    def handle_sig(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    ckpt = load_checkpoint(s.checkpoint_file)
    if ckpt is None:
        ckpt = datetime.now(timezone.utc) - timedelta(hours=2)

    print(f"Starting from checkpoint: {iso_utc(ckpt)}")

    while not stop:
        start = ckpt
        end = datetime.now(timezone.utc)

        try:
            cves = nvd.fetch_modified(start, end)
            sent = 0

            for cve in cves:
                cve_id = cve.get("id") or cve.get("cveId") or "UNKNOWN"

                event = {
                    "source": "nvd",
                    "fetchedAt": iso_utc(datetime.now(timezone.utc)),
                    "window": {"lastModStartDate": iso_utc(start), "lastModEndDate": iso_utc(end)},
                    "cve": cve,
                }

                prod.produce(
                    topic=s.kafka_topic,
                    key=str(cve_id),
                    value=json.dumps(event, ensure_ascii=False),
                    on_delivery=delivery_report,
                )
                prod.poll(0)
                sent += 1

            prod.flush()
            save_checkpoint(s.checkpoint_file, end)
            ckpt = end

            print(f"[INFO] Window {iso_utc(start)} -> {iso_utc(end)} | cves={len(cves)} | sent={sent}")

        except Exception as e:
            print(f"[ERROR] {e}")
            time.sleep(max(s.sleep_between_requests, 10.0))

        for _ in range(s.interval_seconds):
            if stop:
                break
            time.sleep(1)

    print("[INFO] Producer stopped.")

if __name__ == "__main__":
    main()
