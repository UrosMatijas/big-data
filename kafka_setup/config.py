from dataclasses import dataclass
import os

@dataclass(frozen=True)
class Settings:
    kafka_bootstrap: str = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    kafka_topic: str = os.getenv("KAFKA_TOPIC", "cve_raw")
    kafka_group_id: str = os.getenv("KAFKA_GROUP_ID", "cve-parquet-1")

    nvd_api_key: str = os.getenv("NVD_API_KEY", "") # API KEY HERE
    checkpoint_file: str = os.getenv("CHECKPOINT_FILE", "checkpoint_lastmod.txt")

    interval_seconds: int = int(os.getenv("INTERVAL_SECONDS", "3600"))
    sleep_between_requests: float = float(os.getenv("SLEEP_BETWEEN_REQUESTS", "6"))

    results_per_page: int = int(os.getenv("RESULTS_PER_PAGE", "2000"))
    request_timeout: int = int(os.getenv("REQUEST_TIMEOUT_SECONDS", "30"))
