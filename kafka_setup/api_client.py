import time
from datetime import datetime
from typing import Any, Dict, List, Optional

import requests

from checkpoint import iso_utc

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

class NvdClient:
    def __init__(
        self,
        api_key: Optional[str],
        timeout: int = 30,
        sleep_between_requests: float = 6.0,
        results_per_page: int = 2000,
    ):
        self.api_key = api_key.strip()
        self.timeout = timeout
        self.sleep_between_requests = sleep_between_requests
        self.results_per_page = max(1, min(int(results_per_page), 2000))
        self.session = requests.Session()

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        while True:
            r = self.session.get(
                NVD_BASE_URL,
                params=params,
                headers=self._headers(),
                timeout=self.timeout,
            )

            if r.status_code == 200:
                return r.json()

            if r.status_code in (429, 500, 502, 503, 504): # rate limit, privremena greska
                time.sleep(max(self.sleep_between_requests, 6.0))
                continue

            raise RuntimeError(f"NVD error {r.status_code}: {r.url} | {r.text[:300]}")

    def fetch_modified(self, start: datetime, end: datetime) -> List[Dict[str, Any]]:
        start_s, end_s = iso_utc(start), iso_utc(end)
        start_index = 0
        out: List[Dict[str, Any]] = []
        total = None

        while True:
            params = {
                "lastModStartDate": start_s,
                "lastModEndDate": end_s,
                "resultsPerPage": self.results_per_page,
                "startIndex": start_index,
            }

            data = self._get(params)

            vulns = data.get("vulnerabilities") or []
            if total is None:
                total = int(data.get("totalResults", 0))

            for item in vulns:
                cve = (item or {}).get("cve") or {}
                out.append(cve)

            start_index += int(data.get("resultsPerPage", self.results_per_page))
            if start_index >= total:
                break

            time.sleep(self.sleep_between_requests)

        return out