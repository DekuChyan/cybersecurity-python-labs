"""HTTP-клієнт для NVD CVE API 2.0 (ЛР №4)."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, int] = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Відповідь NVD API має статус, відмінний від очікуваного 200."""

    def __init__(self, status_code: int) -> None:
        """Зберегти фактичний HTTP-статус відповіді."""
        self.status_code = status_code
        super().__init__(f"Неочікуваний HTTP-статус: {status_code}")


def build_headers() -> dict[str, str]:
    """Сформувати HTTP-заголовки запиту з опціональним ключем NVD_API_KEY."""
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит до NVD API для заданого ідентифікатора CVE."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
