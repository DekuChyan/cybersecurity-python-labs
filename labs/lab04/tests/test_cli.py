"""Інтеграційні тести CLI-інтерфейсу ЛР №4."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client
from labs.lab04 import main as lab04_main

SAMPLE_FILE = (
    Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
)


def test_cli_local_sample_outputs_other_for_variant10(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Локальний запуск із nvd_sample.json дає other для варіанта 10."""
    exit_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.err == ""

    report = json.loads(captured.out)
    assert report["cve_id"] == "CVE-2099-10001"
    assert report["variant"] == 10
    assert report["score"] == 9.8
    assert report["observed"] == "NONE"
    assert report["decision"] == "other"


def test_cli_local_tmp_file_review_decision(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Локальний файл зі score=6.0 та privilegesRequired=LOW дає review."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["baseScore"] = 6.0
    cvss["privilegesRequired"] = "LOW"

    local_file = tmp_path / "review_case.json"
    local_file.write_text(json.dumps(sample_payload), encoding="utf-8")

    exit_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(local_file)]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["decision"] == "review"
    assert report["observed"] == "LOW"


def test_cli_invalid_json_file_returns_code_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Пошкоджений локальний JSON завершується з кодом 1 і записом у stderr."""
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    exit_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(bad_file)]
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "JSON" in captured.err


def test_cli_missing_input_file_returns_code_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутній локальний файл завершується з кодом 1 і записом у stderr."""
    missing = tmp_path / "does_not_exist.json"

    exit_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(missing)]
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""


@pytest.mark.parametrize(
    "bad_cve",
    ["cve-2099-10001", "CVE-2099-123", "CVE-20-1234", "INVALID"],
)
def test_cli_invalid_cve_format_returns_code_2(
    bad_cve: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Некоректний формат --cve повертає код 2 і повідомлення у stderr."""
    exit_code = lab04_main.main(["--cve", bad_cve])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "--cve" in captured.err


def test_cli_missing_required_cve_exits_with_code_2(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутність обов'язкового --cve викликає SystemExit(2)."""
    with pytest.raises(SystemExit) as exc_info:
        lab04_main.main([])

    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--cve" in captured.err


@pytest.mark.parametrize("bad_variant", [0, 16, True, "10"])
def test_cli_invalid_variant_returns_code_2(
    monkeypatch: pytest.MonkeyPatch,
    bad_variant: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Некоректний VARIANT_NUMBER у модулі main повертає код 2."""
    monkeypatch.setattr(lab04_main, "VARIANT_NUMBER", bad_variant)

    exit_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_FILE)]
    )

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err


def test_cli_http_error_does_not_leak_key_or_body(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """HTTP-помилка повертає код 1 і статус, але не виводить ключ чи тіло."""
    secret_key = "SUPER-SECRET-API-KEY"
    secret_body = "SENSITIVE-BACKEND-BODY"
    monkeypatch.setenv("NVD_API_KEY", secret_key)

    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.text = secret_body
    response.raise_for_status.side_effect = requests.HTTPError(
        f"404 error with {secret_body}", response=response
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )

    exit_code = lab04_main.main(["--cve", "CVE-2099-10001"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "404" in captured.err
    assert secret_key not in captured.err
    assert secret_body not in captured.err
