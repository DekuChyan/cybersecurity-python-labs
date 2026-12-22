"""Модульні тести аналізу та правила варіанта 10 (ЛР №4)."""

import copy
from typing import Any

import pytest

from labs.lab04 import analysis

VARIANT = 10
CVE_ID = "CVE-2099-10001"


@pytest.mark.parametrize(
    ("score", "privileges", "expected_decision"),
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (7.5, "LOW", "review"),
        (9.8, "NONE", "other"),
        (8.8, "HIGH", "other"),
    ],
)
def test_variant10_threshold_and_feature(
    sample_payload: dict[str, Any],
    score: float,
    privileges: str,
    expected_decision: str,
) -> None:
    """Перевірити межу порога (< 6.0, == 6.0, > 6.0) і значення ознаки."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["baseScore"] = score
    cvss["privilegesRequired"] = privileges

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == privileges
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "privilegesRequired",
        "expected": "LOW",
    }


def test_not_found_returns_null_data_fields() -> None:
    """Порожній список vulnerabilities формує стан not_found."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}

    record = analysis.extract_record(payload, CVE_ID)
    assert record is None

    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report == {
        "cve_id": CVE_ID,
        "variant": VARIANT,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 6.0,
            "field": "privilegesRequired",
            "expected": "LOW",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_skips_score_analysis(
    sample_payload: dict[str, Any],
) -> None:
    """Статус Rejected дає rejected навіть при високій оцінці."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    cve["vulnStatus"] = "Rejected"
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["privilegesRequired"] = (
        "LOW"
    )

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == (
        "Synthetic vulnerability for offline API testing."
    )
    assert report["score"] is None
    assert report["observed"] is None
    assert report["cvss_version"] is None


def test_missing_status_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутній vulnStatus формує insufficient_data без аналізу оцінок."""
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_metrics_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутність оцінок CVSS v3.1 формує insufficient_data."""
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутність поля privilegesRequired означає брак даних."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    del cvss["privilegesRequired"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, 123, True, "ADMIN", ""])
def test_invalid_variant_field_raises_value_error(
    sample_payload: dict[str, Any],
    bad_value: Any,
) -> None:
    """Некоректний тип або значення privilegesRequired піднімає ValueError."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["privilegesRequired"] = bad_value

    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score",
    ["9.8", True, False, -0.1, 10.1, float("nan"), float("inf")],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    """Некоректний baseScore (рядок, bool, NaN, Inf, поза 0..10) -> помилка."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_primary_metric_has_priority_over_earlier_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перша оцінка Primary має пріоритет над попередньою Secondary."""
    primary_metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    primary_metric["source"] = "nvd@nist.gov"
    primary_metric["cvssData"]["baseScore"] = 7.2
    primary_metric["cvssData"]["privilegesRequired"] = "LOW"

    secondary_metric = copy.deepcopy(primary_metric)
    secondary_metric["type"] = "Secondary"
    secondary_metric["source"] = "cna@example.invalid"
    secondary_metric["cvssData"]["baseScore"] = 4.0
    secondary_metric["cvssData"]["privilegesRequired"] = "HIGH"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 7.2
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "LOW"
    assert report["decision"] == "review"


def test_fallback_to_first_metric_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """За відсутності Primary вибирається перша оцінка зі списку."""
    first = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    first["type"] = "Secondary"
    first["source"] = "first@example.invalid"
    first["cvssData"]["baseScore"] = 6.5
    first["cvssData"]["privilegesRequired"] = "LOW"

    second = copy.deepcopy(first)
    second["source"] = "second@example.invalid"
    second["cvssData"]["baseScore"] = 3.1
    second["cvssData"]["privilegesRequired"] = "HIGH"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first,
        second,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 6.5
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "review"


def test_extract_and_build_do_not_mutate_payload(
    sample_payload: dict[str, Any],
) -> None:
    """Функції аналізу не повинні змінювати переданий словник payload."""
    original = copy.deepcopy(sample_payload)

    record = analysis.extract_record(sample_payload, CVE_ID)
    analysis.build_report(record, CVE_ID, VARIANT)

    assert sample_payload == original
