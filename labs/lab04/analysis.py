"""Перевірка відповіді NVD API 2.0 та аналіз за правилом варіанта (ЛР №4)."""

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class VariantRule:
    """Навчальне правило відбору вразливості для ручного огляду."""

    threshold: float
    field: str
    expected: str


RULES: dict[int, VariantRule] = {
    1: VariantRule(7.0, "attackVector", "NETWORK"),
    2: VariantRule(8.0, "attackComplexity", "LOW"),
    3: VariantRule(7.0, "privilegesRequired", "NONE"),
    4: VariantRule(8.0, "userInteraction", "NONE"),
    5: VariantRule(7.0, "confidentialityImpact", "HIGH"),
    6: VariantRule(7.0, "integrityImpact", "HIGH"),
    7: VariantRule(7.0, "availabilityImpact", "HIGH"),
    8: VariantRule(9.0, "scope", "CHANGED"),
    9: VariantRule(5.0, "attackVector", "LOCAL"),
    10: VariantRule(6.0, "privilegesRequired", "LOW"),
    11: VariantRule(6.0, "userInteraction", "REQUIRED"),
    12: VariantRule(6.0, "confidentialityImpact", "LOW"),
    13: VariantRule(6.0, "integrityImpact", "LOW"),
    14: VariantRule(6.0, "availabilityImpact", "LOW"),
    15: VariantRule(8.0, "attackComplexity", "HIGH"),
}

ALLOWED_CVSS_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _validate_optional_nonempty_str(
    mapping: dict[str, Any],
    key: str,
    label: str,
) -> str | None:
    """Перевірити необов'язкове поле: відсутнє -> None, наявне -> non-empty."""
    if key not in mapping:
        return None
    value = mapping[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {label} має бути непорожнім рядком.")
    return value


def _extract_english_description(cve: dict[str, Any]) -> str | None:
    """Перевірити масив descriptions і повернути перший непорожній en-опис."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле descriptions має бути списком.")

    selected: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути словником.")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Елемент descriptions потребує рядки lang/value.")
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _validate_base_score(cvss_data: dict[str, Any]) -> float:
    """Перевірити, що baseScore є скінченним числом 0..10 (не bool)."""
    if "baseScore" not in cvss_data:
        raise ValueError("У cvssData відсутнє обов'язкове поле baseScore.")
    raw_score = cvss_data["baseScore"]
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        raise ValueError("Поле baseScore має бути числом, не bool.")
    score = float(raw_score)
    if not math.isfinite(score) or not (0.0 <= score <= 10.0):
        raise ValueError("Поле baseScore має бути в діапазоні 0..10.")
    return score


def _select_cvss_v31_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Знайти і вибрати одну метрику CVSS v3.1 (пріоритет Primary)."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле metrics має бути словником.")

    if "cvssMetricV31" not in metrics:
        return None
    metric_list = metrics["cvssMetricV31"]
    if not isinstance(metric_list, list):
        raise ValueError("Поле cvssMetricV31 має бути списком.")
    if not metric_list:
        return None

    for entry in metric_list:
        if not isinstance(entry, dict):
            raise ValueError("Елемент cvssMetricV31 має бути словником.")

    for entry in metric_list:
        if entry.get("type") == "Primary":
            return entry
    return metric_list[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD API та витягти нормалізований запис CVE.

    Формат поверненого словника (або None, якщо vulnerabilities порожній):
        {
            "cve_id": str,
            "description": str | None,
            "vuln_status": str | None,
            "has_metric": bool,
            "cvss_version": str | None,
            "score": float | None,
            "score_source": str | None,
            "vector": str | None,
            "cvss_data": dict[str, Any] | None,
        }
    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD має бути JSON-об'єктом (словником).")

    if "vulnerabilities" not in payload:
        raise ValueError("У відповіді відсутнє поле vulnerabilities.")
    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("Поле vulnerabilities має бути списком.")
    if len(vulnerabilities) > 1:
        raise ValueError("Очікується нуль або один елемент у vulnerabilities.")
    if not vulnerabilities:
        return None

    wrapper = vulnerabilities[0]
    if not isinstance(wrapper, dict) or not isinstance(
        wrapper.get("cve"), dict
    ):
        raise ValueError("Елемент vulnerabilities має містити словник cve.")

    cve = wrapper["cve"]
    actual_id = cve.get("id")
    if not isinstance(actual_id, str) or actual_id != cve_id:
        raise ValueError(
            f"Ідентифікатор cve.id ({actual_id!r}) не збігається з {cve_id!r}."
        )

    vuln_status = _validate_optional_nonempty_str(
        cve, "vulnStatus", "vulnStatus"
    )
    description = _extract_english_description(cve)

    base_record: dict[str, Any] = {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "has_metric": False,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return base_record

    selected_metric = _select_cvss_v31_metric(cve)
    if selected_metric is None:
        return base_record

    cvss_data = selected_metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("У вибраній оцінці cvssData має бути словником.")

    score = _validate_base_score(cvss_data)
    cvss_version = _validate_optional_nonempty_str(
        cvss_data, "version", "cvssData.version"
    )
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError("Поле cvssData.version має дорівнювати '3.1'.")

    vector = _validate_optional_nonempty_str(
        cvss_data, "vectorString", "cvssData.vectorString"
    )
    score_source = _validate_optional_nonempty_str(
        selected_metric, "source", "source"
    )

    base_record.update(
        {
            "has_metric": True,
            "cvss_version": cvss_version,
            "score": score,
            "score_source": score_source,
            "vector": vector,
            "cvss_data": dict(cvss_data),
        }
    )
    return base_record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Застосувати правило варіанта до запису й сформувати словник звіту."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise ValueError("Номер варіанта має бути цілим числом.")
    if variant not in RULES:
        raise ValueError("Номер варіанта має бути в межах від 1 до 15.")

    rule = RULES[variant]
    rule_dict = {
        "threshold": rule.threshold,
        "field": rule.field,
        "expected": rule.expected,
    }

    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule_dict,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]

    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    if record["vuln_status"] is None or not record["has_metric"]:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]

    cvss_data = record["cvss_data"]
    if not isinstance(cvss_data, dict):
        raise ValueError("У внутрішньому записі відсутній словник cvss_data.")

    if rule.field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[rule.field]
    allowed = ALLOWED_CVSS_VALUES[rule.field]
    if not isinstance(observed, str) or observed not in allowed:
        raise ValueError(
            f"Неприпустиме значення поля {rule.field}: {observed!r}."
        )

    report["observed"] = observed
    if record["score"] >= rule.threshold and observed == rule.expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
