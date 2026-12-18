"""Завдання 2 (Варіант 10): Монітор термінів дії SSL/TLS сертифікатів."""

from __future__ import annotations

import csv
import json
import logging
import re
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

WEAK_SIGNATURE_RE = re.compile(r"(md5|sha1)", re.IGNORECASE)
RSA_ALGORITHM_RE = re.compile(r"rsa", re.IGNORECASE)
MIN_RSA_KEY_BITS = 2048
REQUIRED_FIELDS = (
    "domain",
    "issuer",
    "validFrom",
    "validTo",
    "keyLength",
    "signatureAlgorithm",
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CertificateAuditResult:
    """Результат аудиту одного SSL/TLS сертифіката."""

    domain: str
    issuer: str
    valid_from: str
    valid_to: str
    days_left: int
    status: str
    key_length: int
    signature_algorithm: str
    weak_crypto: bool
    weak_reasons: str


def load_certificates(certs_path: Path) -> list[dict[str, Any]]:
    """Зчитати та перевірити базову структуру JSON-файлу сертифікатів."""
    if not certs_path.exists():
        raise FileNotFoundError(f"Файл сертифікатів не знайдено: {certs_path}")
    if not certs_path.is_file():
        raise ValueError(f"Шлях не є файлом: {certs_path}")

    raw_text = certs_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if not isinstance(data, list):
        raise ValueError("Корінь JSON має бути списком сертифікатів.")

    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Елемент #{idx} має бути JSON-об'єктом.")
        missing = [field for field in REQUIRED_FIELDS if field not in item]
        if missing:
            raise ValueError(
                f"Елемент #{idx} не містить обов'язкових полів: {missing}"
            )
    return data


def _parse_iso_date(value: Any, field_name: str) -> date:
    """Розібрати дату у форматі YYYY-MM-DD."""
    if not isinstance(value, str):
        raise ValueError(f"Поле {field_name} має бути рядком дати.")
    return datetime.strptime(value, "%Y-%m-%d").date()


def evaluate_certificate(
    cert: dict[str, Any],
    reference_date: date,
    days_warning: int,
) -> CertificateAuditResult:
    """Оцінити термін дії та криптографічну стійкість одного сертифіката."""
    domain = str(cert["domain"]).strip()
    issuer = str(cert["issuer"]).strip()
    valid_from = _parse_iso_date(cert["validFrom"], "validFrom")
    valid_to = _parse_iso_date(cert["validTo"], "validTo")

    key_length = cert["keyLength"]
    if isinstance(key_length, bool) or not isinstance(key_length, int):
        raise ValueError(f"Некоректне значення keyLength для {domain!r}.")

    sig_alg = str(cert["signatureAlgorithm"]).strip()

    delta: timedelta = valid_to - reference_date
    days_left = delta.days

    if days_left < 0:
        status = "EXPIRED"
    elif days_left <= days_warning:
        status = "WARNING"
    else:
        status = "OK"

    reasons: list[str] = []
    if WEAK_SIGNATURE_RE.search(sig_alg):
        reasons.append(f"weak signature ({sig_alg})")
    if RSA_ALGORITHM_RE.search(sig_alg) and key_length < MIN_RSA_KEY_BITS:
        reasons.append(f"weak RSA key ({key_length} bits)")

    return CertificateAuditResult(
        domain=domain,
        issuer=issuer,
        valid_from=valid_from.isoformat(),
        valid_to=valid_to.isoformat(),
        days_left=days_left,
        status=status,
        key_length=key_length,
        signature_algorithm=sig_alg,
        weak_crypto=bool(reasons),
        weak_reasons="; ".join(reasons) if reasons else "none",
    )


def save_report(
    results: list[CertificateAuditResult],
    issuer_stats: Counter[str],
    output_path: Path,
    report_format: str,
) -> None:
    """Зберегти звіт аудиту у форматі CSV або JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if report_format == "json":
        payload = {
            "summary": {
                "total": len(results),
                "expired": sum(1 for r in results if r.status == "EXPIRED"),
                "warning": sum(1 for r in results if r.status == "WARNING"),
                "ok": sum(1 for r in results if r.status == "OK"),
                "weak_crypto": sum(1 for r in results if r.weak_crypto),
            },
            "issuers": dict(issuer_stats),
            "certificates": [asdict(r) for r in results],
        }
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return

    fieldnames = (
        list(asdict(results[0]).keys())
        if results
        else [
            "domain",
            "issuer",
            "valid_from",
            "valid_to",
            "days_left",
            "status",
            "key_length",
            "signature_algorithm",
            "weak_crypto",
            "weak_reasons",
        ]
    )
    with output_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for item in results:
            writer.writerow(asdict(item))


def run_analysis(
    certs_data: Path,
    days_warning: int,
    output_report: Path,
    report_format: str,
    as_of: str | None = None,
) -> int:
    """Виконати повний цикл аудиту SSL/TLS сертифікатів."""
    if days_warning < 0:
        logger.error("Параметр --days-warning не може бути від'ємним.")
        return 2

    try:
        if as_of is not None:
            reference_date = _parse_iso_date(as_of, "--as-of")
        else:
            reference_date = datetime.now(timezone.utc).date()
    except ValueError as exc:
        logger.error("Некоректна дата --as-of: %s", exc)
        return 2

    logger.info("Loading SSL certificates data from %s...", certs_data)
    try:
        raw_certs = load_certificates(certs_data)
        results = [
            evaluate_certificate(cert, reference_date, days_warning)
            for cert in raw_certs
        ]
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError) as e:
        logger.error("Помилка обробки сертифікатів: %s", e)
        return 1

    logger.info(
        "Audited %d domain certificates (reference date: %s).",
        len(results),
        reference_date.isoformat(),
    )

    print("\n=== Certificate Expiry & Safety Status ===")
    header = (
        f"{'Domain':<30} | {'Issuer':<14} | {'Days Left':>9} | "
        f"{'Status':<7} | {'Key':>4} | {'Signature Alg'}"
    )
    print(header)
    print("-" * len(header))

    for res in results:
        alg_label = (
            f"{res.signature_algorithm} (WEAK)"
            if res.weak_crypto
            else res.signature_algorithm
        )
        print(
            f"{res.domain:<30} | {res.issuer:<14} | {res.days_left:>9} | "
            f"{res.status:<7} | {res.key_length:>4} | {alg_label}"
        )

    issuer_stats: Counter[str] = Counter(res.issuer for res in results)
    print("\n=== Issuer Statistics ===")
    for issuer, count in issuer_stats.most_common():
        print(f"  {issuer:<16}: {count}")

    expired_count = sum(1 for r in results if r.status == "EXPIRED")
    expiring_count = sum(1 for r in results if r.status == "WARNING")
    weak_items = [r for r in results if r.weak_crypto]

    print()
    if expired_count or expiring_count:
        logger.warning(
            "%d certificate(s) EXPIRED! %d certificate(s) expiring within "
            "%d days!",
            expired_count,
            expiring_count,
            days_warning,
        )
    for weak in weak_items:
        logger.warning(
            "Weak cryptography on %s: %s", weak.domain, weak.weak_reasons
        )

    try:
        save_report(results, issuer_stats, output_report, report_format)
    except OSError as exc:
        logger.error("Не вдалося зберегти звіт %s: %s", output_report, exc)
        return 1

    logger.info("Report saved to %s", output_report)
    return 0
