"""Головний CLI-модуль Лабораторної роботи №2 (Варіант 10)."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import run_analysis
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів із підкомандами demo та analyze."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description=(
            "ЛР №2 (Варіант 10): ООП-модель облікового запису та "
            "монітор SSL/TLS сертифікатів."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "demo",
        help="Запустити демонстрацію ООП-класів Завдання 1.",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити монітор термінів дії SSL/TLS сертифікатів.",
    )
    analyze_parser.add_argument(
        "--certs-data",
        type=Path,
        required=True,
        help="Шлях до JSON-файлу з даними про SSL/TLS сертифікати.",
    )
    analyze_parser.add_argument(
        "--days-warning",
        type=int,
        default=30,
        help="Поріг днів до закінчення сертифіката (типово: 30).",
    )
    analyze_parser.add_argument(
        "--output-report",
        type=Path,
        default=Path("labs/lab02/data/ssl_expiry_report.csv"),
        help="Шлях для збереження підсумкового звіту.",
    )
    analyze_parser.add_argument(
        "--format",
        dest="report_format",
        choices=("csv", "json"),
        default="csv",
        help="Формат вихідного звіту: csv або json (типово: csv).",
    )
    analyze_parser.add_argument(
        "--as-of",
        type=str,
        default=None,
        help=(
            "Необов'язкова опорна дата YYYY-MM-DD "
            "(типово використовується поточна дата UTC)."
        ),
    )
    return parser


def _validate_variant() -> bool:
    """Перевірити коректність VARIANT_NUMBER у shared/student.py."""
    return (
        not isinstance(VARIANT_NUMBER, bool)
        and isinstance(VARIANT_NUMBER, int)
        and 1 <= VARIANT_NUMBER <= 15
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI-утиліти ЛР №2."""
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
    )

    if not _validate_variant():
        logging.error("Некоректний VARIANT_NUMBER у shared/student.py.")
        return 2

    parser = build_parser()
    args = parser.parse_args(argv)

    print(
        f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME} | "
        f"Варіант: {VARIANT_NUMBER}\n"
    )

    if args.command == "demo":
        run_demo()
        return 0

    return run_analysis(
        certs_data=args.certs_data,
        days_warning=args.days_warning,
        output_report=args.output_report,
        report_format=args.report_format,
        as_of=args.as_of,
    )


if __name__ == "__main__":
    raise SystemExit(main())
