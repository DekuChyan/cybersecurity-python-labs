"""CLI-утиліта для перегляду й аналізу CVE через NVD API 2.0 (ЛР №4)."""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.ASCII)


def load_response(path: Path) -> Any:
    """Прочитати та декодувати локальний UTF-8 JSON-файл відповіді NVD."""
    raw_text = path.read_text(encoding="utf-8")
    return json.loads(raw_text)


def _build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Пошук запису CVE у NVD API 2.0 та аналіз за CVSS v3.1.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор CVE у форматі CVE-YYYY-NNNN+.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Необов'язковий шлях до локального JSON-файлу відповіді NVD.",
    )
    return parser


def _is_valid_variant(value: Any) -> bool:
    """Перевірити, що номер варіанта є цілим числом від 1 до 15 (не bool)."""
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and 1 <= value <= 15
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Виконати CLI-запит і повернути код завершення (0, 1 або 2)."""
    if not _is_valid_variant(VARIANT_NUMBER):
        print(
            "Помилка конфігурації: VARIANT_NUMBER має бути цілим 1..15.",
            file=sys.stderr,
        )
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            "Помилка аргументу --cve: очікується формат CVE-YYYY-NNNN+.",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        print(
            "Помилка мережі: перевищено таймаут очікування NVD API.",
            file=sys.stderr,
        )
        return 1
    except requests.exceptions.ConnectionError:
        print(
            "Помилка мережі: не вдалося з'єднатися з NVD API.",
            file=sys.stderr,
        )
        return 1
    except requests.exceptions.HTTPError as exc:
        code = (
            exc.response.status_code
            if exc.response is not None
            else "невідомий"
        )
        print(
            f"HTTP-помилка під час звернення до NVD API (статус {code}).",
            file=sys.stderr,
        )
        return 1
    except api_client.UnexpectedStatusError as exc:
        print(
            f"Неочікуваний HTTP-статус відповіді NVD API: {exc.status_code}.",
            file=sys.stderr,
        )
        return 1
    except (requests.exceptions.JSONDecodeError, json.JSONDecodeError):
        print(
            "Помилка даних: не вдалося декодувати JSON-відповідь.",
            file=sys.stderr,
        )
        return 1
    except requests.exceptions.RequestException:
        print(
            "Мережева помилка під час виконання запиту до NVD API.",
            file=sys.stderr,
        )
        return 1
    except (
        FileNotFoundError,
        IsADirectoryError,
        PermissionError,
        UnicodeDecodeError,
        OSError,
    ):
        print(
            f"Помилка читання локального файлу: {args.input}",
            file=sys.stderr,
        )
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Помилка перевірки даних: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
