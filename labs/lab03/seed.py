"""Початкове заповнення бази SQLite з labs/lab03/data/seed.json."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from labs.lab03.database import (
    BASE_DIR,
    get_connection,
    initialize_database,
)
from labs.lab03.schemas import SeedPayload

SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_seed_payload(path: Path = SEED_PATH) -> SeedPayload:
    """Прочитати та провалідувати JSON-файл початкових даних."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return SeedPayload.model_validate(raw)


def seed_database(path: Path = SEED_PATH) -> bool:
    """Заповнити порожню базу категоріями та записами в одній транзакції."""
    initialize_database()
    payload = load_seed_payload(path)

    with closing(get_connection()) as connection:
        cat_count = connection.execute(
            "SELECT COUNT(*) FROM categories"
        ).fetchone()[0]
        rec_count = connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print(
                f"База вже містить дані (категорій: {cat_count}, "
                f"записів: {rec_count}). Повторне заповнення пропущено."
            )
            return False

        with connection:
            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(cat.id, cat.name) for cat in payload.categories],
            )
            connection.executemany(
                """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        rec.code,
                        rec.title,
                        rec.category_id,
                        rec.value,
                        rec.status,
                    )
                    for rec in payload.records
                ],
            )

    print(
        f"Успішно додано {len(payload.categories)} категорії та "
        f"{len(payload.records)} записів."
    )
    return True


def main() -> int:
    """Точка входу скрипту початкового заповнення."""
    try:
        seed_database()
        return 0
    except FileNotFoundError:
        print(f"Помилка: файл {SEED_PATH} не знайдено.", file=sys.stderr)
    except json.JSONDecodeError as exc:
        print(f"Помилка формату JSON у seed.json: {exc}", file=sys.stderr)
    except ValidationError as exc:
        print(f"Некоректні початкові дані:\n{exc}", file=sys.stderr)
    except sqlite3.IntegrityError as exc:
        print(
            f"Порушення обмежень БД (пакет скасовано): {exc}",
            file=sys.stderr,
        )
    except sqlite3.Error as exc:
        print(f"Помилка SQLite: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
