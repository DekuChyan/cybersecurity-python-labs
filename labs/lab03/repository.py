"""Параметризовані SQL-операції шару доступу до даних (без FastAPI)."""

import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection
from labs.lab03.schemas import (
    CategoryCreate,
    CategoryRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
)


class NotFoundError(Exception):
    """Запитаний запис або категорія не існує в базі даних."""


class ConflictError(Exception):
    """Порушення унікальності або обмеження зовнішнього ключа."""


_RECORD_SELECT = """
    SELECT
        r.id,
        r.code,
        r.title,
        r.category_id,
        c.name AS category_name,
        r.value,
        r.status
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""


def _row_to_record(row: sqlite3.Row) -> RecordRead:
    """Перетворити рядок SQLite на Pydantic-модель RecordRead."""
    return RecordRead(
        id=row["id"],
        code=row["code"],
        title=row["title"],
        category_id=row["category_id"],
        category_name=row["category_name"],
        value=row["value"],
        status=row["status"],
    )


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    """Перевірити існування категорії за ідентифікатором."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _fetch_record_by_id(
    connection: sqlite3.Connection,
    record_id: int,
) -> RecordRead | None:
    """Отримати запис із назвою категорії в активному з'єднанні."""
    row = connection.execute(
        f"{_RECORD_SELECT} WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    return _row_to_record(row) if row is not None else None


def list_categories() -> list[CategoryRead]:
    """Повернути всі категорії, відсортовані за id за зростанням."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [CategoryRead(id=r["id"], name=r["name"]) for r in rows]


def create_category(data: CategoryCreate) -> CategoryRead:
    """Створити нову категорію та повернути її з присвоєним id."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (data.name,),
                )
                new_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError("Категорія з такою назвою вже існує.") from exc

        if new_id is None:
            raise sqlite3.OperationalError("Не вдалося отримати id категорії.")
        return CategoryRead(id=int(new_id), name=data.name)


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію за id або підняти NotFound/Conflict."""
    with closing(get_connection()) as connection:
        if not _category_exists(connection, category_id):
            raise NotFoundError("Категорію не знайдено.")
        try:
            with connection:
                connection.execute(
                    "DELETE FROM categories WHERE id = ?",
                    (category_id,),
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "Неможливо видалити категорію, яка містить записи."
            ) from exc


def list_records(
    *,
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[RecordRead]:
    """Повернути список записів із фільтрацією та пагінацією."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    query = (
        f"{_RECORD_SELECT}{where_clause} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    )
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(query, params).fetchall()
        return [_row_to_record(row) for row in rows]


def get_record(record_id: int) -> RecordRead:
    """Повернути один запис за id або підняти NotFoundError."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        record = _fetch_record_by_id(connection, record_id)
        if record is None:
            raise NotFoundError("Запис не знайдено.")
        return record


def create_record(data: RecordCreate) -> RecordRead:
    """Створити один запис після перевірки існування категорії."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                if not _category_exists(connection, data.category_id):
                    raise NotFoundError("Вказану категорію не знайдено.")
                cursor = connection.execute(
                    """
                    INSERT INTO records
                        (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        data.code,
                        data.title,
                        data.category_id,
                        data.value,
                        data.status,
                    ),
                )
                new_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError("Запис із таким code вже існує.") from exc

        if new_id is None:
            raise sqlite3.OperationalError("Не вдалося отримати id запису.")
        record = _fetch_record_by_id(connection, int(new_id))
        if record is None:
            raise sqlite3.OperationalError("Створений запис не знайдено.")
        return record


def replace_record(record_id: int, data: RecordReplace) -> RecordRead:
    """Повністю замінити змінювані поля запису зі збереженням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                exists = connection.execute(
                    "SELECT 1 FROM records WHERE id = ?",
                    (record_id,),
                ).fetchone()
                if exists is None:
                    raise NotFoundError("Запис не знайдено.")
                if not _category_exists(connection, data.category_id):
                    raise NotFoundError("Вказану категорію не знайдено.")
                connection.execute(
                    """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?,
                        value = ?, status = ?
                    WHERE id = ?
                    """,
                    (
                        data.code,
                        data.title,
                        data.category_id,
                        data.value,
                        data.status,
                        record_id,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError("Запис із таким code вже існує.") from exc

        updated = _fetch_record_by_id(connection, record_id)
        if updated is None:
            raise NotFoundError("Запис не знайдено.")
        return updated


def delete_record(record_id: int) -> None:
    """Видалити запис за id або підняти NotFoundError."""
    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.execute(
                "DELETE FROM records WHERE id = ?",
                (record_id,),
            )
            if cursor.rowcount == 0:
                raise NotFoundError("Запис не знайдено.")


def create_records_bulk(items: list[RecordCreate]) -> list[RecordRead]:
    """Атомарно додати пакет записів у межах однієї транзакції."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        inserted_ids: list[int] = []
        try:
            with connection:
                for item in items:
                    if not _category_exists(connection, item.category_id):
                        raise NotFoundError(
                            f"Категорію id={item.category_id} не знайдено."
                        )
                    cursor = connection.execute(
                        """
                        INSERT INTO records
                            (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            item.code,
                            item.title,
                            item.category_id,
                            item.value,
                            item.status,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise sqlite3.OperationalError(
                            "Не вдалося отримати id запису."
                        )
                    inserted_ids.append(int(cursor.lastrowid))
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "Пакет скасовано: виявлено дублікат code або "
                "порушення обмежень."
            ) from exc

        created: list[RecordRead] = []
        for rec_id in inserted_ids:
            record = _fetch_record_by_id(connection, rec_id)
            if record is not None:
                created.append(record)
        return created
