"""Маршрути FastAPI для CRUD, фільтрації та пакетного додавання записів."""

import logging
import math
import sqlite3
from typing import Annotated

from fastapi import (
    APIRouter,
    Body,
    HTTPException,
    Path,
    Query,
    Response,
    status,
)

from labs.lab03 import repository
from labs.lab03.config import VALUE_MAX, VALUE_MIN
from labs.lab03.schemas import (
    RecordCreate,
    RecordRead,
    RecordReplace,
    StatusType,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/records", tags=["Records"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрами та пагінацією",
)
def get_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, description="Фільтр за ID категорії"),
    ] = None,
    record_status: Annotated[
        StatusType | None,
        Query(alias="status", description="Фільтр за статусом"),
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=VALUE_MIN,
            le=VALUE_MAX,
            description="Мінімальне значення навантаження (%)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title (з урахуванням регістру)",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=100, description="Максимум записів на сторінку"),
    ] = 20,
    offset: Annotated[
        int,
        Query(ge=0, description="Кількість пропущених записів"),
    ] = 0,
) -> list[RecordRead]:
    """Повернути відфільтрований список записів, відсортований за id."""
    if min_value is not None and not math.isfinite(min_value):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="min_value має бути скінченним числом.",
        )
    try:
        return repository.list_records(
            category_id=category_id,
            status=record_status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час вибірки записів.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне атомарне додавання записів (1–100 шт.)",
    responses={
        404: {"description": "Вказана категорія не існує (пакет скасовано)"},
        409: {"description": "Дублікат code (пакет скасовано)"},
    },
)
def post_records_bulk(
    items: Annotated[
        list[RecordCreate],
        Body(
            min_length=1,
            max_length=100,
            description="Масив із 1–100 записів для атомарного збереження",
        ),
    ],
) -> list[RecordRead]:
    """Додати пакет записів в одній транзакції."""
    try:
        return repository.create_records_bulk(items)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час пакетного додавання.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис за id",
    responses={404: {"description": "Запис не знайдено"}},
)
def get_record_by_id(
    record_id: Annotated[int, Path(gt=0, description="ID запису")],
) -> RecordRead:
    """Повернути конкретний запис за його ідентифікатором."""
    try:
        return repository.get_record(record_id)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час читання запису.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити новий запис",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Запис із таким code вже існує"},
    },
)
def post_record(payload: RecordCreate) -> RecordRead:
    """Створити новий запис вимірювання ресурсу."""
    try:
        return repository.create_record(payload)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час створення запису.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити змінювані поля запису",
    responses={
        404: {"description": "Запис або категорію не знайдено"},
        409: {"description": "Запис із таким code вже існує"},
    },
)
def put_record(
    record_id: Annotated[int, Path(gt=0, description="ID запису")],
    payload: RecordReplace,
) -> RecordRead:
    """Оновити всі змінювані поля наявного запису, зберігши його id."""
    try:
        return repository.replace_record(record_id, payload)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час оновлення запису.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={404: {"description": "Запис не знайдено"}},
)
def delete_record_endpoint(
    record_id: Annotated[int, Path(gt=0, description="ID запису")],
) -> Response:
    """Видалити запис за id."""
    try:
        repository.delete_record(record_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час видалення запису.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )
