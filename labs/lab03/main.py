"""Точка входу FastAPI-застосунку Лабораторної роботи №3 (Варіант 10)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import APP_DESCRIPTION, APP_TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingResponse, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізувати відсутні таблиці SQLite під час запуску сервера."""
    initialize_database()
    yield


app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["System"],
    summary="Перевірка доступності API",
)
def ping() -> PingResponse:
    """Повернути статус доступності вебсервісу."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentRead,
    tags=["System"],
    summary="Інформація про студента",
)
def get_student() -> StudentRead:
    """Повернути ПІБ, групу та номер варіанта із shared/student.py."""
    return StudentRead(
        student_name=STUDENT_NAME,
        group_name=GROUP_NAME,
        variant_number=VARIANT_NUMBER,
    )
