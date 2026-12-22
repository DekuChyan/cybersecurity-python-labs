"""Pydantic-моделі запитів і відповідей для ЛР №3 (Варіант 10)."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from labs.lab03.config import VALUE_MAX, VALUE_MIN

StatusType = Literal["new", "in_progress", "done"]


class PingResponse(BaseModel):
    """Відповідь маршруту перевірки доступності API."""

    status: str


class StudentRead(BaseModel):
    """Відомості про студента зі спільного модуля shared/student.py."""

    student_name: str
    group_name: str
    variant_number: int


class CategoryCreate(BaseModel):
    """Модель створення нової категорії."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(min_length=2, max_length=40)


class CategoryRead(BaseModel):
    """Модель читання категорії."""

    id: int
    name: str


class CategorySeed(CategoryCreate):
    """Модель початкової категорії з фіксованим id у seed.json."""

    id: int = Field(gt=0)


class RecordCreate(BaseModel):
    """Модель створення нового запису вимірювання (відсотки 0–100)."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: float = Field(ge=VALUE_MIN, le=VALUE_MAX, allow_inf_nan=False)
    status: StatusType

    @field_validator("category_id", "value", mode="before")
    @classmethod
    def reject_bool(cls, raw: Any) -> Any:
        """Відхилити логічні значення там, де очікуються числа."""
        if isinstance(raw, bool):
            raise ValueError("Логічне значення не допускається.")
        return raw


class RecordReplace(RecordCreate):
    """Модель повної заміни змінюваних полів запису (PUT)."""


class RecordRead(BaseModel):
    """Модель читання запису разом із назвою категорії."""

    id: int
    code: str
    title: str
    category_id: int
    category_name: str
    value: float
    status: StatusType


class SeedPayload(BaseModel):
    """Структура файлу початкових даних seed.json."""

    model_config = ConfigDict(extra="forbid")

    categories: list[CategorySeed] = Field(min_length=1)
    records: list[RecordCreate] = Field(min_length=1)
