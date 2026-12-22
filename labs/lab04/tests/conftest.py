"""Спільні фікстури та ізоляція мережі для тестів ЛР №4."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
)


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Заборонити справжні запити Requests і прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Повернути свіжу глибоку копію синтетичної відповіді nvd_sample.json."""
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(data)
