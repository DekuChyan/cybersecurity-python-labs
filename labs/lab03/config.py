"""Конфігурація предметної області та обмежень для ЛР №3 (Варіант 10)."""

APP_TITLE = "Server Resource Load Monitor API (Варіант 10)"
APP_DESCRIPTION = (
    "REST API для обліку вимірювань використання серверних ресурсів "
    "(cpu, memory, disk). Одиниця вимірювання: відсотки (percent, 0–100). "
    "Навчальний поріг навантаження: 80.0%."
)

DOMAIN_NAME = "Облік навантаження серверних ресурсів"
VALUE_UNIT = "percent"
VALUE_MIN = 0.0
VALUE_MAX = 100.0
THRESHOLD = 80.0
ALLOWED_STATUSES = ("new", "in_progress", "done")
