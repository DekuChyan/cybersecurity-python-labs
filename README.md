# cybersecurity-python-labs

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)
![pytest](https://img.shields.io/badge/pytest-49%20passed-0A9EDC?logo=pytest&logoColor=white)
![Ruff](https://img.shields.io/badge/code%20style-Ruff%20PEP--8-D7FF64?logo=ruff&logoColor=black)

Навчальний репозиторій із лабораторними роботами з дисципліни **«Програмування скриптовими мовами»** (Національний університет «Львівська політехніка»). Проєкт об'єднує чотири послідовні модулі прикладних задач кібербезпеки — від базової автоматизації й ООП до REST API на SQLite, інтеграції з NVD API 2.0 та ізольованого автотестування.

- **Студентка:** Михалик Єва Василівна
- **Група:** КБ-21з
- **Варіант:** `10` (спільна конфігурація у [`shared/student.py`](./shared/student.py))
- **Середовище:** Python `3.12.10`, ізольоване `.venv`, статичний аналіз `Ruff`

---

## Зміст лабораторних робіт

| № | Модуль | Тема | Реалізація (Варіант 10) | Статус |
| :-: | :--- | :--- | :--- | :-: |
| **1** | [`labs/lab01`](./labs/lab01/README.md) | Основи Python, Git та стандарти PEP-8 | Аналізатор паролів (`min_length=11`), контроль доступу, хешування `sha3_384` із сіллю `00010`, CSV-база та декоратор `@log_event` (JSON) | ✅ Виконано |
| **2** | [`labs/lab02`](./labs/lab02/README.md) | ООП та консольні CLI-утиліти кібербезпеки | Модель `User`/`Admin`/`Session`/`AuditLog`/`UserAccount` (`PBKDF2-HMAC-SHA256`) + CLI-монітор термінів дії SSL/TLS сертифікатів | ✅ Виконано |
| **3** | [`labs/lab03`](./labs/lab03/README.md) | Web API на FastAPI та реляційна БД SQLite | REST API обліку навантаження серверних ресурсів (`cpu`, `memory`, `disk`, `0–100%`, поріг `80.0%`), CRUD, фільтри, атомарний `POST /records/bulk` | ✅ Виконано |
| **4** | [`labs/lab04`](./labs/lab04/README.md) | Зовнішні Web API та автотестування (`pytest`) | CLI-клієнт NVD CVE API 2.0 (офлайн і онлайн), правило CVSS v3.1 (`score >= 6.0` і `privilegesRequired == "LOW"`), 49 ізольованих тестів | ✅ Виконано |

---

## Структура репозиторію

```text
cybersecurity-python-labs/
├── .gitignore                  # Ігнорування .venv/, кешів, локальних баз і звітів
├── pyproject.toml              # Конфігурація лінтера та форматера Ruff (PEP-8, 79 симв.)
├── requirements.txt            # Зафіксовані залежності всього проєкту
├── README.md                   # Загальна документація репозиторію
├── shared/
│   ├── __init__.py
│   └── student.py              # Спільні дані студента (ПІБ, група, VARIANT_NUMBER = 10)
└── labs/
    ├── __init__.py
    ├── lab01/                  # ЛР №1: паролі, контроль доступу, sha3_384 + JSON-аудит
    │   ├── README.md
    │   ├── main.py
    │   ├── task1.py
    │   ├── task2.py
    │   └── task3.py
    ├── lab02/                  # ЛР №2: ООП-модель та CLI-монітор SSL/TLS сертифікатів
    │   ├── README.md
    │   ├── main.py
    │   ├── task1.py
    │   ├── task2.py
    │   └── data/data_v10/certificates.json
    ├── lab03/                  # ЛР №3: FastAPI + SQLite (без ORM)
    │   ├── README.md
    │   ├── config.py
    │   ├── database.py
    │   ├── main.py
    │   ├── repository.py
    │   ├── schema.sql
    │   ├── schemas.py
    │   ├── seed.py
    │   ├── routers/            # categories.py, records.py
    │   └── data/seed.json
    └── lab04/                  # ЛР №4: NVD CVE API 2.0 клієнт + pytest
        ├── README.md
        ├── analysis.py
        ├── api_client.py
        ├── main.py
        ├── data/nvd_sample.json
        └── tests/              # conftest.py, test_analysis.py, test_api_client.py, test_cli.py
```

---

## Швидкий старт

Усі команди виконуються **з кореня репозиторію** через пакетний запуск `python -m` (без ручної зміни `sys.path`).

### 1. Підготовка віртуального середовища

```bash
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .\.venv\Scripts\Activate.ps1   # Windows (PowerShell)

pip install -r requirements.txt
```

### 2. Запуск лабораторних робіт

```bash
# ЛР №1 — аналізатор паролів, контроль доступу, хешування та логування
python -m labs.lab01.main

# ЛР №2 — ООП-демонстрація та аудит SSL/TLS сертифікатів
python -m labs.lab02.main demo
python -m labs.lab02.main analyze \
  --certs-data labs/lab02/data/data_v10/certificates.json \
  --days-warning 30 \
  --output-report labs/lab02/data/ssl_expiry_report.csv \
  --format csv

# ЛР №3 — ініціалізація SQLite, початкове заповнення та запуск FastAPI (Swagger UI: /docs)
python -m labs.lab03.database
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000

# ЛР №4 — локальний аналіз CVE (офлайн) та поодинокий запит до NVD API 2.0
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
python -m labs.lab04.main --cve CVE-2021-44228
```

### 3. Автоматизовані тести та контроль якості коду

```bash
# Повний набір тестів ЛР №4 (ізольований від мережі)
python -m pytest labs/lab04/tests -q

# Лінтинг та перевірка форматування всього репозиторію (PEP-8)
ruff check
ruff format --check
```

---

## Інженерні практики та безпека

- **Гігієна Git:** віртуальне середовище `.venv/`, кеші (`.pytest_cache/`, `__pycache__/`), динамічні файли ЛР №1 (`users.csv`, `log.json`), згенеровані звіти ЛР №2 та робочий файл бази `labs/lab03/data/lab3.sqlite3` виключені через `.gitignore`.
- **Захист секретів:** паролі не зберігаються у відкритому вигляді та маскуються в журналах; у ЛР №2 застосовано `PBKDF2-HMAC-SHA256` із випадковою сіллю та `hmac.compare_digest()`; опціональний ключ `NVD_API_KEY` у ЛР №4 передається виключно через змінну середовища в HTTP-заголовку `apiKey`.
- **Цілісність та захист БД:** усі SQL-запити в ЛР №3 параметризовані (`?`), увімкнено `PRAGMA foreign_keys = ON`, а пакетне додавання виконується в одній атомарній транзакції.
- **Відтворюваність тестів:** автофікстура `isolated_environment` у ЛР №4 блокує реальні мережеві запити `requests`, забезпечуючи детермінований прогін `pytest` без доступу до інтернету.
