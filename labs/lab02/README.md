# Лабораторна робота №2 — Варіант 10

**Тема:** Розробка консольних утиліт для задач кібербезпеки  
**Індивідуальне завдання (Варіант 10):** Монітор термінів дії SSL/TLS сертифікатів

## Встановлення залежностей

Усі команди виконуються з кореня репозиторію `cybersecurity-python-labs` в активованому віртуальному середовищі (Python 3.12+):

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

Модулі ЛР №2 працюють на стандартній бібліотеці Python (`dataclasses`, `hashlib`, `hmac`, `argparse`, `logging`, `pathlib`, `re`, `collections`, `datetime`, `json`, `csv`). Для контролю стилю використовується `ruff`.

## Структура вхідних даних (`lab2_data.zip`)

```text
labs/lab02/data/
└── data_v10/
    └── certificates.json
```

Файл `certificates.json` містить масив записів про SSL/TLS сертифікати з обов'язковими полями `domain`, `issuer`, `validFrom`, `validTo`, `keyLength` та `signatureAlgorithm`. Згенеровані звіти `labs/lab02/data/ssl_expiry_report.*` ігноруються через `.gitignore`.

## Запуск

### Завдання 1 — Демонстрація ООП-моделі (`demo`)

Демонструє класи `User`, `Admin(User)`, `Session`, `AuditEntry` (`@dataclass`), `AuditLog` та `UserAccount` (хешування `PBKDF2-HMAC-SHA256`, валідація `email`, права адміністратора, таймаут сесії `900` с, `__getitem__`/`__setitem__`):

```bash
python -m labs.lab02.main demo
```

### Завдання 2 — Монітор SSL/TLS сертифікатів (`analyze`)

Аудит за поточною датою UTC з експортом у CSV:

```bash
python -m labs.lab02.main analyze \
  --certs-data labs/lab02/data/data_v10/certificates.json \
  --days-warning 30 \
  --output-report labs/lab02/data/ssl_expiry_report.csv \
  --format csv
```

Аудит на контрольну дату навчального набору (`2026-09-27`, демонстрація межі рівно 30 днів) з експортом у JSON:

```bash
python -m labs.lab02.main analyze \
  --certs-data labs/lab02/data/data_v10/certificates.json \
  --days-warning 30 \
  --output-report labs/lab02/data/ssl_expiry_report.json \
  --format json \
  --as-of 2026-09-27
```

## Параметри CLI (`analyze`)

| Аргумент | Тип | Обов'язковий | Опис |
| :--- | :--- | :-: | :--- |
| `--certs-data` | `Path` | Так | Шлях до JSON-файлу сертифікатів |
| `--days-warning` | `int` | Ні (`30`) | Поріг днів до закінчення дії для статусу `WARNING` |
| `--output-report` | `Path` | Ні | Шлях збереження звіту (`labs/lab02/data/ssl_expiry_report.csv`) |
| `--format` | `csv` \| `json` | Ні (`csv`) | Формат вихідного звіту |
| `--as-of` | `YYYY-MM-DD` | Ні | Необов'язкова опорна дата (типово — поточна дата UTC) |

## Поведінка при помилках

- Відсутні або некоректні аргументи CLI, від'ємний `--days-warning`, невалідна дата `--as-of`, некоректний `VARIANT_NUMBER` → повідомлення про помилку та код завершення `2`.
- Відсутній вхідний файл, пошкоджений JSON, відсутні обов'язкові поля, некоректний тип `keyLength` або помилка запису файлу → повідомлення рівня `[ERROR]` через `logging` без трасування стека та код завершення `1`.

Приклад перевірки обробки помилки:

```bash
python -m labs.lab02.main analyze --certs-data labs/lab02/data/missing.json
```

## Перевірка якості коду

```bash
ruff check labs/lab02
ruff format --check labs/lab02
```

