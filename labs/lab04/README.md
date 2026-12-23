# Лабораторна робота №4 — Варіант 10

**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду  
**Варіант:** `10` — *Низькі потрібні попередні привілеї*  
**Правило відбору (`review`):** `score >= 6.0` та `cvssData.privilegesRequired == "LOW"` (тільки CVSS v3.1)

## Встановлення залежностей

Із кореня репозиторію в активованому віртуальному середовищі (Python 3.12+):

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск утиліти

### Локальний режим (без виходу в мережу)

```bash
python -m labs.lab04.main \
  --cve CVE-2099-10001 \
  --input labs/lab04/data/nvd_sample.json
```

Для спільного синтетичного файлу `nvd_sample.json` (`baseScore=9.8`, `privilegesRequired="NONE"`) у варіанті 10 очікується `decision: "other"`.

### Поодинокий ручний запит до NVD CVE API 2.0

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

За потреби необов'язковий API-ключ NVD задається через змінну середовища `NVD_API_KEY` і передається клієнтом у заголовку `apiKey` (не в URL і не у файлах проєкту).

## Формат звіту та коди завершення

Успішний запуск виводить у `stdout` один JSON-об'єкт (`ensure_ascii=False`) із фіксованими ключами:

- `cve_id`, `variant`, `description`, `vuln_status`
- `cvss_version`, `score`, `score_source`, `vector`
- `rule` (`threshold`, `field`, `expected`), `observed`
- `decision`: `not_found` | `rejected` | `insufficient_data` | `review` | `other`

Повідомлення про помилки спрямовуються у `stderr` без трасування стека й без розкриття ключів, заголовків або тіла помилкової відповіді:

| Код виходу | Значення |
| :-: | :--- |
| `0` | Дані опрацьовано та сформовано JSON-звіт (включно з `not_found` і `insufficient_data`) |
| `1` | Мережева помилка, таймаут, HTTP-помилка, невалідний JSON, помилка читання файлу або структури даних |
| `2` | Некоректні аргументи CLI (`--cve`) або неприпустиме значення `VARIANT_NUMBER` |

## Автоматизовані тести та перевірка стилю

```bash
# Запуск усіх 49 тестів (повна ізоляція від мережі через tests/conftest.py)
python -m pytest labs/lab04/tests -q

# Детальний запуск тестів правила варіанта 10 та меж порога
python -m pytest labs/lab04/tests/test_analysis.py -v

# Перевірка стилю коду
ruff check labs/lab04
ruff format --check labs/lab04
```
