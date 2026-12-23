# Лабораторна робота №3 — Варіант 10

**Тема:** Прикладні бібліотеки Python для побудови веб-застосунків (FastAPI + SQLite)  
**Предметна область (Варіант 10):** Облік навантаження серверних ресурсів  
**Категорії:** `cpu`, `memory`, `disk` | **Одиниця вимірювання:** `percent` (`0.0–100.0`) | **Поріг:** `80.0%`

## Встановлення залежностей

Із кореня репозиторію в активованому віртуальному середовищі (Python 3.10+):

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

## Відтворення та початкове заповнення бази SQLite

```bash
python -m labs.lab03.database
python -m labs.lab03.seed
```

- Скрипт `database.py` створює таблиці `categories` і `records` за готовою схемою [`schema.sql`](./schema.sql) у файлі `labs/lab03/data/lab3.sqlite3` (ігнорується Git).
- Скрипт `seed.py` в одній транзакції додає 3 категорії та 8 записів із [`data/seed.json`](./data/seed.json). Повторний запуск на непорожній базі завершується повідомленням без дублікатів.

## Запуск Web API

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **OpenAPI JSON:** `http://127.0.0.1:8000/openapi.json`

## Основні маршрути та приклади запитів (`curl`)

```bash
# Перевірка доступності, даних студента та категорій
curl -i "[http://127.0.0.1:8000/ping](http://127.0.0.1:8000/ping)"
curl -i "[http://127.0.0.1:8000/student](http://127.0.0.1:8000/student)"
curl -i "[http://127.0.0.1:8000/categories](http://127.0.0.1:8000/categories)"

# Фільтрація та пагінація записів
curl -i "[http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0](http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0)"
curl -i "[http://127.0.0.1:8000/records?min_value=80&limit=2&offset=1](http://127.0.0.1:8000/records?min_value=80&limit=2&offset=1)"

# Повний цикл CRUD (POST 201 -> GET 200 -> PUT 200 -> DELETE 204)
curl -i -X POST "[http://127.0.0.1:8000/records](http://127.0.0.1:8000/records)" \
  -H "Content-Type: application/json" \
  -d '{"code":"V10-TEST","title":"Тестове навантаження","category_id":1,"value":84.5,"status":"new"}'

curl -i "[http://127.0.0.1:8000/records/9](http://127.0.0.1:8000/records/9)"

curl -i -X PUT "[http://127.0.0.1:8000/records/9](http://127.0.0.1:8000/records/9)" \
  -H "Content-Type: application/json" \
  -d '{"code":"V10-TEST","title":"Оновлене навантаження","category_id":2,"value":71.0,"status":"done"}'

curl -i -X DELETE "[http://127.0.0.1:8000/records/9](http://127.0.0.1:8000/records/9)"

# Атомарне пакетне додавання (1–100 записів в одній транзакції)
curl -i -X POST "[http://127.0.0.1:8000/records/bulk](http://127.0.0.1:8000/records/bulk)" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V10-B1","title":"Пакетний запис 1","category_id":1,"value":61.5,"status":"new"},{"code":"V10-B2","title":"Пакетний запис 2","category_id":3,"value":74.0,"status":"in_progress"}]'
```

## Перевірка стилю коду

```bash
ruff check labs/lab03
ruff format --check labs/lab03
```

