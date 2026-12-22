# Лабораторна робота №4 - Варіант 10

**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду  
**Варіант:** 10 — *Низькі потрібні попередні привілеї*  
**Правило відбору (`review`):** `score >= 6.0` та `cvssData.privilegesRequired == "LOW"` (CVSS v3.1)

## Встановлення залежностей

Із кореня репозиторію в активованому віртуальному середовищі (Python 3.12+):

```bash
source .venv/bin/activate
pip install -r requirements.txt

# 1. Локальний запуск на синтетичному файлі 
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json

# 2. Один ручний живий запит до NVD API 
python -m labs.lab04.main --cve CVE-2021-44228

# 3. Запуск усіх автоматизованих тестів pytest 
python -m pytest labs/lab04/tests -q
python -m pytest labs/lab04/tests/test_analysis.py -v

# 4. Перевірка стилю Ruff по ЛР №4 та по всьому репозиторію
ruff check labs/lab04
ruff format --check labs/lab04
ruff check
ruff format --check
