"""Завдання 3: Хешування, CSV-база та JSON-логування (Варіант 10)."""

import csv
import functools
import hashlib
import hmac
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from shared.student import VARIANT_NUMBER

HASH_ALGORITHM = "sha3_384"
MIN_PASSWORD_LENGTH = 10
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_CSV_PATH = DATA_DIR / "users.csv"
LOG_JSON_PATH = DATA_DIR / "log.json"

users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Помилка валідації довжини пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Обчислити hex-хеш конкатенації пароля та солі (sha3_384)."""
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль закороткий: потрібно щонайменше "
            f"{MIN_PASSWORD_LENGTH} символів."
        )

    hasher = hashlib.new(HASH_ALGORITHM)
    hasher.update(f"{password}{salt}".encode("utf-8"))
    return hasher.hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створити запис користувача з хешованим паролем."""
    if not username:
        raise ValueError("Ім'я користувача не може бути порожнім.")
    hash_value = generate_hash(password, salt=PERSONAL_SALT)
    return username, hash_value


def create_users(users_list: tuple[tuple[str, str], ...]) -> None:
    """Зареєструвати користувачів і зберегти їх у CSV-файл."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with USERS_CSV_PATH.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        for username, password in users_list:
            user_record = create_user(username, password)
            writer.writerow(user_record)


def load_users_db() -> list[tuple[str, str]]:
    """Зчитати базу користувачів із CSV-файлу."""
    loaded: list[tuple[str, str]] = []
    with USERS_CSV_PATH.open("r", encoding="utf-8", newline="") as file:
        reader = csv.reader(file)
        for row in reader:
            if len(row) == 2:
                loaded.append((row[0], row[1]))
    return loaded


def _append_log_entry(entry: dict[str, Any]) -> None:
    """Додати запис події до JSON-журналу."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logs: list[dict[str, Any]] = []
    if LOG_JSON_PATH.exists():
        content = LOG_JSON_PATH.read_text(encoding="utf-8").strip()
        if content:
            logs = json.loads(content)

    logs.append(entry)
    LOG_JSON_PATH.write_text(
        json.dumps(logs, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def log_event(func: Callable[..., bool]) -> Callable[..., bool]:
    """Декоратор для логування кожної спроби входу в log.json."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> bool:
        username = args[0] if args else kwargs.get("username", "unknown")
        masked_args = [
            "***" if idx == 1 else arg for idx, arg in enumerate(args)
        ]
        masked_kwargs = {
            key: ("***" if key == "password" else val)
            for key, val in kwargs.items()
        }

        try:
            success = func(*args, **kwargs)
            result_str = "success" if success else "failure"
            return success
        except (ValueError, ValidationError):
            result_str = "failure"
            raise
        finally:
            entry = {
                "event": func.__name__,
                "user": str(username),
                "result": result_str,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": masked_args,
                "kwargs": masked_kwargs,
            }
            _append_log_entry(entry)

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити облікові дані користувача за базою users_db."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    candidate_hash = generate_hash(password, salt=PERSONAL_SALT)
    for stored_user, stored_hash in users_db:
        if stored_user == username:
            return hmac.compare_digest(stored_hash, candidate_hash)
    return False


def run_task3() -> None:
    """Продемонструвати реєстрацію, читання CSV, вхід і логування."""
    global users_db

    print("=== Завдання 3: Хешування, CSV-база та JSON-логування ===")
    print(
        f"Алгоритм: {HASH_ALGORITHM} | Мін. довжина: {MIN_PASSWORD_LENGTH} | "
        f"Сіль: {PERSONAL_SALT}\n"
    )

    users_to_register: tuple[tuple[str, str], ...] = (
        ("alice_sec", "CyberGuard#2026"),
        ("bob_net", "PacketFilter!99"),
        ("carol_soc", "AlertMonitor@77"),
        ("dave_dev", "SecureCode$2026"),
        ("eve_audit", "Compliance#Check"),
        ("frank_ops", "LinuxKernel!55"),
        ("grace_qa", "ZeroDefect@2026"),
        ("heidi_iam", "TokenVault$8844"),
        ("ivan_cloud", "Terraform#Lock1"),
        ("judy_ciso", "RiskMatrix!2026"),
    )

    try:
        create_users(users_to_register)
        users_db = load_users_db()

        print(f"База користувачів ({USERS_CSV_PATH.name}):")
        print(f"{'#':<3} | {'Логін':<14} | {'Хеш (перші 32 символи)'}")
        print("-" * 58)
        for idx, (uname, uhash) in enumerate(users_db, start=1):
            print(f"{idx:<3} | {uname:<14} | {uhash[:32]}...")

        print("\nПеревірка автентифікації:")
        attempts = [
            ("alice_sec", "CyberGuard#2026"),
            ("bob_net", "WrongPassword123"),
            ("unknown_user", "ValidLengthPass1"),
            ("carol_soc", "short"),
            ("", "CyberGuard#2026"),
        ]
        for uname, pwd in attempts:
            try:
                ok = login(uname, pwd)
                status = "УСПІХ" if ok else "ВІДМОВА"
                print(f"  login({uname!r}) -> {status}")
            except (ValidationError, ValueError) as exc:
                print(f"  login({uname!r}) -> ПОМИЛКА: {exc}")

        print(f"\nЖурнал подій збережено у: {LOG_JSON_PATH}\n")
    except (FileNotFoundError, PermissionError, IOError) as exc:
        print(f"Файлова помилка: {exc}")
    except (ValidationError, ValueError) as exc:
        print(f"Помилка даних: {exc}")


if __name__ == "__main__":
    run_task3()
