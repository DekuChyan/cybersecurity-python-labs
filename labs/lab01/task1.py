"""Завдання 1: Комплексний аналізатор надійності паролів (Варіант 10)."""

import random
import string

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

PASSWORDS: list[str] = [
    "S0cial@Engineer",
    "basic",
    "Phish1ng@D3tect",
    "client",
    "Ransomwar3@Protect",
    "general",
    "Zero@D4y",
    "generic",
    "Bug@B0unty",
    "standard123",
]

CRITERIA: dict[str, int | bool] = {
    "min_length": 11,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN_PASSWORDS: set[str] = {
    "basic",
    "client",
    "general",
    "generic",
    "standard123",
    "guest",
}


def evaluate_password(
    password: str,
    all_passwords: list[str],
    criteria: dict[str, int | bool],
    forbidden: set[str],
) -> str:
    """Оцінити рівень надійності одного пароля."""
    min_length = int(criteria["min_length"])

    if password.lower() in forbidden or len(password) < min_length:
        return "Заборонений"

    has_digit = any(ch.isdigit() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_special = any(ch in string.punctuation for ch in password)

    required_checks = [
        (not criteria["require_digits"]) or has_digit,
        (not criteria["require_upper"]) or has_upper,
        (not criteria["require_special"]) or has_special,
    ]
    meets_all_required = all(required_checks)

    if meets_all_required:
        is_unique = all_passwords.count(password) == 1
        if len(password) >= min_length + 4 and is_unique:
            return "Дуже сильний"
        return "Сильний"

    matched_groups = sum([has_digit, has_upper, has_lower, has_special])
    if matched_groups >= 2:
        return "Середній"
    if matched_groups == 1:
        return "Слабкий"
    return "Заборонений"


def run_task1() -> None:
    """Виконати аналіз паролів із дублюванням та вивести таблицю."""
    print("=== Завдання 1: Аналізатор надійності паролів ===")
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}\n")

    working_passwords = list(PASSWORDS)
    original_len = len(working_passwords)
    random_indices = [random.randrange(original_len) for _ in range(3)]
    duplicates = [working_passwords[idx] for idx in random_indices]
    working_passwords.extend(duplicates)

    print(f"Додано дублікати (індекси {random_indices}): {duplicates}\n")

    header = (
        f"{'#':<3} | {'Пароль':<20} | {'Довж.':<5} | {'Унік.':<6} | {'Оцінка'}"
    )
    print(header)
    print("-" * len(header))

    for idx, pwd in enumerate(working_passwords, start=1):
        is_unique = "Так" if working_passwords.count(pwd) == 1 else "Ні"
        rating = evaluate_password(
            pwd, working_passwords, CRITERIA, FORBIDDEN_PASSWORDS
        )
        print(
            f"{idx:<3} | {pwd:<20} | {len(pwd):<5} | {is_unique:<6} | {rating}"
        )
    print()


if __name__ == "__main__":
    run_task1()
