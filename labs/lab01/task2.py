"""Завдання 2: Багаторівнева система контролю доступу (Варіант 10)."""

USERS: dict[str, dict[str, str | int | bool]] = {
    "iot_specialist": {
        "role": "iot_security",
        "clearance": 3,
        "department": "IoT",
        "active": True,
    },
    "mobile_analyst": {
        "role": "mobile_security",
        "clearance": 3,
        "department": "Mobile",
        "active": True,
    },
    "web_developer": {
        "role": "web_developer",
        "clearance": 2,
        "department": "Web",
        "active": True,
    },
    "api_consumer": {
        "role": "api_user",
        "clearance": 2,
        "department": "Integration",
        "active": True,
    },
    "demo_account": {
        "role": "demonstration",
        "clearance": 1,
        "department": "Demo",
        "active": False,
    },
}

# Точний склад списку за с. 12 Lab 01.pdf (варіант 10)
RESOURCES: list[tuple[str, int]] = [
    ("iot_firmware", 3),
    ("mobile_policies", 3),
    ("web_applications", 2),
    ("api_gateway", 2),
    ("device_certificates", 3),
    ("app_store", 1),
    ("vulnerability_database", 3),
    ("device_management", 3),
    ("integration_docs", 2),
    ("demo_content", 1),
]

SECURITY_LEVELS: tuple[str, ...] = (
    "Consumer",
    "Business",
    "Enterprise",
    "Critical Systems",
)

BLOCKED_USERS: set[str] = {
    "demo_account",
    "compromised_device",
    "malicious_app",
}


def check_access(username: str, resource_level: int) -> tuple[bool, str]:
    """Перевірити доступ користувача до ресурсу заданого рівня безпеки."""
    if username not in USERS:
        return False, "User not found"

    if username in BLOCKED_USERS:
        return False, "User is blocked"

    user_info = USERS[username]
    if not user_info["active"]:
        return False, "Account inactive"

    if int(user_info["clearance"]) >= resource_level:
        return True, ""

    return False, "Insufficient clearance"


def run_task2() -> None:
    """Вивести ресурси з рівнями безпеки та результати перевірки доступу."""
    print("=== Завдання 2: Багаторівнева система контролю доступу ===\n")
    print("Ресурси системи:")
    for resource_name, level in RESOURCES:
        level_label = SECURITY_LEVELS[level - 1]
        print(f"  - {resource_name:<24} -> {level_label} (рівень {level})")

    print("\nПеревірка доступу:")
    # Додаємо неіснуючого користувача для демонстрації гілки User not found
    test_usernames = [*USERS.keys(), "unknown_guest"]

    for username in test_usernames:
        for resource_name, level in RESOURCES:
            allowed, reason = check_access(username, level)
            if allowed:
                verdict = "ALLOW"
            else:
                verdict = f"DENY ({reason})"
            print(f"user={username} resource={resource_name} -> {verdict}")
    print()


if __name__ == "__main__":
    run_task2()
