"""Завдання 1: ООП-модель користувача, сесії та журналу аудиту (ЛР №2)."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9._-]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


class User:
    """Базова модель користувача з безпечним зберіганням хешу пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        """Ініціалізувати користувача з валідацією email та хешуванням."""
        if not username or not username.strip():
            raise ValueError("Ім'я користувача не може бути порожнім.")
        self.username: str = username.strip()
        self.email = email
        self.role: str = role
        self.active: bool = active
        self.__password_salt: bytes = b""
        self.__password_hash: bytes = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        """Повернути адресу електронної пошти користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Перевірити формат email за регулярним виразом і зберегти."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний формат email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        """Зберегти пароль як PBKDF2-HMAC-SHA256 із випадковою сіллю."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком.")
        salt = os.urandom(SALT_BYTES)
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = derived

    def check_password(self, password: str) -> bool:
        """Перевірити пароль у сталому часі без розкриття хешу."""
        if not isinstance(password, str) or not password:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(self.__password_hash, candidate)

    def deactivate(self) -> None:
        """Деактивувати обліковий запис користувача."""
        self.active = False

    def __str__(self) -> str:
        """Повернути читабельне подання користувача без секретів."""
        state = "active" if self.active else "inactive"
        return (
            f"User(username={self.username!r}, email={self.email!r}, "
            f"role={self.role!r}, status={state})"
        )


class Admin(User):
    """Адміністратор із набором привілеїв (наслідування User)."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: Iterable[str] | None = None,
        active: bool = True,
    ) -> None:
        """Ініціалізувати адміністратора без змінюваних типових аргументів."""
        super().__init__(
            username=username,
            email=email,
            password=password,
            role="admin",
            active=active,
        )
        self.permissions: set[str] = (
            set(permissions) if permissions is not None else set()
        )

    def grant_permission(self, permission: str) -> None:
        """Надати адміністратору вказаний дозвіл."""
        if not permission or not permission.strip():
            raise ValueError("Назва дозволу не може бути порожньою.")
        self.permissions.add(permission.strip())

    def revoke_permission(self, permission: str) -> None:
        """Відкликати вказаний дозвіл, якщо він присутній."""
        self.permissions.discard(permission.strip())

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу в адміністратора."""
        return permission in self.permissions

    def __str__(self) -> str:
        """Повернути подання адміністратора разом із переліком прав."""
        perms = ", ".join(sorted(self.permissions)) or "none"
        return f"{super().__str__()} | permissions=[{perms}]"


class Session:
    """Сеанс автентифікованого користувача з контролем часу в UTC."""

    def __init__(self, ip: str) -> None:
        """Створити сеанс із поточним часом UTC."""
        now = datetime.now(timezone.utc)
        self.ip: str = ip
        self.login_time: datetime = now
        self.last_activity: datetime = now

    def touch(self) -> None:
        """Оновити час останньої активності сеансу (UTC)."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевірити, чи не перевищено таймаут неактивності."""
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int):
            raise ValueError("timeout_sec має бути цілим числом.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом.")
        elapsed = datetime.now(timezone.utc) - self.last_activity
        return elapsed <= timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        """Повернути текстовий опис сеансу."""
        return (
            f"Session(ip={self.ip!r}, "
            f"login_time={self.login_time.isoformat()}, "
            f"last_activity={self.last_activity.isoformat()})"
        )


@dataclass(frozen=True)
class AuditEntry:
    """Окремий незмінний запис журналу аудиту безпеки."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Журнал подій автентифікації без збереження паролів."""

    def __init__(self) -> None:
        """Ініціалізувати порожній журнал подій."""
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        """Додати подію аудиту з поточною міткою часу UTC."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc),
            username=username,
            action=action,
        )
        self.entries.append(entry)

    def show_all(self) -> None:
        """Вивести всі записи журналу аудиту на екран."""
        print("=== Audit Log (UTC) ===")
        if not self.entries:
            print("(порожньо)")
            return
        for idx, entry in enumerate(self.entries, start=1):
            ts = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(
                f"  {idx}. [{ts}] user={entry.username} action={entry.action}"
            )


class UserAccount:
    """Обліковий запис, що поєднує User, Session та AuditLog (композиція)."""

    SESSION_TIMEOUT_SEC = 900
    _ALLOWED_TYPES: dict[str, type[Any] | tuple[type[Any], ...]] = {
        "user": User,
        "session": (Session, type(None)),
        "audit_log": AuditLog,
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        """Створити обліковий запис із переданих або нових компонентів."""
        self.user: User = user
        self.session: Session | None = session
        self.audit_log: AuditLog = (
            audit_log if audit_log is not None else AuditLog()
        )

    def login(self, username: str, password: str, ip: str) -> bool:
        """Перевірити облікові дані, створити сеанс і записати подію."""
        is_valid = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if is_valid:
            self.session = Session(ip=ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True

        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        """Перевірити наявність активного сеансу без його подовження."""
        if self.session is None:
            return False
        return self.session.is_active(self.SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        """Завершити поточний сеанс і зафіксувати вихід в аудиті."""
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> Any:
        """Повернути дозволений компонент облікового запису за ключем."""
        if key not in self._ALLOWED_TYPES:
            raise KeyError(f"Недозволений або невідомий ключ: {key!r}")
        return getattr(self, key)

    def __setitem__(self, key: str, value: Any) -> None:
        """Змінити дозволений компонент із перевіркою типу."""
        if key not in self._ALLOWED_TYPES:
            raise KeyError(f"Недозволений або невідомий ключ: {key!r}")
        expected_type = self._ALLOWED_TYPES[key]
        if not isinstance(value, expected_type):
            raise TypeError(
                f"Неправильний тип для {key!r}: отримано "
                f"{type(value).__name__}"
            )
        setattr(self, key, value)


def run_demo() -> None:
    """Продемонструвати роботу всіх класів Завдання 1."""
    print("=== Демонстрація Завдання 1: ООП-модель облікового запису ===\n")

    analyst = User(
        username="yeva_sec",
        email="yeva.sec@lpnu.ua",
        password="StrongPassword!2026",
        role="security_analyst",
    )
    account = UserAccount(user=analyst)
    print(f"Створено користувача: {account['user']}")

    # 1. Невдалий та успішний вхід
    failed_ok = account.login("yeva_sec", "WrongPass", "192.0.2.15")
    print(f"Вхід із хибним паролем: {failed_ok}")
    print(f"Автентифіковано після хибного входу: {account.is_authenticated()}")

    success_ok = account.login("yeva_sec", "StrongPassword!2026", "192.0.2.15")
    print(f"Вхід із правильним паролем: {success_ok}")
    print(
        f"Автентифіковано після успішного входу: {account.is_authenticated()}"
    )
    print(f"Активна сесія: {account['session']}\n")

    # 2. Валідація зміни email через @property
    analyst.email = "yeva_new@cyber.lpnu.ua"
    print(f"Email успішно оновлено: {analyst.email}")
    try:
        analyst.email = "1bad@nodot"
    except ValueError as exc:
        print(f"Відхилено некоректний email -> {exc}\n")

    # 3. Права адміністратора (наслідування Admin -> User)
    admin = Admin(
        username="root_ops",
        email="root.ops@lpnu.ua",
        password="AdminSecret#2026",
        permissions=["read_logs"],
    )
    admin.grant_permission("manage_certs")
    admin.grant_permission("revoke_sessions")
    print(f"Адміністратор після надання прав: {admin}")
    print(f"Є право manage_certs: {admin.has_permission('manage_certs')}")
    admin.revoke_permission("read_logs")
    print(f"Після відкликання read_logs: {admin}\n")

    # 4. Перевірка __getitem__ / __setitem__ на помилки
    try:
        _ = account["__password_hash"]
    except KeyError as exc:
        print(f"Спроба доступу до секретного ключа -> KeyError: {exc}")

    try:
        account["session"] = "invalid_session_object"
    except TypeError as exc:
        print(f"Спроба присвоїти хибний тип -> TypeError: {exc}\n")

    # 5. Завершення сеансу за таймаутом (імітуємо 901 с неактивності)
    if account.session is not None:
        account.session.last_activity -= timedelta(
            seconds=UserAccount.SESSION_TIMEOUT_SEC + 1
        )
    print(
        "Автентифіковано після прострочення таймауту (901 с): "
        f"{account.is_authenticated()}"
    )

    # 6. Повторний вхід і вихід із системи + деактивація
    account.login("yeva_sec", "StrongPassword!2026", "192.0.2.15")
    account.logout()
    print(f"Автентифіковано після logout(): {account.is_authenticated()}")

    analyst.deactivate()
    deactivated_ok = account.login(
        "yeva_sec", "StrongPassword!2026", "192.0.2.15"
    )
    print(f"Вхід після deactivate(): {deactivated_ok}\n")

    # 7. Виведення журналу аудиту
    account.audit_log.show_all()
