"""Модель записи, проверка данных и поиск."""

from uuid import UUID, uuid4


LIMITS = {"title": 256, "url": 2048, "username": 1024, "password": 4096, "notes": 16384}
LABELS = {"title": "Название", "url": "Сайт", "username": "Логин",
          "password": "Пароль", "notes": "Заметки"}
LEGACY_FIELDS = {"service", "login", "password"}


def make_record(title, url="", username="", password="", notes="", record_id=None):
    record = {
        "id": uuid4().hex if record_id is None else record_id,
        "title": title.strip(), "url": url.strip(), "username": username.strip(),
        "password": password, "notes": notes,
    }
    validate_record(record)
    return record


def validate_record(record):
    if not isinstance(record, dict) or record.keys() != {"id", *LIMITS}:
        raise ValueError("Неверные поля записи.")
    identifier = record["id"]
    if not isinstance(identifier, str) or len(identifier) != 32:
        raise ValueError("Неверный идентификатор записи.")
    try:
        parsed_id = UUID(hex=identifier)
    except ValueError as error:
        raise ValueError("Неверный идентификатор записи.") from error
    if parsed_id.hex != identifier:
        raise ValueError("Неверный идентификатор записи.")
    for field, limit in LIMITS.items():
        value = record[field]
        if not isinstance(value, str) or len(value) > limit:
            raise ValueError(f"Поле «{LABELS[field]}» должно содержать не более {limit} символов.")
        value.encode("utf-8", errors="strict")  # Отклоняем некорректные Unicode-строки.
    if not record["title"].strip():
        raise ValueError("Введи название записи.")


def validate_records(entries):
    if not isinstance(entries, list):
        raise ValueError("Список записей имеет неверный формат.")
    identifiers = set()
    for record in entries:
        validate_record(record)
        if record["id"] in identifiers:
            raise ValueError("В базе повторяется идентификатор записи.")
        identifiers.add(record["id"])


def upgrade_legacy(entries):
    """Конвертирует формат ранней CLI версии в памяти."""
    result = []
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != LEGACY_FIELDS
                or not all(isinstance(value, str) for value in entry.values())):
            raise ValueError("Неверная запись в базе прототипа.")
        result.append(make_record(entry["service"], username=entry["login"],
                                  password=entry["password"]))
    return result


def search_records(entries, query):
    query = query.strip().casefold()
    return [entry for entry in entries if any(
        query in entry[field].casefold() for field in ("title", "url", "username")
    )]
