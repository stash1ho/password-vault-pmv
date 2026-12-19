"""Открытый сеанс базы и операции с записями."""

import fcntl
import os
from hmac import compare_digest

from records import make_record, search_records
from vault import (
    VaultError, create_vault, derive_key, open_vault, read_container,
    replace_password, save_vault, validate_master_password, verify_container,
    write_container,
)


class VaultSession:
    def __init__(self, path):
        self.path = path.resolve()
        self.entries = []
        self.parameters = None

        # Имя файла блокировки остаётся на диске: удаление могло бы дать
        # двум процессам заблокировать разные файлы с одним именем.
        lock_path = self.path.with_name(self.path.name + ".lock")
        self.lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            self.close()
            raise VaultError("База открыта в другом окне или процессе.") from error
        except OSError:
            self.close()
            raise

    @classmethod
    def open(cls, path, password, *, create=False):
        # Создание должно проверять исходное имя, включая символическую ссылку.
        if create and (path.exists() or path.is_symlink()):
            raise FileExistsError(path)
        if create:
            validate_master_password(password)
        if not create and not path.is_file():
            raise VaultError("Файл базы не найден.")
        session = cls(path)
        try:
            if create:
                session.parameters = create_vault(session.path, password)
            else:
                session.entries, *session.parameters = open_vault(session.path, password)
        except BaseException:
            session.close()
            raise
        return session

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()

    def close(self):
        self.entries = []
        self.parameters = None
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def require_open(self):
        if self.parameters is None:
            raise VaultError("Сначала открой базу.")

    def list_entries(self, query=""):
        self.require_open()
        return [entry.copy() for entry in search_records(self.entries, query)]

    def get(self, record_id):
        self.require_open()
        for entry in self.entries:
            if entry["id"] == record_id:
                return entry.copy()
        raise VaultError("Запись не найдена.")

    def add(self, **fields):
        record = make_record(**fields)
        self.commit([*self.entries, record])
        return record["id"]

    def edit(self, record_id, **fields):
        self.get(record_id)
        record = make_record(**fields, record_id=record_id)
        self.commit([record if entry["id"] == record_id else entry for entry in self.entries])

    def delete(self, record_id):
        self.get(record_id)
        self.commit([entry for entry in self.entries if entry["id"] != record_id])

    def commit(self, entries):
        self.require_open()
        save_vault(self.path, entries, *self.parameters)
        self.entries = entries

    def change_password(self, current, new):
        self.require_open()
        key, salt, opslimit, memlimit = self.parameters
        current_key = derive_key(current, salt, opslimit, memlimit)
        if not compare_digest(key, current_key):
            raise VaultError("Текущий мастер-пароль неверен.")
        if current == new:
            raise VaultError("Новый мастер-пароль должен отличаться от текущего.")
        self.parameters = replace_password(self.path, self.entries, new)

    def backup(self, target):
        self.require_open()
        write_container(target, read_container(self.path), create=True)


def restore_copy(source, target, password):
    """Проверяет копию и восстанавливает её в новый файл."""
    raw = read_container(source)
    verify_container(raw, password)
    write_container(target, raw, create=True)
