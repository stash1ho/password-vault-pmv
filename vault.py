"""Чтение и запись зашифрованной базы."""

import errno
import json
import os
from struct import Struct
from tempfile import NamedTemporaryFile

from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id
from nacl.secret import Aead

from records import upgrade_legacy, validate_records


MAGIC = b"PMVAULT1"
VERSION = 1
KDF_ARGON2ID = 1
AEAD_XCHACHA20 = 1
# Сигнатура, версия, ID алгоритмов, параметры Argon2id, соль, nonce, длина.
HEADER = Struct("<8sHHHIQ16s24sQ")
MIB = 1024 * 1024
MAX_FILE_SIZE = 16 * MIB
OPSLIMIT = 2
MEMLIMIT = 64 * MIB
SCHEMA_VERSION = 1
MIN_PASSWORD_LENGTH = 15


class VaultError(ValueError):
    """База не может быть обработана."""


def validate_master_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise VaultError(f"Мастер-пароль должен содержать не менее {MIN_PASSWORD_LENGTH} символов.")


def derive_key(password, salt, opslimit, memlimit):
    return argon2id.kdf(
        Aead.KEY_SIZE, password.encode("utf-8"), salt,
        opslimit=opslimit, memlimit=memlimit,
    )


def create_vault(path, password):
    """Создаёт пустую базу без перезаписи существующей."""
    return replace_password(path, [], password, create=True)


def replace_password(path, records, password, *, create=False):
    """Сохраняет базу с новым ключом и новой солью."""
    validate_master_password(password)
    salt = os.urandom(argon2id.SALTBYTES)
    key = derive_key(password, salt, OPSLIMIT, MEMLIMIT)
    save_vault(path, records, key, salt, OPSLIMIT, MEMLIMIT, create=create)
    return key, salt, OPSLIMIT, MEMLIMIT


def open_vault(path, password):
    """Возвращает записи и параметры для сохранения той же базы."""
    return verify_container(read_container(path), password)


def read_container(path):
    with path.open("rb") as file:
        raw = file.read(MAX_FILE_SIZE + 1)
    if not HEADER.size + Aead.MACBYTES <= len(raw) <= MAX_FILE_SIZE:
        raise VaultError("Недопустимый размер файла базы.")
    return raw


def verify_container(raw, password):
    header, ciphertext = raw[:HEADER.size], raw[HEADER.size:]
    magic, version, kdf_id, aead_id, opslimit, memlimit, salt, nonce, size = (
        HEADER.unpack(header)
    )
    if (magic, version, kdf_id, aead_id) != (MAGIC, VERSION, KDF_ARGON2ID, AEAD_XCHACHA20):
        raise VaultError("Неизвестный формат, версия или алгоритм базы.")
    if size != len(ciphertext):
        raise VaultError("Размер шифротекста не совпадает с заголовком.")
    if not (2 <= opslimit <= 6 and 64 * MIB <= memlimit <= 256 * MIB):
        raise VaultError("Недопустимые параметры Argon2id.")

    key = derive_key(password, salt, opslimit, memlimit)
    try:
        plaintext = Aead(key).decrypt(ciphertext, aad=header, nonce=nonce)
    except CryptoError as error:
        raise VaultError("Неверный мастер-пароль или повреждённая база.") from error

    records = decode_records(plaintext)
    return records, key, salt, opslimit, memlimit


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Дублирующееся поле JSON.")
        result[name] = value
    return result


def decode_records(plaintext):
    try:
        data = json.loads(plaintext.decode("utf-8"), object_pairs_hook=unique_fields)
        if isinstance(data, list):
            records = upgrade_legacy(data)
        elif (isinstance(data, dict) and data.keys() == {"version", "entries"}
              and type(data["version"]) is int and data["version"] == SCHEMA_VERSION):
            records = data["entries"]
        else:
            raise ValueError("Неизвестная схема записей.")
        validate_records(records)
        return records
    except (ValueError, RecursionError) as error:
        raise VaultError("Неверная структура записей.") from error


def save_vault(path, records, key, salt, opslimit, memlimit, *, create=False):
    """Шифрует записи и сохраняет контейнер одним обновлением файла."""
    validate_records(records)
    data = {"version": SCHEMA_VERSION, "entries": records}
    plaintext = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    size = len(plaintext) + Aead.MACBYTES
    if HEADER.size + size > MAX_FILE_SIZE:
        raise VaultError("База превысила предел в 16 МиБ.")

    # Соль остаётся прежней, а nonce при каждом шифровании новый.
    nonce = os.urandom(Aead.NONCE_SIZE)
    header = HEADER.pack(
        MAGIC, VERSION, KDF_ARGON2ID, AEAD_XCHACHA20,
        opslimit, memlimit, salt, nonce, size,
    )
    ciphertext = Aead(key).encrypt(plaintext, aad=header, nonce=nonce).ciphertext
    write_container(path, header + ciphertext, create)


def sync_directory(directory):
    """Синхронизирует метаданные каталога после переименования или создания файла."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def create_exclusive_file(path, data):
    """Резервное создание файла без перезаписи для ФС без поддержки жёстких ссылок."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def write_container(path, data, create):
    """Записывает зашифрованный контейнер во временный файл рядом с базой."""
    temporary_path = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".vault-", delete=False) as file:
            temporary_path = file.name
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        if create:
            # Готовый файл получает имя базы, только если это имя свободно.
            try:
                os.link(temporary_path, path)
            except OSError as error:
                if error.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV):
                    raise
                create_exclusive_file(path, data)
        else:
            os.replace(temporary_path, path)
        sync_directory(path.parent)
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
