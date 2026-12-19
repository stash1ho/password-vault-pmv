"""Замеры на вымышленных записях: python benchmark.py."""

import os
import platform
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from nacl.pwhash import argon2id

from records import make_record, search_records
from vault import MIB, create_vault, derive_key, open_vault, save_vault


MASTER = "Только для учебных замеров"
WARMUP = 2
REPEATS = 7
KDF_PROFILES = (
    (2, 64),
    (3, 64),
    (3, 128),
    (4, 256),
)


def milliseconds_pair(first, second):
    """Замеряет две операции чередованием, чтобы обе попадали в одинаковый режим частоты CPU."""
    for _ in range(WARMUP):
        first()
        second()
    first_times, second_times = [], []
    for _ in range(REPEATS):
        start = perf_counter()
        first()
        first_times.append((perf_counter() - start) * 1000)
        start = perf_counter()
        second()
        second_times.append((perf_counter() - start) * 1000)
    return median(first_times), median(second_times)


def milliseconds(action):
    for _ in range(WARMUP):
        action()
    durations = []
    for _ in range(REPEATS):
        start = perf_counter()
        action()
        durations.append((perf_counter() - start) * 1000)
    return median(durations)


def make_entries(count):
    return [
        make_record(f"Демо-сервис {num:05}", f"https://example.invalid/{num}",
                    f"demo-{num}", "фиктивный пароль", "Пример для замера")
        for num in range(count)
    ]


def main():
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}")
    print(f"Прогрев: {WARMUP}, медиана {REPEATS} запусков, миллисекунды")
    print(" Записей |  КДФ, мс | Открытие, мс | Сохранение, мс | Поиск, мс |  Байты")
    with TemporaryDirectory() as directory:
        path = Path(directory) / "bench.pmv"
        key, salt, ops, mem = create_vault(path, MASTER)
        print(f"Argon2id: opslimit={ops}, memlimit={mem // MIB} МиБ")
        for count in (100, 1000, 10_000):
            entries = make_entries(count)
            save = milliseconds(lambda: save_vault(path, entries, key, salt, ops, mem))
            kdf, opening = milliseconds_pair(
                lambda: derive_key(MASTER, salt, ops, mem),
                lambda: open_vault(path, MASTER),
            )
            search = milliseconds(lambda: search_records(entries, "00042"))
            print(f"{count:8} | {kdf:8.2f} | {opening:12.2f} | {save:14.2f} | "
                  f"{search:9.2f} | {path.stat().st_size:6}")

        print("\nСравнение конфигураций Argon2id (1 000 записей):")
        print(" opslimit | memlimit, МиБ |  КДФ, мс | Открытие, мс")
        entries_1000 = make_entries(1000)
        for p_ops, p_mem_mib in KDF_PROFILES:
            p_mem = p_mem_mib * MIB
            p_salt = os.urandom(argon2id.SALTBYTES)
            p_key = derive_key(MASTER, p_salt, p_ops, p_mem)
            save_vault(path, entries_1000, p_key, p_salt, p_ops, p_mem)
            p_kdf, p_open = milliseconds_pair(
                lambda: derive_key(MASTER, p_salt, p_ops, p_mem),
                lambda: open_vault(path, MASTER),
            )
            print(f"{p_ops:9} | {p_mem_mib:13} | {p_kdf:8.2f} | {p_open:12.2f}")


if __name__ == "__main__":
    main()
