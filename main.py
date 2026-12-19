"""Минимальный консольный менеджер паролей."""

import argparse
import sys
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path

from session import VaultSession
from vault import VaultError


def read_secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt)


def main():
    parser = argparse.ArgumentParser(description="Локальный менеджер паролей")
    parser.add_argument("--file", type=Path, default=Path("vault.pmv"), help="путь к базе")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="создать пустую базу")
    commands.add_parser("add", help="добавить запись")
    commands.add_parser("list", help="показать сервисы и логины")
    show = commands.add_parser("show", help="показать пароль выбранной записи")
    show.add_argument("number", type=int, metavar="НОМЕР")
    args = parser.parse_args()

    try:
        if args.command == "init":
            if args.file.exists():
                raise VaultError("Файл уже существует. Выбери другой путь.")
            password = read_secret("Новый мастер-пароль: ")
            if password != read_secret("Повтори мастер-пароль: "):
                raise VaultError("Мастер-пароли не совпадают.")
            with VaultSession.open(args.file, password, create=True):
                pass
            print(f"База создана: {args.file}")
            return 0

        password = read_secret("Мастер-пароль: ")
        with VaultSession.open(args.file, password) as session:
            records = session.list_entries()
            if args.command == "add":
                title = input("Сервис: ")
                username = input("Логин: ")
                secret = read_secret("Пароль записи: ")
                session.add(title=title, username=username, password=secret)
                print(f"Запись №{len(records) + 1} добавлена.")
            elif args.command == "list":
                if not records:
                    print("В базе пока нет записей.")
                for number, record in enumerate(records, start=1):
                    print(f"{number}. {record['title']} — {record['username']}")
            elif args.command == "show":
                if not 1 <= args.number <= len(records):
                    raise VaultError("Записи с таким номером нет.")
                print("Пароль:", records[args.number - 1]["password"])
    except FileNotFoundError:
        print("Ошибка: база или её каталог не найдены.", file=sys.stderr)
        return 1
    except FileExistsError:
        print("Ошибка: файл уже существует.", file=sys.stderr)
        return 1
    except GetPassWarning:
        print("Ошибка: запусти программу в терминале для скрытого ввода пароля.", file=sys.stderr)
        return 1
    except (ValueError, OSError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nДействие отменено.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
