"""Проверки хранилища на временных файлах и вымышленных данных."""

import errno
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from nacl.secret import Aead

from generator import GROUPS, assess_master_password, estimate_entropy, generate_password
from session import VaultSession, restore_copy
from vault import (
    HEADER, MEMLIMIT, OPSLIMIT, VaultError, create_vault, decode_records,
    derive_key, open_vault, read_container, write_container,
)


MASTER = "Учебная мастер-фраза 123"
NEW_MASTER = "Другая учебная мастер-фраза 456"


class VaultTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.pmv"

    def test_crud_reopens_and_keeps_identifier(self):
        with VaultSession.open(self.path, MASTER, create=True) as session:
            row = session.add(title="Учебная почта", username="DemoUser",
                              password=" пароль с пробелами ", notes="Первая строка\nВторая строка")
            other = session.add(title="Сайт", url="https://demo.invalid")
            self.assertEqual(session.list_entries("ПОЧтА")[0]["id"], row)
            self.assertEqual(session.list_entries("DEMO.INVALID")[0]["id"], other)
            self.assertEqual(session.list_entries("demouser")[0]["id"], row)
            session.edit(row, title="Редактор 🚀", username="я" * 1024, password="🔑" * 4096,
                         notes="Первая строка\nВторая строка")
            session.delete(other)
        with VaultSession.open(self.path, MASTER) as session:
            self.assertEqual([entry["id"] for entry in session.list_entries()], [row])
            entry = session.get(row)
            self.assertEqual(entry["password"], "🔑" * 4096)
            self.assertEqual(entry["notes"], "Первая строка\nВторая строка")

    def test_ciphertext_and_tampering(self):
        with VaultSession.open(self.path, MASTER, create=True) as session:
            empty_header = HEADER.unpack(read_container(self.path)[:HEADER.size])
            session.add(title="DEMO SERVICE F529", username="DEMO LOGIN F529", password="DEMO SECRET F529")
        raw = read_container(self.path)
        header = HEADER.unpack(raw[:HEADER.size])
        self.assertEqual(HEADER.size, 74)
        self.assertEqual(empty_header[6], header[6])
        self.assertNotEqual(empty_header[7], header[7])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        for secret in (MASTER, "DEMO SERVICE F529", "DEMO LOGIN F529", "DEMO SECRET F529"):
            self.assertNotIn(secret.encode(), raw)
        with self.assertRaisesRegex(VaultError, "Неверный мастер-пароль"):
            open_vault(self.path, "чужой пароль")
        modified = list(header)
        modified[6] = bytes([header[6][0] ^ 1]) + header[6][1:]
        for altered in (raw[:-1] + bytes([raw[-1] ^ 1]),
                        HEADER.pack(*modified) + raw[HEADER.size:]):
            self.path.write_bytes(altered)
            with self.assertRaisesRegex(VaultError, "повреждённая база"):
                open_vault(self.path, MASTER)
        modified[4] = 999
        self.path.write_bytes(HEADER.pack(*modified) + raw[HEADER.size:])
        with patch("vault.derive_key", side_effect=AssertionError("KDF выполнен до проверки")):
            with self.assertRaisesRegex(VaultError, "параметры"):
                open_vault(self.path, MASTER)
        for invalid in (raw[:-1], raw + b"\x00"):
            self.path.write_bytes(invalid)
            with self.assertRaises(VaultError):
                open_vault(self.path, MASTER)

    def test_change_password_and_restore_backup(self):
        backup = self.path.with_name("backup.pmv")
        restored = self.path.with_name("restored.pmv")
        with VaultSession.open(self.path, MASTER, create=True) as session:
            row = session.add(title="Резервная запись")
            old = self.path.read_bytes()
            session.backup(backup)
            self.assertEqual(backup.read_bytes(), old)
            with self.assertRaises(FileExistsError):
                session.backup(backup)
            with self.assertRaisesRegex(VaultError, "Текущий"):
                session.change_password("чужая фраза", NEW_MASTER)
            self.assertEqual(self.path.read_bytes(), old)
            session.change_password(MASTER, NEW_MASTER)
            self.assertNotEqual(HEADER.unpack_from(self.path.read_bytes())[6], HEADER.unpack_from(old)[6])
        with self.assertRaises(VaultError):
            open_vault(self.path, MASTER)
        with VaultSession.open(self.path, NEW_MASTER) as session:
            self.assertEqual(session.get(row)["title"], "Резервная запись")
        with self.assertRaises(VaultError):
            restore_copy(backup, restored, NEW_MASTER)
        self.assertFalse(restored.exists())
        restore_copy(backup, restored, MASTER)
        self.assertEqual(open_vault(restored, MASTER)[0][0]["id"], row)
        with self.assertRaises(FileExistsError):
            restore_copy(backup, restored, MASTER)

    def test_failed_save_keeps_disk_and_session(self):
        with VaultSession.open(self.path, MASTER, create=True) as session:
            row = session.add(title="До сбоя")
            old = self.path.read_bytes()
            with patch("vault.os.replace", side_effect=OSError("Тестовый сбой записи")):
                with self.assertRaises(OSError):
                    session.edit(row, title="После сбоя")
                with self.assertRaises(OSError):
                    session.change_password(MASTER, NEW_MASTER)
            self.assertEqual(session.get(row)["title"], "До сбоя")
            self.assertEqual(self.path.read_bytes(), old)
            self.assertFalse(list(self.path.parent.glob(".vault-*")))
            session.edit(row, title="После восстановления")
        self.assertEqual(open_vault(self.path, MASTER)[0][0]["title"], "После восстановления")

    def test_no_overwrite_and_exclusive_session(self):
        with VaultSession.open(self.path, MASTER, create=True):
            old = self.path.read_bytes()
            with self.assertRaisesRegex(VaultError, "другом окне"):
                VaultSession.open(self.path, MASTER)
            with self.assertRaises(FileExistsError):
                VaultSession.open(self.path, MASTER, create=True)
            self.assertEqual(self.path.read_bytes(), old)
        with VaultSession.open(self.path, MASTER) as session:
            self.assertEqual(session.list_entries(), [])

    def test_opens_encrypted_prototype_and_migrates_on_save(self):
        old_json = '[{"service":"Почта","login":"alex","password":"abc"}]'.encode()
        salt, nonce = bytes(range(16)), bytes(range(24))
        # Воспроизводим прежний формат на фиктивной базе.
        header = HEADER.pack(b"PMVAULT1", 1, 1, 1, OPSLIMIT, MEMLIMIT, salt, nonce,
                             len(old_json) + Aead.MACBYTES)
        key = derive_key(MASTER, salt, OPSLIMIT, MEMLIMIT)
        ciphertext = Aead(key).encrypt(old_json, aad=header, nonce=nonce).ciphertext
        old = header + ciphertext
        write_container(self.path, old, create=True)
        with VaultSession.open(self.path, MASTER) as session:
            entry = session.list_entries()[0]
            self.assertEqual((entry["title"], entry["username"], entry["password"]), ("Почта", "alex", "abc"))
            self.assertEqual(self.path.read_bytes(), old)
            session.add(title="Новая запись")
        self.assertEqual(open_vault(self.path, MASTER)[0][0]["id"], entry["id"])

    def test_rejects_duplicate_json_fields_and_invalid_records(self):
        for payload in (b'{"version":1,"version":1,"entries":[]}',
                        b'{"version":true,"entries":[]}',
                        b'{"version":1,"entries":[{"id":"wrong"}]}'):
            with self.assertRaises(VaultError):
                decode_records(payload)
        with VaultSession.open(self.path, MASTER, create=True) as session:
            with self.assertRaises(ValueError):
                session.add(title="x" * 257)
            self.assertEqual(session.list_entries(), [])

    def test_short_password_create_leaves_no_lock_file(self):
        lock_path = self.path.with_name(self.path.name + ".lock")
        with self.assertRaisesRegex(VaultError, "не менее 15"):
            VaultSession.open(self.path, "короткий", create=True)
        self.assertFalse(self.path.exists())
        self.assertFalse(lock_path.exists())

    def test_create_fallback_without_hardlinks(self):
        with patch("vault.os.link", side_effect=OSError(errno.EPERM, "Operation not permitted")):
            create_vault(self.path, MASTER)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(open_vault(self.path, MASTER)[0], [])


class GeneratorTests(unittest.TestCase):
    def test_length_and_every_group(self):
        for length in (8, 20, 128):
            for names in (("digits",), ("lower", "symbols"), tuple(GROUPS)):
                result = generate_password(length, names)
                self.assertEqual(len(result), length)
                self.assertLessEqual(set(result), set().union(*(set(GROUPS[name]) for name in names)))
                for name in names:
                    self.assertTrue(set(result).intersection(GROUPS[name]))

    def test_invalid_options(self):
        for length, names in ((7, ("digits",)), (129, ("upper",)), (20, ()), (20, ("unknown",))):
            with self.assertRaises(ValueError):
                generate_password(length, names)

    def test_entropy_and_master_strength(self):
        self.assertAlmostEqual(estimate_entropy(16, ("lower", "upper", "digits")), 95.267, places=2)
        self.assertEqual(estimate_entropy(20, ()), 0.0)
        self.assertEqual(assess_master_password("короткий")[0], "weak")
        self.assertEqual(assess_master_password("a" * 20)[0], "weak")
        self.assertEqual(assess_master_password(MASTER)[0], "strong")


if __name__ == "__main__":
    unittest.main()
