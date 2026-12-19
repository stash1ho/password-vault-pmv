"""Проверки интерфейса Qt с временными настройками и базой."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QLineEdit, QMessageBox, QPushButton

from dialogs import GeneratorDialog, PasswordDialog, RecordDialog
from gui import MainWindow
from vault import VaultError, open_vault


MASTER = "Тестовая фраза Qt 123"
NEW_MASTER = "Тестовая фраза Qt 456"


def button(parent, text):
    return next(child for child in parent.findChildren(QPushButton) if child.text() == text)


class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        folder = Path(directory.name)
        settings = QSettings(str(folder / "settings.ini"), QSettings.Format.IniFormat)
        self.window = MainWindow(settings)
        self.addCleanup(self.close_window)
        self.window.show()
        self.path = folder / "gui.pmv"
        self.app.processEvents()

    def close_window(self):
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def create(self):
        with patch("gui.ask_password", return_value=("", MASTER)):
            self.window.switch_database(self.path, create=True)

    def run_modal(self, dialog_type, trigger, action):
        errors = []

        def interact():
            dialog = self.app.activeModalWidget()
            try:
                self.assertIsInstance(dialog, dialog_type)
                action(dialog)
            except Exception as error:
                errors.append(error)
                if isinstance(dialog, QDialog):
                    dialog.reject()

        # Предохранитель позволяет тесту закончиться при сломанной связи кнопки.
        deadline = QTimer(self.window, singleShot=True)

        def stop():
            errors.append(AssertionError("Диалог не закрылся"))
            modal = self.app.activeModalWidget()
            if isinstance(modal, QDialog):
                modal.reject()

        deadline.timeout.connect(stop)
        deadline.start(3000)
        QTimer.singleShot(0, interact)
        try:
            trigger()
        finally:
            deadline.stop()
            deadline.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        if errors:
            raise errors[0]

    def test_create_edit_delete_search_and_reopen(self):
        window = self.window

        def set_master(dialog):
            self.assertIsNotNone(dialog.recovery_notice)
            self.assertIn("не предусмотрено", dialog.recovery_notice.text())
            dialog.new.setText("a" * 20)
            self.assertIn("повторяющихся", dialog.strength.text())
            dialog.new.setText(MASTER)
            dialog.confirm.setText("разные пароли")
            dialog.accept()
            self.assertTrue(dialog.error.text())
            dialog.confirm.setText(MASTER)
            button(dialog, "Создать").click()

        self.run_modal(PasswordDialog, lambda: window.switch_database(self.path, create=True), set_master)
        self.assertIs(window.pages.currentWidget(), window.open_page)

        def new_record(dialog):
            self.assertEqual(dialog.fields["password"].echoMode(), QLineEdit.EchoMode.Password)
            dialog.fields["title"].setText("Почта")
            dialog.fields["username"].setText("demo")
            dialog.fields["password"].setText("sample-secret")
            button(dialog, "Сохранить").click()

        self.run_modal(RecordDialog, button(window, "Добавить").click, new_record)
        other = window.session.add(title="Вторая запись")
        window.refresh()
        window.search.setText("DEMO")
        self.assertEqual(window.table.rowCount(), 1)
        self.assertEqual(window.table.item(0, 0).text(), "Почта")
        window.search.clear()
        window.table.sortItems(0, Qt.SortOrder.DescendingOrder)
        window.table.selectRow(0)
        first = window.selected_id()
        self.assertNotEqual(first, other)
        button(window, "Копировать логин").click()
        self.assertEqual(self.app.clipboard().text(), "demo")

        def edit_record(dialog):
            dialog.show_password.setChecked(True)
            self.assertEqual(dialog.fields["password"].displayText(), "sample-secret")
            dialog.fields["title"].setText("Почта изменена")
            button(dialog, "Сохранить").click()

        self.run_modal(RecordDialog, button(window, "Редактировать…").click, edit_record)
        self.assertEqual(window.session.get(first)["title"], "Почта изменена")
        window.search.setText("вторая")
        window.table.selectRow(0)
        with patch("gui.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes):
            button(window, "Удалить…").click()
        self.assertEqual(len(window.session.list_entries()), 1)

        def set_new_master(dialog):
            dialog.current.setText(MASTER)
            dialog.new.setText(NEW_MASTER)
            dialog.confirm.setText(NEW_MASTER)
            button(dialog, "Сменить").click()

        self.run_modal(PasswordDialog, window.password_action.trigger, set_new_master)
        window.lock()
        self.assertEqual(window.table.rowCount(), 0)
        with self.assertRaises(VaultError):
            open_vault(self.path, MASTER)
        with patch("gui.ask_password", return_value=(NEW_MASTER, "")):
            window.reopen_database()
        record = window.session.list_entries()[0]
        self.assertEqual((record["title"], record["password"]), ("Почта изменена", "sample-secret"))

    def test_idle_lock_dismisses_form_and_clears_clipboard(self):
        self.create()
        window = self.window
        session = window.session

        def exercise(dialog):
            dialog.fields["title"].setText("Несохранённая запись")
            dialog.fields["password"].setText("фиктивный секрет Qt")
            button(dialog, "Копировать").click()
            self.assertEqual(self.app.clipboard().text(), "фиктивный секрет Qt")
            window.idle_timer.start(25)

        self.run_modal(RecordDialog, window.add_entry, exercise)
        self.assertIsNone(window.session)
        self.assertIsNone(session.parameters)
        self.assertEqual(self.app.clipboard().text(), "")
        self.assertEqual(open_vault(self.path, MASTER)[0], [])

    def test_generator_copy_times_out_and_keeps_new_clipboard(self):
        window = self.window

        def generate(dialog):
            for name, box in dialog.groups.items():
                box.setChecked(name == "digits")
            dialog.length.setValue(12)
            self.assertIn("бит", dialog.entropy.text())
            button(dialog, "Сгенерировать").click()
            self.assertRegex(dialog.output.text(), r"^[0-9]{12}$")
            self.assertEqual(dialog.output.echoMode(), QLineEdit.EchoMode.Password)
            button(dialog, "Копировать").click()
            self.assertEqual(self.app.clipboard().text(), dialog.output.text())
            # Имитируем асинхронный сигнал dataChanged с тем же значением (как на X11/Wayland).
            window.clipboard.on_clipboard_changed()
            self.assertTrue(window.clipboard.timer.isActive())
            self.assertEqual(window.clipboard.timer.interval(), 20_000)
            window.clipboard.timer.start(25)
            QTest.qWait(60)
            self.assertEqual(self.app.clipboard().text(), "")
            button(dialog, "Копировать").click()
            self.app.clipboard().setText("другой текст")
            window.clipboard.timer.start(25)
            QTest.qWait(60)
            self.assertEqual(self.app.clipboard().text(), "другой текст")
            button(dialog, "Закрыть").click()

        self.run_modal(GeneratorDialog, window.show_generator, generate)
        self.assertEqual(window.settings.value("generator/length", type=int), 12)
