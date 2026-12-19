"""Графический интерфейс менеджера паролей."""

import sys
from contextlib import contextmanager
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSettings, Qt, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QDialog, QFileDialog, QHeaderView, QHBoxLayout,
    QInputDialog, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton,
    QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from dialogs import GeneratorDialog, RecordDialog, ask_password
from session import VaultSession, restore_copy


FILE_FILTER = "Базы менеджера (*.pmv);;Все файлы (*)"
ACTIVITY = {
    QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress, QEvent.Type.MouseMove,
    QEvent.Type.Wheel, QEvent.Type.TouchBegin, QEvent.Type.TouchUpdate,
}


class TimedClipboard(QObject):
    def __init__(self, parent):
        super().__init__(parent)
        self.clipboard = QApplication.clipboard()
        self.value = None
        self.timer = QTimer(self, singleShot=True)
        self.timer.timeout.connect(self.clear)
        self.clipboard.dataChanged.connect(self.on_clipboard_changed)

    def copy(self, text):
        self.value = text
        self.clipboard.setText(text)
        self.timer.start(20_000)

    def on_clipboard_changed(self):
        if self.value is not None and self.clipboard.text() != self.value:
            self.forget()

    def forget(self):
        self.value = None
        self.timer.stop()

    def clear(self):
        value = self.value
        self.forget()
        if value is not None and self.clipboard.text() == value:
            self.clipboard.clear()


class MainWindow(QMainWindow):
    def __init__(self, settings=None):
        super().__init__()
        self.settings = settings if settings is not None else QSettings("PMVault", "Manager")
        self.session = None
        self._busy = False
        self.idle_minutes = min(60, max(1, self.settings.value("idle/minutes", 5, type=int)))
        self.clipboard = TimedClipboard(self)
        self.idle_timer = QTimer(self, singleShot=True)
        self.idle_timer.timeout.connect(self.auto_lock)
        self.setWindowTitle("Менеджер паролей")
        self.resize(950, 600)
        self.setMinimumSize(740, 460)

        self.pages = QStackedWidget()
        self.setCentralWidget(self.pages)
        self.closed_page = self.make_closed_page()
        self.open_page = self.make_open_page()
        self.pages.addWidget(self.closed_page)
        self.pages.addWidget(self.open_page)

        menu = self.menuBar().addMenu("База")
        menu.addAction("Создать…", self.create_database)
        menu.addAction("Открыть…", self.open_database)
        menu.addAction("Восстановить копию…", self.restore_database)
        self.backup_action = menu.addAction("Сохранить копию…", self.backup_database)
        self.password_action = menu.addAction("Сменить мастер-пароль…", self.change_password)
        self.lock_action = menu.addAction("Заблокировать", self.lock)
        self.lock_action.setShortcut("Ctrl+L")
        tools = self.menuBar().addMenu("Инструменты")
        tools.addAction("Генератор паролей…", self.show_generator)
        tools.addAction("Таймер блокировки…", self.change_timeout)
        self.update_session_ui()
        QApplication.instance().installEventFilter(self)

    def heading(self, text, size):
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        font = QFont(label.font())
        font.setPointSize(size)
        font.setBold(True)
        label.setFont(font)
        return label

    def make_closed_page(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(36, 30, 36, 30)
        outer.addStretch()
        outer.addWidget(self.heading("Менеджер паролей", 24), alignment=Qt.AlignmentFlag.AlignHCenter)
        subtitle = QLabel("Открой зашифрованную базу или создай новую.")
        outer.addWidget(subtitle, alignment=Qt.AlignmentFlag.AlignHCenter)

        actions = QHBoxLayout()
        actions.addStretch()
        self.reopen_button = QPushButton("Открыть последнюю")
        self.reopen_button.clicked.connect(self.reopen_database)
        actions.addWidget(self.reopen_button)
        for text, callback in (("Выбрать файл…", self.open_database), ("Создать базу…", self.create_database)):
            button = QPushButton(text)
            button.clicked.connect(callback)
            actions.addWidget(button)
        actions.addStretch()
        outer.addSpacing(16)
        outer.addLayout(actions)
        self.last_path = QLabel()
        self.last_path.setTextFormat(Qt.TextFormat.PlainText)
        self.last_path.setWordWrap(True)
        self.last_path.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        outer.addWidget(self.last_path)
        outer.addStretch()
        return page

    def make_open_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        header = QHBoxLayout()
        self.database_title = self.heading("", 18)
        header.addWidget(self.database_title, 1)
        lock_button = QPushButton("Заблокировать")
        lock_button.clicked.connect(self.lock)
        header.addWidget(lock_button)
        layout.addLayout(header)

        actions = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setPlaceholderText("Поиск по названию, сайту или логину")
        self.search.textChanged.connect(self.refresh)
        actions.addWidget(self.search, 1)
        for text, callback in (("Добавить", self.add_entry), ("Генератор…", self.show_generator)):
            button = QPushButton(text)
            button.clicked.connect(callback)
            actions.addWidget(button)
        layout.addLayout(actions)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(("Название", "Сайт", "Логин"))
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(self.update_selection)
        self.table.cellDoubleClicked.connect(self.edit_entry)
        layout.addWidget(self.table, 1)
        footer = QHBoxLayout()
        self.count = QLabel()
        footer.addWidget(self.count, 1)
        self.entry_buttons = []
        for text, callback in (("Копировать логин", self.copy_entry_username),
                               ("Копировать пароль", self.copy_entry_password),
                               ("Редактировать…", self.edit_entry), ("Удалить…", self.delete_entry)):
            button = QPushButton(text)
            button.clicked.connect(callback)
            footer.addWidget(button)
            self.entry_buttons.append(button)
        layout.addLayout(footer)
        return page

    def update_session_ui(self):
        is_open = self.session is not None
        for action in (self.password_action, self.backup_action, self.lock_action):
            action.setEnabled(is_open)
        last_path = self.settings.value("last/path", "", type=str)
        self.reopen_button.setVisible(bool(last_path) and Path(last_path).is_file())
        self.last_path.setText(f"Последняя база: {last_path}" if last_path else "")
        self.pages.setCurrentWidget(self.open_page if is_open else self.closed_page)
        self.database_title.setText(self.session.path.name if is_open else "")
        self.search.clear()
        self.refresh()
        if is_open:
            self.idle_timer.start(self.idle_minutes * 60_000)

    def refresh(self, *_signal):
        entries = self.session.list_entries(self.search.text()) if self.session else []
        self.table.setSortingEnabled(False)
        self.table.clearSelection()
        self.table.clearContents()
        self.table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            for column, field in enumerate(("title", "url", "username")):
                item = QTableWidgetItem(entry[field])
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, entry["id"])
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        self.count.setText(f"Записей: {len(entries)}")
        self.update_selection()

    def selected_id(self):
        if not self.session or not self.table.selectedItems():
            return None
        item = self.table.item(self.table.currentRow(), 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def update_selection(self):
        for button in self.entry_buttons:
            button.setEnabled(self.selected_id() is not None)

    def notify(self, message):
        self.statusBar().showMessage(message, 5000)

    def error(self, error):
        if isinstance(error, FileExistsError):
            message = "Файл уже существует. Выбери другое имя."
        elif isinstance(error, OSError):
            message = "Не удалось прочитать или записать файл. Проверь путь и права доступа."
        elif isinstance(error, ValueError):
            message = str(error)
        else:
            message = "Не удалось выполнить операцию с базой."
        box = QMessageBox(QMessageBox.Icon.Warning, "Менеджер паролей", message, parent=self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.exec()
        box.deleteLater()

    def choose_path(self, title, *, save=False, name=""):
        options = QFileDialog.Option.DontUseNativeDialog
        if save:
            options |= QFileDialog.Option.DontConfirmOverwrite
            filename, _ = QFileDialog.getSaveFileName(self, title, name, FILE_FILTER, options=options)
        else:
            filename, _ = QFileDialog.getOpenFileName(self, title, name, FILE_FILTER, options=options)
        if not filename:
            return None
        path = Path(filename)
        return path.with_suffix(".pmv") if save and not path.suffix else path

    @contextmanager
    def busy_operation(self):
        if self._busy:
            raise RuntimeError("Дождись завершения текущей операции с базой.")
        self._busy = True
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            yield
        finally:
            QApplication.restoreOverrideCursor()
            self._busy = False

    def switch_database(self, path, *, create=False):
        if self._busy:
            return
        if self.session and self.session.path == path.resolve() and not create:
            self.notify("Эта база уже открыта.")
            return
        self.lock()
        pair = ask_password(self, "Новая база" if create else "Открыть базу", "new" if create else "open")
        if pair is None:
            return
        try:
            with self.busy_operation():
                self.session = VaultSession.open(path, pair[1 if create else 0], create=create)
        except (OSError, ValueError, RuntimeError) as error:
            self.error(error)
            return
        self.settings.setValue("last/path", str(self.session.path))
        self.update_session_ui()
        self.notify("База создана." if create else "База открыта.")

    def create_database(self):
        path = self.choose_path("Создать базу", save=True, name="vault.pmv")
        if path is not None:
            self.switch_database(path, create=True)

    def open_database(self):
        path = self.choose_path("Открыть базу")
        if path is not None:
            self.switch_database(path)

    def reopen_database(self):
        filename = self.settings.value("last/path", "", type=str)
        if filename:
            self.switch_database(Path(filename))

    def eventFilter(self, watched, event):
        if self.session and event.type() in ACTIVITY and event.spontaneous():
            self.idle_timer.start(self.idle_minutes * 60_000)
        return super().eventFilter(watched, event)

    def auto_lock(self):
        self.lock()
        self.notify("База заблокирована из-за бездействия.")

    def lock(self):
        self.idle_timer.stop()
        self.clipboard.clear()
        if self.session is None:
            return
        self.session.close()
        self.session = None
        # Таймер работает и при открытом модальном диалоге.
        dialog = QApplication.activeModalWidget()
        while isinstance(dialog, QDialog):
            parent = dialog.parentWidget()
            dialog.reject()
            dialog = parent
        self.update_session_ui()

    def record_dialog(self, record_id=None):
        session = self.session
        if session is None:
            return
        entry = session.get(record_id) if record_id is not None else None
        dialog = RecordDialog(self, entry, self.settings, self.copy_secret)
        try:
            if dialog.exec() != QDialog.DialogCode.Accepted or self.session is not session:
                return
            if record_id is None:
                session.add(**dialog.result_fields)
            else:
                session.edit(record_id, **dialog.result_fields)
            self.refresh()
            self.notify("Запись сохранена.")
        except (OSError, ValueError, RuntimeError) as error:
            self.error(error)
        finally:
            for field in dialog.fields.values():
                field.clear()
            dialog.result_fields = None
            dialog.deleteLater()

    def add_entry(self):
        self.record_dialog()

    def edit_entry(self, *_signal):
        record_id = self.selected_id()
        if record_id:
            self.record_dialog(record_id)

    def delete_entry(self):
        session, record_id = self.session, self.selected_id()
        if not record_id:
            return
        answer = QMessageBox.question(self, "Удаление записи", "Удалить выбранную запись?",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        if answer == QMessageBox.StandardButton.Yes and self.session is session:
            try:
                session.delete(record_id)
                self.refresh()
                self.notify("Запись удалена.")
            except (OSError, ValueError, RuntimeError) as error:
                self.error(error)

    def copy_entry_username(self):
        record_id = self.selected_id()
        if record_id:
            username = self.session.get(record_id)["username"]
            if username:
                QApplication.clipboard().setText(username)
                self.notify("Логин скопирован.")
            else:
                self.notify("Поле логина пустое.")

    def copy_entry_password(self):
        record_id = self.selected_id()
        if record_id:
            self.copy_secret(self.session.get(record_id)["password"])

    def copy_secret(self, value):
        if value:
            self.clipboard.copy(value)
            self.notify("Пароль скопирован. Буфер очистится через 20 секунд.")
        else:
            self.notify("Поле пароля пустое.")

    def show_generator(self):
        dialog = GeneratorDialog(self, self.settings, self.copy_secret)
        try:
            dialog.exec()
        finally:
            dialog.output.clear()
            dialog.deleteLater()

    def change_password(self):
        session = self.session
        if session is None or self._busy:
            return
        pair = ask_password(self, "Смена мастер-пароля", "change")
        if pair is not None and self.session is session:
            try:
                with self.busy_operation():
                    session.change_password(*pair)
                self.notify("Мастер-пароль изменён. У старых копий остался прежний пароль.")
            except (OSError, ValueError, RuntimeError) as error:
                self.error(error)

    def backup_database(self):
        session = self.session
        if session is None:
            return
        target = self.choose_path("Сохранить зашифрованную копию", save=True, name="backup.pmv")
        if target is not None and self.session is session:
            try:
                session.backup(target)
                self.notify("Зашифрованная копия сохранена.")
            except (OSError, ValueError, RuntimeError) as error:
                self.error(error)

    def restore_database(self):
        if self._busy:
            return
        source = self.choose_path("Выбрать зашифрованную копию")
        if source is None:
            return
        target = self.choose_path("Восстановить в новый файл", save=True, name="restored.pmv")
        if target is None:
            return
        pair = ask_password(self, "Мастер-пароль резервной копии", "open")
        if pair is not None:
            try:
                with self.busy_operation():
                    restore_copy(source, target, pair[0])
                self.notify("База восстановлена. Теперь её можно открыть.")
            except (OSError, ValueError, RuntimeError) as error:
                self.error(error)

    def change_timeout(self):
        value, accepted = QInputDialog.getInt(self, "Автоблокировка", "Минут бездействия:",
                                              self.idle_minutes, 1, 60)
        if accepted:
            self.idle_minutes = value
            self.settings.setValue("idle/minutes", value)
            if self.session:
                self.idle_timer.start(value * 60_000)

    def closeEvent(self, event):
        self.lock()
        QApplication.instance().removeEventFilter(self)
        super().closeEvent(event)


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Менеджер паролей")
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
