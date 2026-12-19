"""Формы ввода мастер-пароля, редактирования и генерации."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, QLabel,
    QLineEdit, QPlainTextEdit, QPushButton, QSpinBox, QVBoxLayout,
)

from generator import GROUPS, assess_master_password, estimate_entropy, generate_password
from records import LABELS, LIMITS, make_record


FORM_BUTTONS = QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
GROUP_LABELS = {"lower": "a–z", "upper": "A–Z", "digits": "0–9", "symbols": "Знаки"}


class SecretLineEdit(QLineEdit):
    def keyPressEvent(self, event):
        # Секреты копируются кнопкой, чтобы включался таймер буфера.
        if event.matches(QKeySequence.StandardKey.Copy) or event.matches(QKeySequence.StandardKey.Cut):
            event.accept()
            return
        super().keyPressEvent(event)

    def mouseMoveEvent(self, event):
        # Не публикуем выделенный пароль в буфер выделения X11.
        if self.echoMode() == QLineEdit.EchoMode.Normal:
            event.accept()
            return
        super().mouseMoveEvent(event)


def secret_field(value="", *, readonly=False):
    field = SecretLineEdit(value)
    field.setMaxLength(8192)  # Qt считает единицы UTF-16, включая пары для emoji.
    field.setEchoMode(QLineEdit.EchoMode.Password)
    field.setReadOnly(readonly)
    field.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
    return field


def show_secret(field, checked):
    field.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)


def form_buttons(dialog, ok_text):
    buttons = QDialogButtonBox(FORM_BUTTONS)
    buttons.button(QDialogButtonBox.StandardButton.Ok).setText(ok_text)
    buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    return buttons


class PasswordDialog(QDialog):
    def __init__(self, parent, title, mode):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(390)
        self.mode = mode
        form = QFormLayout(self)
        self.current = secret_field()
        self.new = secret_field()
        self.confirm = secret_field()
        self.recovery_notice = None
        self.strength = QLabel()
        self.strength.setWordWrap(True)
        if mode == "new":
            self.recovery_notice = QLabel(
                "Важно: восстановление забытого мастер-пароля не предусмотрено. "
                "Запомни или надёжно сохрани его."
            )
            self.recovery_notice.setWordWrap(True)
            form.addRow(self.recovery_notice)
        if mode in ("open", "change"):
            form.addRow("Мастер-пароль" if mode == "open" else "Текущий пароль", self.current)
        if mode in ("new", "change"):
            self.new.setPlaceholderText("Не менее 15 символов")
            self.new.textChanged.connect(self.update_strength)
            form.addRow("Новый мастер-пароль", self.new)
            form.addRow(self.strength)
            form.addRow("Повтори пароль", self.confirm)
        self.error = QLabel()
        self.error.setWordWrap(True)
        form.addRow(self.error)
        form.addRow(form_buttons(self, {"open": "Открыть", "new": "Создать", "change": "Сменить"}[mode]))

    def update_strength(self, text):
        _, hint = assess_master_password(text)
        self.strength.setText(hint)

    def accept(self):
        if self.mode in ("open", "change") and not self.current.text():
            self.error.setText("Введи мастер-пароль.")
        elif self.mode != "open" and len(self.new.text()) < 15:
            self.error.setText("Новый мастер-пароль должен содержать не менее 15 символов.")
        elif self.mode != "open" and self.new.text() != self.confirm.text():
            self.error.setText("Новые пароли не совпадают.")
        else:
            super().accept()


def ask_password(parent, title, mode):
    dialog = PasswordDialog(parent, title, mode)
    try:
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return dialog.current.text(), dialog.new.text()
        return None
    finally:
        for field in (dialog.current, dialog.new, dialog.confirm):
            field.clear()
        dialog.deleteLater()


class RecordDialog(QDialog):
    def __init__(self, parent, entry, settings, copy_secret):
        super().__init__(parent)
        self.setWindowTitle("Редактировать запись" if entry else "Новая запись")
        self.setMinimumWidth(480)
        self.settings = settings
        self.copy_secret = copy_secret
        self.fields = {}
        self.result_fields = None
        form = QFormLayout(self)
        record = entry or {}
        for name in ("title", "url", "username"):
            field = QLineEdit(record.get(name, ""))
            field.setMaxLength(2 * LIMITS[name])
            self.fields[name] = field
            form.addRow(LABELS[name], field)

        password = secret_field(record.get("password", ""))
        self.fields["password"] = password
        form.addRow("Пароль", password)
        actions = QHBoxLayout()
        self.show_password = QCheckBox("Показать")
        self.show_password.toggled.connect(lambda checked: show_secret(password, checked))
        copy = QPushButton("Копировать")
        copy.clicked.connect(lambda: copy_secret(password.text()))
        generate = QPushButton("Сгенерировать…")
        generate.clicked.connect(self.generate)
        actions.addWidget(self.show_password)
        actions.addStretch()
        actions.addWidget(copy)
        actions.addWidget(generate)
        form.addRow(actions)

        notes = QPlainTextEdit(record.get("notes", ""))
        notes.setTabChangesFocus(True)
        self.fields["notes"] = notes
        form.addRow("Заметки", notes)
        self.error = QLabel()
        self.error.setWordWrap(True)
        form.addRow(self.error)
        form.addRow(form_buttons(self, "Сохранить"))

    def generate(self):
        dialog = GeneratorDialog(self, self.settings, self.copy_secret, use_result=True)
        try:
            if dialog.exec() == QDialog.DialogCode.Accepted:
                self.fields["password"].setText(dialog.output.text())
                self.show_password.setChecked(False)
        finally:
            dialog.output.clear()
            dialog.deleteLater()

    def accept(self):
        fields = {name: field.toPlainText() if name == "notes" else field.text()
                  for name, field in self.fields.items()}
        try:
            make_record(**fields)
        except ValueError as error:
            self.error.setText(str(error))
            return
        self.result_fields = fields
        super().accept()


class GeneratorDialog(QDialog):
    def __init__(self, parent, settings, copy_secret, *, use_result=False):
        super().__init__(parent)
        self.setWindowTitle("Генератор паролей")
        self.setMinimumWidth(440)
        self.settings = settings
        self.use_result = use_result
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.length = QSpinBox()
        self.length.setRange(8, 128)
        self.length.setValue(settings.value("generator/length", 20, type=int))
        self.length.valueChanged.connect(self.update_entropy)
        form.addRow("Длина", self.length)
        groups = QHBoxLayout()
        self.groups = {}
        for name, label in GROUP_LABELS.items():
            box = QCheckBox(label)
            box.setChecked(settings.value("generator/" + name, True, type=bool))
            box.toggled.connect(self.update_entropy)
            groups.addWidget(box)
            self.groups[name] = box
        form.addRow("Символы", groups)
        self.entropy = QLabel()
        self.entropy.setWordWrap(True)
        form.addRow("Энтропия", self.entropy)
        self.output = secret_field(readonly=True)
        self.output.setPlaceholderText("Здесь появится пароль")
        form.addRow("Результат", self.output)
        layout.addLayout(form)
        self.update_entropy()

        actions = QHBoxLayout()
        show = QCheckBox("Показать")
        show.toggled.connect(lambda checked: show_secret(self.output, checked))
        generate = QPushButton("Сгенерировать")
        generate.clicked.connect(self.generate)
        copy = QPushButton("Копировать")
        copy.clicked.connect(lambda: copy_secret(self.output.text()))
        self.output.textChanged.connect(lambda value: copy.setEnabled(bool(value)))
        copy.setEnabled(False)
        actions.addWidget(show)
        actions.addStretch()
        actions.addWidget(generate)
        actions.addWidget(copy)
        layout.addLayout(actions)
        self.error = QLabel()
        self.error.setWordWrap(True)
        layout.addWidget(self.error)

        if use_result:
            layout.addWidget(form_buttons(self, "Использовать"))
        else:
            close = QPushButton("Закрыть")
            close.clicked.connect(self.reject)
            layout.addWidget(close)

    def update_entropy(self, *_signal):
        selected = tuple(name for name, box in self.groups.items() if box.isChecked())
        if not selected:
            self.entropy.setText("Выбери хотя бы одну группу символов.")
            return
        alphabet_size = sum(len(GROUPS[name]) for name in selected)
        bits = estimate_entropy(self.length.value(), selected)
        self.entropy.setText(f"≈ {bits:.1f} бит (алфавит: {alphabet_size})")

    def generate(self):
        selected = tuple(name for name, box in self.groups.items() if box.isChecked())
        try:
            password = generate_password(self.length.value(), selected)
        except ValueError as error:
            self.output.clear()
            self.error.setText(str(error))
            return
        self.error.clear()
        self.settings.setValue("generator/length", self.length.value())
        for name, box in self.groups.items():
            self.settings.setValue("generator/" + name, box.isChecked())
        self.output.setText(password)

    def accept(self):
        if self.use_result and not self.output.text():
            self.error.setText("Сначала сгенерируй пароль.")
            return
        super().accept()
