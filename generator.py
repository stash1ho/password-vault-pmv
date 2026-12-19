"""Генерация паролей из выбранных групп символов и оценка энтропии."""

import math
from secrets import choice
from string import ascii_lowercase, ascii_uppercase, digits, punctuation


GROUPS = {"lower": ascii_lowercase, "upper": ascii_uppercase,
          "digits": digits, "symbols": punctuation}


def estimate_entropy(length, groups):
    """Оценивает энтропию H = L * log2(A) для равномерного выбора из выбранных групп."""
    if length <= 0 or not groups:
        return 0.0
    alphabet_size = sum(len(GROUPS[group]) for group in dict.fromkeys(groups) if group in GROUPS)
    if alphabet_size <= 0:
        return 0.0
    return length * math.log2(alphabet_size)


def assess_master_password(password):
    """Возвращает оценку качества мастер-пароля (уровень и пояснение)."""
    if not password:
        return "empty", ""
    length = len(password)
    if length < 15:
        return "weak", f"Слишком короткий: {length} из 15 символов."
    unique_count = len(set(password))
    if unique_count < 6 or unique_count / length < 0.3:
        return "weak", "Предупреждение: слишком много повторяющихся символов, пароль уязвим к перебору."
    pool = 0
    if any(ch.islower() and ch.isascii() for ch in password):
        pool += 26
    if any(ch.isupper() and ch.isascii() for ch in password):
        pool += 26
    if any(ch.isdigit() for ch in password):
        pool += 10
    if any(ch in punctuation or ch.isspace() for ch in password):
        pool += len(punctuation) + 1
    if any(not ch.isascii() for ch in password):
        pool += 66
    rough_bits = unique_count * math.log2(max(pool, unique_count))
    if rough_bits < 60:
        return "medium", "Средняя стойкость: лучше использовать длинную фразу из разных слов или добавить символы."
    return "strong", "Хорошая длина и разнообразие символов."


def generate_password(length=20, groups=tuple(GROUPS)):
    if not 8 <= length <= 128:
        raise ValueError("Длина пароля должна быть от 8 до 128 символов.")
    if not groups or any(group not in GROUPS for group in groups):
        raise ValueError("Выбери хотя бы одну группу символов.")
    selected = [GROUPS[group] for group in dict.fromkeys(groups)]
    alphabet = "".join(selected)

    for _ in range(1000):
        password = "".join(choice(alphabet) for _ in range(length))
        if all(any(char in group for char in password) for group in selected):
            return password
    raise ValueError("Не удалось собрать пароль. Попробуй увеличить длину.")
