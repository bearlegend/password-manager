"""Проверка сложности паролей."""

import string

COMMON_PASSWORDS = [
    "123456",
    "password",
    "qwerty",
    "111111",
    "12345678",
    "admin",
    "qwerty123",
    "letmein",
    "welcome",
    "iloveyou",
]

def is_common(password):
    """Проверить, есть ли пароль в списке популярных.

    :param password: Пароль для проверки.
    :type password: str
    :return: True, если пароль найден в списке, иначе False.
    :rtype: bool
    :raises TypeError: Передана не строка.
    """
    if not isinstance(password, str):
        raise TypeError("Пароль должен быть строкой")
    return password.lower() in COMMON_PASSWORDS


def get_character_groups(password):
    """Определить, какие группы символов встречаются в пароле.

    :param password: Пароль для проверки.
    :type password: str
    :return: Словарь с булевыми флагами lower, upper, digits и symbols.
    :rtype: dict[str, bool]
    :raises TypeError: Передана не строка.
    """
    if not isinstance(password, str):
        raise TypeError("Пароль должен быть строкой")

    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False

    for ch in password:
        if ch.islower():
            has_lower = True
        elif ch.isupper():
            has_upper = True
        elif ch.isdigit():
            has_digit = True
        elif ch in string.punctuation:
            has_symbol = True

    return {
        "lower": has_lower,
        "upper": has_upper,
        "digits": has_digit,
        "symbols": has_symbol,
    }


def check_strength(password):
    """Оценить надёжность пароля по длине и составу символов.

    :param password: Пароль для проверки.
    :type password: str
    :return: Оценка "слабый", "средний" или "сильный".
    :rtype: str
    :raises TypeError: Передана не строка.
    """
    if is_common(password):
        return "слабый"

    groups = get_character_groups(password)
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if groups["lower"]:
        score += 1
    if groups["upper"]:
        score += 1
    if groups["digits"]:
        score += 1
    if groups["symbols"]:
        score += 1

    if score <= 3:
        return "слабый"
    if score <= 5:
        return "средний"
    return "сильный"

def get_advice(password):
    """Вернуть список советов по усилению пароля.

    :param password: Пароль для проверки.
    :type password: str
    :return: Список рекомендаций (пустой, если замечаний нет).
    :rtype: list[str]
    :raises TypeError: Передана не строка.
    """
    advice = []
    groups = get_character_groups(password)

    if len(password) < 8:
        advice.append("Сделай пароль длиннее (минимум 8 символов)")
    elif len(password) < 12:
        advice.append("Для важных аккаунтов лучше 12 и более символов")
    if not groups["lower"]:
        advice.append("Добавь строчную букву")
    if not groups["upper"]:
        advice.append("Добавь заглавную букву")
    if not groups["digits"]:
        advice.append("Добавь цифру")
    if not groups["symbols"]:
        advice.append("Добавь специальный символ")
    if is_common(password):
        advice.append("Этот пароль слишком популярный, придумай другой")
    return advice
