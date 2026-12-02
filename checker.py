"""Проверка и генерация паролей."""

import secrets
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

AMBIGUOUS_CHARS = "Il1|O0o'`\"\\"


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


def _build_groups(include_symbols, exclude_ambiguous):
    """Сформировать наборы допустимых символов для генерации пароля.

    :param include_symbols: Включать ли спецсимволы.
    :type include_symbols: bool
    :param exclude_ambiguous: Исключать ли похожие символы.
    :type exclude_ambiguous: bool
    :return: Список строк с символами по группам.
    :rtype: list[str]
    """
    groups = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
    ]
    if include_symbols:
        groups.append(string.punctuation)

    if not exclude_ambiguous:
        return groups

    filtered = []
    for group in groups:
        clean = ""
        for ch in group:
            if ch not in AMBIGUOUS_CHARS:
                clean += ch
        if clean:
            filtered.append(clean)
    return filtered


def _shuffle_chars(chars):
    """Перемешать список символов с помощью модуля secrets.

    :param chars: Список символов (изменяется на месте).
    :type chars: list[str]
    :return: Перемешанный список символов.
    :rtype: list[str]
    """
    # Перемешивание Фишера-Йетса: в secrets нет готового shuffle.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return chars


def generate_password(length, include_symbols=True, exclude_ambiguous=False):
    """Сгенерировать случайный пароль заданной длины.

    :param length: Желаемая длина пароля (минимум 4).
    :type length: int
    :param include_symbols: Использовать ли спецсимволы.
    :type include_symbols: bool
    :param exclude_ambiguous: Исключать ли похожие символы.
    :type exclude_ambiguous: bool
    :return: Сгенерированный пароль.
    :rtype: str
    :raises TypeError: Аргументы имеют неверный тип.
    """
    # В Python bool наследуется от int, поэтому проверяем точный тип.
    if not isinstance(length, int):
        raise TypeError("Длина должна быть целым числом")
    if not isinstance(include_symbols, bool):
        raise TypeError("Параметр include_symbols должен быть bool")
    if not isinstance(exclude_ambiguous, bool):
        raise TypeError("Параметр exclude_ambiguous должен быть bool")

    groups = _build_groups(include_symbols, exclude_ambiguous)
    if length < 4:
        length = 4
    alphabet = "".join(groups)

    # Сначала берём по символу из каждой группы, затем добираем длину.
    chars = []
    for group in groups:
        chars.append(secrets.choice(group))
    while len(chars) < length:
        chars.append(secrets.choice(alphabet))

    _shuffle_chars(chars)
    return "".join(chars)
