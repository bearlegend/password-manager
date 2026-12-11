"""Проверка, генерация и анализ паролей.

:var COMMON_PASSWORDS: Список часто используемых паролей.
:vartype COMMON_PASSWORDS: list[str]
:var WORDS: Словарь для генерации парольных фраз.
:vartype WORDS: list[str]
:var AMBIGUOUS_CHARS: Символы, которые легко перепутать визуально.
:vartype AMBIGUOUS_CHARS: str
"""

import math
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

WORDS = [
    "apple", "river", "stone", "cloud", "tiger", "forest",
    "winter", "garden", "planet", "bridge", "coffee", "guitar",
    "orange", "rocket", "summer", "window", "castle", "school",
    "camera", "street", "laptop", "mirror", "pencil", "ticket",
    "market", "island", "silver", "bottle", "pocket", "flower",
    "butter", "pillow", "hammer", "circle", "button", "tomato",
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


def estimate_entropy_bits(password):
    """Посчитать примерную энтропию пароля в битах.

    :param password: Пароль для оценки.
    :type password: str
    :return: Примерная энтропия в битах.
    :rtype: float
    :raises TypeError: Передана не строка.
    """
    if not isinstance(password, str):
        raise TypeError("Пароль должен быть строкой")
    if not password:
        return 0.0

    groups = get_character_groups(password)
    alphabet_size = 0
    if groups["lower"]:
        alphabet_size += 26
    if groups["upper"]:
        alphabet_size += 26
    if groups["digits"]:
        alphabet_size += 10
    if groups["symbols"]:
        alphabet_size += len(string.punctuation)

    if alphabet_size == 0:
        alphabet_size = len(set(password))
    if alphabet_size <= 1:
        return 0.0
    return round(len(password) * math.log2(alphabet_size), 1)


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
    if type(length) is not int:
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


def generate_passphrase(
    word_count=6,
    separator="-",
    capitalize_words=False,
    include_number=False,
):
    """Собрать парольную фразу из случайных слов словаря.

    :param word_count: Количество слов (от 6 до 12).
    :type word_count: int
    :param separator: Разделитель между словами.
    :type separator: str
    :param capitalize_words: Писать ли слова с заглавной буквы.
    :type capitalize_words: bool
    :param include_number: Добавлять ли двузначное число в конце.
    :type include_number: bool
    :return: Готовая парольная фраза.
    :rtype: str
    :raises TypeError: Параметры имеют неверный тип.
    :raises ValueError: Число слов вне диапазона или пуст разделитель.
    """
    if type(word_count) is not int:
        raise TypeError("Количество слов должно быть целым числом")
    if not isinstance(separator, str):
        raise TypeError("Разделитель должен быть строкой")
    if not isinstance(capitalize_words, bool):
        raise TypeError("Параметр capitalize_words должен быть bool")
    if not isinstance(include_number, bool):
        raise TypeError("Параметр include_number должен быть bool")
    if word_count < 6 or word_count > 12:
        raise ValueError("Число слов должно быть от 6 до 12")
    if not separator:
        raise ValueError("Разделитель не может быть пустым")

    chosen = []
    for _ in range(word_count):
        word = secrets.choice(WORDS)
        if capitalize_words:
            word = word.capitalize()
        chosen.append(word)

    phrase = separator.join(chosen)
    if include_number:
        number = secrets.randbelow(90) + 10
        phrase = phrase + separator + str(number)
    return phrase


def check_policy(password, min_length=12, require_symbols=True):
    """Проверить пароль по длине и обязательным группам символов.

    :param password: Пароль для проверки.
    :type password: str
    :param min_length: Минимально допустимая длина.
    :type min_length: int
    :param require_symbols: Требовать ли специальный символ.
    :type require_symbols: bool
    :return: Словарь с ключами valid (bool) и issues (list[str]).
    :rtype: dict[str, bool | list[str]]
    :raises TypeError: Аргументы имеют неверный тип.
    """
    if type(min_length) is not int:
        raise TypeError("Минимальная длина должна быть целым числом")
    if not isinstance(require_symbols, bool):
        raise TypeError("Параметр require_symbols должен быть bool")

    groups = get_character_groups(password)
    issues = []
    if len(password) < min_length:
        issues.append(f"Нужно минимум {min_length} символов")
    if is_common(password):
        issues.append("Пароль входит в список популярных")
    if not groups["lower"] or not groups["upper"]:
        issues.append("Нужны строчные и заглавные буквы")
    if not groups["digits"]:
        issues.append("Нужна хотя бы одна цифра")
    if require_symbols and not groups["symbols"]:
        issues.append("Нужен специальный символ")

    return {"valid": len(issues) == 0, "issues": issues}


def _validate_record_list(records):
    """Проверить, что передан список записей с полем password.

    :param records: Записи со строковым полем password.
    :type records: list[dict]
    :return: Проверенный список записей.
    :rtype: list[dict]
    :raises TypeError: Передан не список словарей или пароль не строка.
    :raises ValueError: В записи нет поля password.
    """
    if not isinstance(records, (list, tuple)):
        raise TypeError("Ожидался список записей")

    result = []
    for record in records:
        if not isinstance(record, dict):
            raise TypeError("Каждая запись должна быть словарём")
        if "password" not in record:
            raise ValueError("В записи отсутствует поле password")
        if not isinstance(record["password"], str):
            raise TypeError("Поле password должно быть строкой")
        result.append(record)
    return result


def find_reused_passwords(records):
    """Найти группы записей с одинаковыми паролями.

    :param records: Записи с ключами password, site и login.
    :type records: list[dict]
    :return: Группы словарей с ключами site и login.
    :rtype: list[list[dict[str, str]]]
    :raises TypeError: Переданы некорректные типы данных.
    :raises ValueError: В записи нет ключа password.
    """
    validated = _validate_record_list(records)
    groups = {}
    for record in validated:
        pwd = record["password"]
        if pwd not in groups:
            groups[pwd] = []
        groups[pwd].append({
            "site": record.get("site", ""),
            "login": record.get("login", ""),
        })

    reused = []
    for accounts in groups.values():
        if len(accounts) > 1:
            reused.append(accounts)
    return reused


def audit_records(records):
    """Найти записи со слабыми или повторяющимися паролями.

    :param records: Список записей из хранилища.
    :type records: list[dict]
    :return: Проблемные записи с полями id, site, login и issues.
    :rtype: list[dict[str, str | list[str]]]
    :raises TypeError: Переданы некорректные типы данных.
    :raises ValueError: В записи нет ключа password.
    """
    validated = _validate_record_list(records)
    counts = {}
    for record in validated:
        pwd = record["password"]
        counts[pwd] = counts.get(pwd, 0) + 1

    findings = []
    for record in validated:
        pwd = record["password"]
        issues = []
        if check_strength(pwd) == "слабый":
            issues.append("слабый пароль")
        if counts[pwd] > 1:
            issues.append("пароль используется повторно")
        if issues:
            findings.append({
                "id": record.get("id", ""),
                "site": record.get("site", ""),
                "login": record.get("login", ""),
                "issues": issues,
            })
    return findings


def password_profile(password):
    """Собрать основные характеристики пароля в один словарь.

    :param password: Пароль для анализа.
    :type password: str
    :return: Словарь с ключами length, groups, strength,
        estimated_entropy_bits и advice.
    :rtype: dict[str, object]
    :raises TypeError: Передана не строка.
    """
    groups = get_character_groups(password)
    return {
        "length": len(password),
        "groups": groups,
        "strength": check_strength(password),
        "estimated_entropy_bits": estimate_entropy_bits(password),
        "advice": get_advice(password),
    }
