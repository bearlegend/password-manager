"""Консольный интерфейс менеджера паролей."""

import argparse
from getpass import getpass

from checker import (
    generate_passphrase,
    generate_password,
    password_profile,
)


def parse_arguments(argv=None):
    """Разобрать аргументы командной строки.

    :param argv: Аргументы CLI или None для sys.argv.
    :type argv: list[str] | None
    :return: Разобранные аргументы с полем vault.
    :rtype: argparse.Namespace
    :raises SystemExit: Переданы неизвестные флаги.
    """
    parser = argparse.ArgumentParser(description="Локальный менеджер паролей")
    parser.add_argument(
        "--vault",
        help="путь к файлу хранилища (если не задан, программа спросит его)",
    )
    return parser.parse_args(argv)


def choose_vault_path(argument_path=None):
    """Вернуть путь к хранилищу из аргумента или консольного ввода.

    :param argument_path: Путь из флага ``--vault``.
    :type argument_path: str | None
    :return: Выбранный путь к файлу (по умолчанию vault.json).
    :rtype: str
    """
    if argument_path is not None:
        return argument_path
    entered = input("Путь к файлу хранилища [vault.json]: ").strip()
    if entered:
        return entered
    return "vault.json"

def show_menu():
    """Вывести пункты главного меню в консоль.

    :return: None.
    :rtype: None
    """
    print("\n=== Менеджер паролей ===")
    print("1. Проверить пароль")
    print("2. Создать пароль или фразу")
    print("3. Добавить запись")
    print("4. Найти запись по сайту")
    print("5. Показать все записи")
    print("6. Изменить запись")
    print("7. Удалить одну запись")
    print("8. Поиск по всем полям")
    print("9. Проверить сохранённые пароли")
    print("10. Удалить все записи сайта")
    print("0. Заблокировать и выйти")


def ask_number(prompt, minimum=None, maximum=None):
    """Запросить целое число в заданных границах.

    :param prompt: Текст приглашения для ввода.
    :type prompt: str
    :param minimum: Нижняя граница или None.
    :type minimum: int | None
    :param maximum: Верхняя граница или None.
    :type maximum: int | None
    :return: Введённое целое число.
    :rtype: int
    """
    while True:
        raw = input(prompt).strip()
        try:
            value = int(raw)
        except ValueError:
            print("Нужно ввести целое число")
            continue
        try:
            if minimum is not None and value < minimum:
                raise ValueError(f"Число должно быть не меньше {minimum}")
            if maximum is not None and value > maximum:
                raise ValueError(f"Число должно быть не больше {maximum}")
            return value
        except ValueError as error:
            print(error)


def ask_yes_no(prompt):
    """Запросить подтверждение ``д`` или ``н``.

    :param prompt: Текст вопроса.
    :type prompt: str
    :return: True для ``д``, ``да``, ``y``, ``yes``, иначе False.
    :rtype: bool
    """
    while True:
        answer = input(prompt + " (д/н): ").strip().lower()
        try:
            if answer in ("д", "да", "y", "yes"):
                return True
            if answer in ("н", "нет", "n", "no"):
                return False
            raise ValueError("Ответь 'д' или 'н'")
        except ValueError as error:
            print(error)

def menu_check():
    """Проверить введённый пароль и вывести оценку с советами.

    :return: None.
    :rtype: None
    """
    password = getpass("Пароль (ввод скрыт): ")
    profile = password_profile(password)
    print("Оценка:", profile["strength"])
    print("Длина:", profile["length"])
    print("Классы символов:", profile["groups"])
    print("Примерная энтропия:", profile["estimated_entropy_bits"], "бит")
    if profile["advice"]:
        for tip in profile["advice"]:
            print("-", tip)
    else:
        print("Подсказок нет")


def menu_generate():
    """Сгенерировать случайный пароль или парольную фразу по параметрам.

    :return: None.
    :rtype: None
    """
    print("1. Случайный пароль")
    print("2. Фраза из случайных слов")
    choice = ask_number("Выбери вариант: ", minimum=1, maximum=2)
    if choice == 1:
        length = ask_number("Длина (4-128): ", minimum=4, maximum=128)
        symbols = ask_yes_no("Добавить спецсимволы?")
        exclude = ask_yes_no("Исключить похожие символы?")
        print(generate_password(length, symbols, exclude))
        return

    words = ask_number("Количество слов (6-12): ", minimum=6, maximum=12)
    separator = input("Разделитель [-]: ")
    if not separator:
        separator = "-"
    capitalize = ask_yes_no("Начинать слова с заглавной буквы?")
    add_number = ask_yes_no("Добавить число в конце?")
    print(generate_passphrase(words, separator, capitalize, add_number))
