"""Консольный интерфейс менеджера паролей.

:var MIN_MASTER_LENGTH: Минимальная длина мастер-пароля при создании базы.
:vartype MIN_MASTER_LENGTH: int
"""

import argparse
from getpass import getpass
from pathlib import Path

from checker import (
    audit_records,
    check_policy,
    check_strength,
    generate_passphrase,
    generate_password,
    password_profile,
)
from storage import (
    InvalidMasterPasswordError,
    VaultError,
    VaultFormatError,
    add_record,
    delete_record,
    delete_record_by_id,
    find_record,
    get_all_records,
    initialize_vault,
    is_unlocked,
    lock_vault,
    search_records,
    set_vault_path,
    unlock_vault,
    update_record,
    vault_exists,
)

MIN_MASTER_LENGTH = 12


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


def validate_vault_path(path):
    """Проверить корректность пути к файлу хранилища.

    :param path: Путь к файлу хранилища.
    :type path: str | Path
    :return: Проверенный путь к файлу.
    :rtype: Path
    :raises ValueError: Путь пустой, содержит нулевой байт или неверного типа.
    """
    if not isinstance(path, (str, Path)):
        raise ValueError("Путь к хранилищу должен быть строкой или Path")
    text = str(path).strip()
    if not text or "\0" in text:
        raise ValueError("Некорректный путь к хранилищу")
    return Path(text)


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


def open_or_create_vault(vault_path=None):
    """Открыть существующее хранилище или создать новое.

    :param vault_path: Путь к файлу хранилища для создания родительской папки.
    :type vault_path: str | Path | None
    :return: True, если хранилище успешно открыто, иначе False.
    :rtype: bool
    """
    if vault_exists():
        print("Найдено зашифрованное хранилище.")
        while True:
            master = getpass("Мастер-пароль: ")
            try:
                unlock_vault(master)
                print("Хранилище открыто.")
                return True
            except InvalidMasterPasswordError as error:
                print(error)
            except (VaultFormatError, VaultError, OSError) as error:
                print("Не удалось открыть хранилище:", error)
                return False

    print("Зашифрованное хранилище ещё не создано.")
    if not ask_yes_no("Создать новое хранилище сейчас?"):
        return False

    while True:
        try:
            prompt = (
                f"Новый мастер-пароль (минимум {MIN_MASTER_LENGTH} символов): "
            )
            master = getpass(prompt)
            if len(master) < MIN_MASTER_LENGTH:
                raise ValueError(
                    f"Используй не меньше {MIN_MASTER_LENGTH} символов."
                )
            repeat = getpass("Повтори мастер-пароль: ")
            if master != repeat:
                raise ValueError("Пароли не совпадают.")
            if vault_path is not None:
                Path(vault_path).parent.mkdir(parents=True, exist_ok=True)
            initialize_vault(master)
            print("Хранилище создано и открыто.")
            return True
        except ValueError as error:
            print(error)
        except (TypeError, FileExistsError, OSError, VaultError) as error:
            print("Не удалось создать хранилище:", error)
            return False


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


def menu_add():
    """Запросить поля и добавить новую запись в хранилище.

    :return: None.
    :rtype: None
    :raises ValueError: Сайт, логин или пароль не заполнены.
    :raises RuntimeError: Хранилище закрыто.
    :raises OSError: Ошибка записи файла хранилища.
    """
    site = input("Сайт или сервис: ").strip()
    login = input("Логин: ").strip()
    password = getpass("Пароль (ввод скрыт): ")
    category = input("Категория [Общее]: ").strip()
    if not category:
        category = "Общее"
    url = input("URL: ").strip()
    notes = input("Заметка: ").strip()

    if not site or not login or not password:
        raise ValueError("Сайт, логин и пароль должны быть заполнены")

    print("Оценка пароля:", check_strength(password))
    if not check_policy(password)["valid"]:
        print("Пароль не соответствует рекомендуемым требованиям")
    if search_records(site):
        print("Для похожего сайта уже есть запись")
    add_record(site, login, password, category, url, notes)
    print("Запись сохранена")


def show_record(record, number=None, reveal_password=False):
    """Вывести одну запись в консоль (по умолчанию без пароля).

    :param record: Словарь записи с ключами site, login, category,
        url, notes, id и password.
    :type record: dict[str, str]
    :param number: Порядковый номер в списке или None.
    :type number: int | None
    :param reveal_password: Показывать ли открытый пароль.
    :type reveal_password: bool
    :return: None.
    :rtype: None
    :raises KeyError: В словаре записи нет обязательного ключа.
    """
    prefix = ""
    if number is not None:
        prefix = f"{number}. "
    site = record["site"]
    login = record["login"]
    category = record["category"]
    print(f"{prefix}{site} - {login} [{category}]")
    if record["url"]:
        print("   URL:", record["url"])
    if record["notes"]:
        print("   Заметка:", record["notes"])
    print("   ID:", record["id"])
    if reveal_password:
        print("   Пароль:", record["password"])


def menu_find():
    """Найти запись по сайту и при подтверждении показать пароль.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    """
    site = input("Сайт для поиска: ").strip()
    try:
        record = find_record(site)
        if record is None:
            raise LookupError("Не найдено")
    except LookupError as error:
        print(error)
        return
    show_record(record)
    if ask_yes_no("Показать пароль?"):
        print("Пароль:", record["password"])


def menu_show_all():
    """Показать все записи хранилища (пароли скрыты по умолчанию).

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    """
    try:
        records = get_all_records()
        if not records:
            raise LookupError("Записей пока нет")
    except LookupError as error:
        print(error)
        return
    reveal = ask_yes_no("Показать пароли в списке?")
    for number, record in enumerate(records, start=1):
        show_record(record, number, reveal)


def menu_update():
    """Дать выбрать запись по номеру и обновить её поля.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    :raises OSError: Ошибка записи файла хранилища.
    """
    try:
        records = get_all_records()
        if not records:
            raise LookupError("Записей пока нет")
    except LookupError as error:
        print(error)
        return
    for number, record in enumerate(records, start=1):
        show_record(record, number)
    choice = ask_number("Номер записи: ", minimum=1, maximum=len(records))
    record = records[choice - 1]

    new_site = input(f"Сайт [{record['site']}]: ").strip() or None
    new_login = input(f"Логин [{record['login']}]: ").strip() or None
    new_category = input(f"Категория [{record['category']}]: ").strip() or None
    new_url = input(f"URL [{record['url']}]: ").strip() or None
    new_notes = input(f"Заметка [{record['notes']}]: ").strip() or None
    new_password = getpass("Новый пароль (пустой ввод оставит прежний): ")
    if not new_password:
        new_password = None

    fields = (
        new_site,
        new_login,
        new_category,
        new_url,
        new_notes,
        new_password,
    )
    if all(value is None for value in fields):
        print("Изменений нет")
        return

    try:
        updated = update_record(
            record["id"],
            site=new_site,
            login=new_login,
            password=new_password,
            category=new_category,
            url=new_url,
            notes=new_notes,
        )
        if not updated:
            raise LookupError("Не найдено")
        print("Запись обновлена")
    except LookupError as error:
        print(error)


def menu_delete_one():
    """Удалить одну выбранную запись после подтверждения.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    :raises OSError: Ошибка записи файла хранилища.
    """
    try:
        records = get_all_records()
        if not records:
            raise LookupError("Записей пока нет")
    except LookupError as error:
        print(error)
        return
    for number, record in enumerate(records, start=1):
        show_record(record, number)
    choice = ask_number("Номер записи: ", minimum=1, maximum=len(records))
    record = records[choice - 1]
    question = f"Удалить '{record['site']} - {record['login']}'?"
    if not ask_yes_no(question):
        print("Удаление отменено")
        return
    try:
        if not delete_record_by_id(record["id"]):
            raise LookupError("Не найдено")
        print("Удалено")
    except LookupError as error:
        print(error)


def menu_search():
    """Найти записи по подстроке во всех текстовых полях.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    """
    query = input("Поисковый запрос: ").strip()
    try:
        records = search_records(query)
        if not records:
            raise LookupError("Совпадений нет")
    except LookupError as error:
        print(error)
        return
    for number, record in enumerate(records, start=1):
        show_record(record, number)


def menu_audit():
    """Проверить сохранённые пароли на слабость и повторы.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    """
    findings = audit_records(get_all_records())
    if not findings:
        print("Проблем не найдено")
        return
    for item in findings:
        issues = ", ".join(item["issues"])
        print(f"{item['site']} - {item['login']}: {issues}")
    print("Записей с проблемами:", len(findings))


def menu_delete_site():
    """Удалить все записи указанного сайта после подтверждения.

    :return: None.
    :rtype: None
    :raises RuntimeError: Хранилище закрыто.
    :raises OSError: Ошибка записи файла хранилища.
    """
    site = input("Сайт для удаления: ").strip()
    try:
        if not site:
            raise ValueError("Название сайта не может быть пустым")
        matches = [
            item
            for item in get_all_records()
            if item["site"].casefold() == site.casefold()
        ]
        if not matches:
            raise LookupError("Не найдено")
        question = f"Удалить все {len(matches)} записей сайта {site}?"
        if not ask_yes_no(question):
            print("Удаление отменено")
            return
        if not delete_record(site):
            raise LookupError("Не найдено")
        print("Удалено")
    except (ValueError, LookupError) as error:
        print(error)


def main(argv=None):
    """Запустить главный цикл консольного приложения.

    :param argv: Аргументы CLI (``--vault``) или None.
    :type argv: list[str] | None
    :return: None.
    :rtype: None
    """
    try:
        args = parse_arguments(argv)
        selected_path = choose_vault_path(args.vault)
        vault_path = validate_vault_path(selected_path)
        set_vault_path(vault_path)
        if not open_or_create_vault(vault_path):
            return

        while is_unlocked():
            show_menu()
            choice = ask_number("Выбери пункт: ", minimum=0, maximum=10)
            if choice == 0:
                break
            try:
                if choice == 1:
                    menu_check()
                elif choice == 2:
                    menu_generate()
                elif choice == 3:
                    menu_add()
                elif choice == 4:
                    menu_find()
                elif choice == 5:
                    menu_show_all()
                elif choice == 6:
                    menu_update()
                elif choice == 7:
                    menu_delete_one()
                elif choice == 8:
                    menu_search()
                elif choice == 9:
                    menu_audit()
                elif choice == 10:
                    menu_delete_site()
            except (
                TypeError,
                ValueError,
                LookupError,
                RuntimeError,
                OSError,
                VaultError,
            ) as error:
                print("Не удалось выполнить действие:", error)
    except (EOFError, KeyboardInterrupt):
        print("\nЗавершение работы")
    except (TypeError, OSError, ValueError, RuntimeError, VaultError) as error:
        print("Не удалось запустить программу:", error)
    finally:
        if is_unlocked():
            lock_vault()
            print("Хранилище заблокировано")


if __name__ == "__main__":
    main()
