# Менеджер паролей

Консольная программа на Python, которая помогает оценивать сложность паролей, генерировать новые и хранить их локально в зашифрованном JSON-файле. Учебный проект по курсу "Алгоритмизация и программирование", группа БИБ262 (МИЭМ НИУ ВШЭ).

## Участники и модули

- `checker.py`, `tests/test_checker.py` - Егор Ершов (`egor76ers@gmail.com`): проверка паролей, расчёт энтропии, советы, генератор паролей и фраз, аудит базы.
- `storage.py`, `tests/test_storage.py` - Михаил Григорьев (`mishagrigorevv@gmail.com`): мастер-пароль, шифрование файла хранилища и работа с записями.
- `main.py`, `tests/test_main.py` - Михаил Болгов (`mdbolgov@edu.hse.ru`): аргументы запуска, текстовое меню и обработка пользовательского ввода.

## Что умеет программа

- Оценивает пароль по длине, набору символов и списку частых паролей, считает примерную энтропию в битах и выдаёт советы по улучшению.
- Генерирует случайные пароли заданной длины (со спецсимволами и возможностью исключить похожие знаки вроде `O`/`0` и `I`/`l`) и парольные фразы из случайных слов.
- Хранит записи (сайт, логин, пароль, категорию, URL и заметку) в зашифрованном файле на диске.
- Ищет записи по названию сайта без учёта регистра или по подстроке во всех полях, поддерживает редактирование и удаление одной записи либо всех записей сайта.
- Проверяет сохранённую базу на слабые и повторяющиеся пароли без показа самих паролей.
- Скрывает пароли при вводе в терминале и по умолчанию не выводит их в общем списке записей.

## Установка и запуск

Понадобится Python 3.11 или новее. Виртуальное окружение и зависимости (`cryptography`, `pytest`, `ruff`) устанавливаются из `requirements.txt`:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

В Windows окружение активируется через `.venv/Scripts/activate`.

Запуск с указанием файла хранилища:

```bash
python main.py --vault data/vault.json
```

Если не передавать `--vault`, программа спросит путь при старте (по умолчанию используется `vault.json` в текущей папке). Если файла ещё нет, его можно создать сразу при запуске и задать мастер-пароль длиной от 12 символов.

## Основные сценарии в консоли

При первом запуске создаётся новое хранилище. После входа в меню можно, например, проверить слабый пароль (пункт 1) и сразу сгенерировать случайный (пункт 2):

![Создание хранилища, проверка и генерация пароля](docs/screenshots/01_create_check_generate.png)

После добавления записи (пункт 3) список открывается со скрытыми паролями (пункт 5), а пункт 9 находит записи со слабыми или одинаковыми паролями:

![Добавление записей, просмотр и аудит паролей](docs/screenshots/02_records_and_audit.png)

При неверном мастер-пароле программа отклоняет вход и просит повторить ввод. После разблокировки запись находится по названию сайта (пункт 4), а сам пароль выводится только после подтверждения:

![Проверка мастер-пароля и расшифровка записи](docs/screenshots/03_unlock_and_find.png)

## Использование модулей в коде

Модули `checker.py` и `storage.py` можно подключать отдельно от консольного меню (в `storage.py` доступны и класс `Vault`, и модульные функции). При неверных аргументах или проблемах с хранилищем выбрасываются исключения (`TypeError`, `ValueError`, `RuntimeError`, `VaultError`, `InvalidMasterPasswordError`, `VaultFormatError`), которые удобно обрабатывать через `try/except`.

Пример для `checker.py`:

```python
import checker

print(checker.check_strength("qwerty"))
print(checker.get_advice("qwerty"))
print(checker.is_common("123456"))

pwd = checker.generate_password(16, include_symbols=True, exclude_ambiguous=True)
phrase = checker.generate_passphrase(6, separator="-", capitalize_words=True)
print(phrase)
print(checker.check_policy(pwd, min_length=12)["valid"])

issues = checker.audit_records([
    {"id": "1", "site": "vk", "login": "misha", "password": "qwerty"},
])
print(issues)
```

Пример для `storage.py`:

```python
import storage

storage.set_vault_path("my_vault.json")
storage.initialize_vault("kaktus-reka-74-zima")
storage.add_record(
    "GitHub",
    "bearlegend",
    "8:EKd@LV[*4fdUhK",
    category="Учеба",
)
storage.lock_vault()

try:
    storage.unlock_vault("kaktus-reka-74-zima")
    entry = storage.find_record("github")
    records = storage.get_all_records()
    print(entry["login"], len(records))
except storage.InvalidMasterPasswordError as err:
    print("Не подошёл мастер-пароль:", err)
finally:
    storage.lock_vault()
```

На диске база сохраняется в JSON с шестнадцатеричными полями `salt`, `nonce` и `ciphertext`. Из мастер-пароля и случайной 16-байтной соли через `scrypt` получается ключ, которым список записей шифруется алгоритмом `AES-256-GCM` (при каждой записи генерируется новый 12-байтный `nonce`, а обновление файла идёт атомарно через временный файл).

## Тесты и проверка стиля

Из корня проекта с активированным `.venv`:

```bash
pytest
ruff check .
```

Документация к модулям, классам и функциям оформлена в формате reST непосредственно в исходном коде.
