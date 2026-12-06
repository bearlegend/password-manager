"""Зашифрованное хранилище паролей."""

import json
import os
import secrets
import tempfile
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class VaultError(Exception):
    """Общая ошибка работы с хранилищем."""


class InvalidMasterPasswordError(VaultError, ValueError):
    """Пароль неверен или проверка целостности не прошла."""


class VaultFormatError(VaultError, ValueError):
    """Файл имеет неправильную структуру."""


class Vault:
    """Хранит записи и ключ открытого хранилища.

    :ivar records: Расшифрованные записи.
    :ivar path: Путь к файлу или None, если файл закрыт.
    :ivar salt: Соль для получения ключа или None.
    :ivar key: Ключ AES-GCM или None, если файл закрыт.
    """

    def __init__(self):
        """Создать закрытое хранилище без записей."""
        self.records = []
        self.path = None
        self.salt = None
        self.key = None

    def close_vault(self):
        """Очистить текущее состояние объекта и закрыть хранилище."""
        self.records = []
        self.path = None
        self.salt = None
        self.key = None

    def _derive_key(self, password, salt):
        """Получить ключ шифрования из мастер-пароля.

        :param password: Мастер-пароль.
        :type password: str
        :param salt: Соль длиной 16 байт.
        :type salt: bytes
        :return: Ключ длиной 32 байта.
        :rtype: bytes
        """
        kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
        return kdf.derive(password.encode("utf-8"))

    def _save(self, create=False):
        """Зашифровать записи и записать их через временный файл.

        :param create: Создать новый файл вместо замены существующего.
        :type create: bool
        :raises RuntimeError: Хранилище закрыто.
        :raises OSError: Не удалось записать файл.
        """
        if self.key is None:
            raise RuntimeError("Сначала откройте хранилище")
        nonce = secrets.token_bytes(12)
        data = json.dumps(self.records, ensure_ascii=False).encode("utf-8")
        encrypted = AESGCM(self.key).encrypt(nonce, data, None)
        vault_data = {
            "salt": self.salt.hex(),
            "nonce": nonce.hex(),
            "ciphertext": encrypted.hex(),
        }

        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, delete=False
            ) as file:
                temp_path = Path(file.name)
                json.dump(vault_data, file)
                file.flush()
                os.fsync(file.fileno())
            if create:
                # link не перезапишет файл, если он появился после exists().
                os.link(temp_path, self.path)
            else:
                # Готовый временный файл заменяет старый за одну операцию.
                os.replace(temp_path, self.path)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    def create_vault(self, path, master_password):
        """Создать пустое хранилище.

        :param path: Путь к новому файлу.
        :type path: str | Path
        :param master_password: Мастер-пароль.
        :type master_password: str
        :raises ValueError: Мастер-пароль пустой.
        :raises FileExistsError: Файл уже существует.
        :raises OSError: Не удалось создать файл.
        """
        self.close_vault()
        if not master_password:
            raise ValueError("Мастер-пароль не может быть пустым")
        path = Path(path)
        if path.exists():
            raise FileExistsError(path)
        self.path = path
        self.salt = secrets.token_bytes(16)
        self.key = self._derive_key(master_password, self.salt)
        self.records = []
        try:
            self._save(create=True)
        except Exception:
            self.close_vault()
            raise

    def open_vault(self, path, master_password):
        """Открыть файл, проверить его целостность и прочитать записи.

        :param path: Путь к существующему файлу.
        :type path: str | Path
        :param master_password: Мастер-пароль.
        :type master_password: str
        :raises ValueError: Пароль неверный или содержимое повреждено.
        :raises OSError: Не удалось прочитать файл.
        """
        self.close_vault()
        if not isinstance(master_password, str):
            raise TypeError("Мастер-пароль должен быть строкой")
        path = Path(path)
        try:
            vault_data = json.loads(path.read_text(encoding="utf-8"))
            salt = bytes.fromhex(vault_data["salt"])
            nonce = bytes.fromhex(vault_data["nonce"])
            encrypted = bytes.fromhex(vault_data["ciphertext"])
            if len(salt) != 16 or len(nonce) != 12:
                raise ValueError("Неверный размер соли или nonce")
            key = self._derive_key(master_password, salt)
            data = AESGCM(key).decrypt(nonce, encrypted, None)
            records = json.loads(data)
            if not isinstance(records, list) or any(
                not isinstance(record, dict)
                or not all(
                    isinstance(record.get(field), str)
                    for field in ("site", "login", "password")
                )
                for record in records
            ):
                raise ValueError("Неверный формат записей")
            for record in records:
                record.setdefault("id", uuid4().hex)
                record.setdefault("category", "Общее")
                record.setdefault("url", "")
                record.setdefault("notes", "")
                if not all(isinstance(value, str) for value in record.values()):
                    raise ValueError("Неверный тип поля записи")
            ids = [record["id"] for record in records]
            if len(ids) != len(set(ids)):
                raise ValueError("Повторяющиеся ID записей")
        except InvalidTag as error:
            raise InvalidMasterPasswordError(
                "Неверный пароль или файл изменён"
            ) from error
        except (ValueError, TypeError, KeyError, UnicodeError) as error:
            raise VaultFormatError("Неверный формат хранилища") from error
        self.path, self.salt, self.key, self.records = path, salt, key, records

    def add_record(self, site, login, password, category="Общее", url="", notes=""):
        """Добавить запись и сохранить файл.

        :param site: Название сайта.
        :type site: str
        :param login: Логин.
        :type login: str
        :param password: Пароль сайта.
        :type password: str
        :param category: Категория записи.
        :type category: str
        :param url: Адрес сайта.
        :type url: str
        :param notes: Заметка.
        :type notes: str
        :return: Копия созданной записи.
        :rtype: dict[str, str]
        :raises ValueError: Поля имеют неверный тип или пусты.
        :raises RuntimeError: Хранилище закрыто.
        """
        values = (site, login, password, category, url, notes)
        if not all(isinstance(x, str) for x in values):
            raise ValueError("Поля должны быть строками")
        if not site.strip() or not login.strip() or not password:
            raise ValueError("Укажите сайт, логин и пароль")
        new_record = {
            "id": uuid4().hex, "site": site, "login": login,
            "password": password, "category": category,
            "url": url, "notes": notes,
        }
        self._change(self.records + [new_record])
        return new_record.copy()

    def get_all_records(self):
        """Вернуть копии всех записей.

        :return: Копии записей в порядке добавления.
        :rtype: list[dict[str, str]]
        :raises RuntimeError: Хранилище закрыто.
        """
        if self.key is None:
            raise RuntimeError("Сначала откройте хранилище")
        return [record.copy() for record in self.records]

    def find_record(self, site):
        """Найти все записи сайта без учёта регистра.

        :param site: Искомое название сайта.
        :type site: str
        :return: Копии подходящих записей.
        :rtype: list[dict[str, str]]
        :raises RuntimeError: Хранилище закрыто.
        """
        return [
            record for record in self.get_all_records()
            if record["site"].casefold() == site.casefold()
        ]

    def update_record(self, index, site=None, login=None, password=None,
                      category=None, url=None, notes=None):
        """Изменить указанные поля записи и сохранить файл.

        :param index: Индекс записи, начиная с нуля.
        :type index: int
        :param site: Новый сайт или None, чтобы его не менять.
        :type site: str | None
        :param login: Новый логин или None.
        :type login: str | None
        :param password: Новый пароль сайта или None.
        :type password: str | None
        :param category: Новая категория или None.
        :type category: str | None
        :param url: Новый адрес или None.
        :type url: str | None
        :param notes: Новая заметка или None.
        :type notes: str | None
        :return: Копия обновлённой записи.
        :rtype: dict[str, str]
        :raises IndexError: Запись с таким индексом отсутствует.
        :raises ValueError: Новое значение пустое или не строка.
        :raises RuntimeError: Хранилище закрыто.
        """
        records = self.get_all_records()
        record = records[index]
        changes = (
            ("site", site), ("login", login), ("password", password),
            ("category", category), ("url", url), ("notes", notes),
        )
        for field, value in changes:
            if value is not None:
                if not isinstance(value, str):
                    raise ValueError("Поля должны быть строками")
                if field in ("site", "login", "password") and not value.strip():
                    raise ValueError("Сайт, логин и пароль не могут быть пустыми")
                record[field] = value
        self._change(records)
        return record.copy()

    def delete_record(self, index):
        """Удалить запись по индексу и сохранить файл.

        :param index: Индекс записи, начиная с нуля.
        :type index: int
        :return: Удалённая запись.
        :rtype: dict[str, str]
        :raises IndexError: Запись с таким индексом отсутствует.
        :raises RuntimeError: Хранилище закрыто.
        """
        records = self.get_all_records()
        deleted = records.pop(index)
        self._change(records)
        return deleted

    def delete_site(self, site):
        """Удалить все записи сайта одним сохранением.

        :param site: Название сайта.
        :type site: str
        :return: True, если найдены записи для удаления.
        :rtype: bool
        """
        records = self.get_all_records()
        remaining = [
            record for record in records
            if record["site"].casefold() != site.casefold()
        ]
        if len(remaining) == len(records):
            return False
        self._change(remaining)
        return True

    def _change(self, records):
        """Сохранить новый список или вернуть старый при ошибке.

        :param records: Новый список записей.
        :type records: list[dict[str, str]]
        """
        old_records = self.records
        self.records = records
        try:
            self._save()
        except Exception:
            # При ошибке записи возвращаем прежнее состояние памяти.
            self.records = old_records
            raise
