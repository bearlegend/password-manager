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
