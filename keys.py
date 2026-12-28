import gc
from pathlib import Path


class KeyFile:
    """Read a key into memory that can be overwritten, and clear it after use."""

    MAX_BYTES = 8192

    def __init__(self, path):
        size = Path(path).stat().st_size
        self._check_size(size)
        # A bytearray can be overwritten. A bytes or str value cannot.
        self.__data = bytearray(size)
        with open(path, "rb", buffering=0) as source:
            if source.readinto(self.__data) != size:
                raise ValueError("The key file could not be read in full.")

    def _check_size(self, size):
        # Protected: only this class and its subclasses should call it.
        if not 1 <= size <= self.MAX_BYTES:
            raise ValueError("The key file has an unexpected size.")

    def __enter__(self):
        return self.__data

    def __exit__(self, *error):
        self.clear()

    def clear(self):
        self.__data[:] = bytes(len(self.__data))


class ContactKey(KeyFile):
    """The AES-256 key for contacts, which must be exactly 32 bytes."""

    def _check_size(self, size):
        if size != 32:
            raise ValueError("The contact key must be 32 bytes.")


class SigningKey(KeyFile):
    """An RSA private key file. Signing is rare, so a full clean-up is affordable."""

    def clear(self):
        super().clear()
        # Free any unused objects that still refer to the loaded key. This cannot erase memory.
        gc.collect()
