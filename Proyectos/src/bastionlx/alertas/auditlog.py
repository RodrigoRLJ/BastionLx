"""Log de auditoría append-only con cadena de hashes.

Cada línea es JSON: {"marca", "hallazgo", "hash_previo", "hash"}, con
hash = sha256(hash_previo + contenido canónico de {"marca", "hallazgo"}).
"""
import fcntl
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Callable

HASH_INICIAL = "0" * 64
RUTA_POR_DEFECTO = "bastionlx-audit.log"


def _canonico(marca: str, hallazgo: dict) -> str:
    return json.dumps({"marca": marca, "hallazgo": hallazgo}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(hash_previo: str, marca: str, hallazgo: dict) -> str:
    return hashlib.sha256((hash_previo + _canonico(marca, hallazgo)).encode()).hexdigest()


def _ultimo_hash(f, ruta: str) -> str:
    """Último hash del log ya abierto `f` (se lee desde el principio)."""
    f.seek(0)
    crudo = f.read()
    corrupto = ValueError(f"log de auditoría corrupto en {ruta}: ejecuta verificar-auditoria")
    if crudo and not crudo.endswith(b"\n"):  # escribir ahí pegaría la línea nueva a la anterior
        raise corrupto
    try:
        texto = crudo.decode("utf-8")
    except UnicodeDecodeError as e:
        raise corrupto from e
    lineas = [l for l in texto.splitlines() if l.strip()]
    if not lineas:
        return HASH_INICIAL
    try:
        return json.loads(lineas[-1])["hash"]
    except (ValueError, KeyError, TypeError) as e:
        raise corrupto from e


class LogAuditoria:
    """ancla(hash) se llama tras cada escritura (en producción, NotificadorSyslog.anclar)."""

    def __init__(self, ruta: str = RUTA_POR_DEFECTO, ancla: Callable[[str], None] | None = None):
        self.ruta = ruta
        self._ancla = ancla

    def registrar(self, hallazgo: dict) -> str:
        marca = datetime.now(timezone.utc).isoformat()
        # 0600 al crear; flock exclusivo sobre el propio log que envuelve leer el último hash y escribir
        try:
            fd = os.open(self.ruta, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
        except FileExistsError:
            fd = os.open(self.ruta, os.O_RDWR | os.O_APPEND)
        # Si falla algo NO se borra el fichero, aunque lo hayamos creado nosotros: un log vacío es válido,
        # y otro proceso puede estar esperando el flock sobre este inode; borrarlo le haría perder entradas.
        with os.fdopen(fd, "a+b") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)  # se libera al cerrar
            hash_previo = _ultimo_hash(f, self.ruta)
            hash_nuevo = _hash(hash_previo, marca, hallazgo)
            linea = json.dumps(
                {"marca": marca, "hallazgo": hallazgo, "hash_previo": hash_previo, "hash": hash_nuevo},
                sort_keys=True, ensure_ascii=False,
            )
            f.seek(0, os.SEEK_END)
            f.write((linea + "\n").encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        if self._ancla is not None:
            self._ancla(hash_nuevo)
        return hash_nuevo


def verificar(ruta: str) -> tuple[bool, int | None, str | None]:
    """(True, None, None) si la cadena es íntegra; si no, (False, nº de línea, motivo)."""
    esperado = HASH_INICIAL
    with open(ruta, "rb") as f:  # binario: una línea con bytes no UTF-8 se localiza sin abortar
        for n, crudo in enumerate(f, start=1):
            try:
                texto = crudo.decode("utf-8")
            except UnicodeDecodeError:
                return False, n, "bytes no UTF-8"
            try:
                e = json.loads(texto)
                marca, hallazgo, previo, actual = e["marca"], e["hallazgo"], e["hash_previo"], e["hash"]
            except (ValueError, KeyError, TypeError):
                return False, n, "JSON inválido"
            if previo != esperado:
                return False, n, "hash_previo incorrecto"
            if actual != _hash(previo, marca, hallazgo):
                return False, n, "hash incorrecto"
            esperado = actual
    return True, None, None
