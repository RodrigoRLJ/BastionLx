"""Log de auditoria append-only con cadena de hashes.

Cada linea es JSON: {"marca", "hallazgo", "hash_previo", "hash"}, con
hash = sha256(hash_previo + contenido canonico de {"marca", "hallazgo"}).
"""
import fcntl
import hashlib
import json
import os
import sys
from collections import deque
from datetime import datetime, timezone
from typing import Callable

HASH_INICIAL = "0" * 64
RUTA_POR_DEFECTO = "bastionlx-audit.log"


def _canonico(marca: str, hallazgo: dict) -> str:
    return json.dumps({"marca": marca, "hallazgo": hallazgo}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(hash_previo: str, marca: str, hallazgo: dict) -> str:
    return hashlib.sha256((hash_previo + _canonico(marca, hallazgo)).encode()).hexdigest()


def _ultimo_hash(f, ruta: str) -> str:
    """Ultimo hash del log ya abierto `f` (se lee desde el principio)."""
    f.seek(0)
    crudo = f.read()
    corrupto = ValueError(f"log de auditoria corrupto en {ruta}: ejecuta verificar-auditoria")
    if crudo and not crudo.endswith(b"\n"):  # escribir ahi pegaria la linea nueva a la anterior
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
    """ancla(hash) se llama tras cada escritura (en produccion, NotificadorSyslog.anclar)."""

    def __init__(self, ruta: str = RUTA_POR_DEFECTO, ancla: Callable[[str], None] | None = None):
        self.ruta = ruta
        self._ancla = ancla

    def registrar(self, hallazgo: dict) -> str:
        marca = datetime.now(timezone.utc).isoformat()
        # 0600 al crear; flock exclusivo sobre el propio log que envuelve leer el ultimo hash y escribir
        try:
            fd = os.open(self.ruta, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
        except FileExistsError:
            fd = os.open(self.ruta, os.O_RDWR | os.O_APPEND)
        # Si falla algo NO se borra el fichero, aunque lo hayamos creado nosotros: un log vacio es valido,
        # y otro proceso puede estar esperando el flock sobre este inode; borrarlo le haria perder entradas.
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
            # La linea ya esta escrita y en disco: un fallo del ancla no puede hacer creer al llamante que
            # no se audito (el log y el CLI se contradirian). Solo se avisa.
            try:
                self._ancla(hash_nuevo)
            except Exception as e:
                print(f"Aviso: entrada de auditoria escrita, pero no se pudo publicar el ancla {hash_nuevo}: {e}",
                      file=sys.stderr)
        return hash_nuevo


def verificar(ruta: str) -> tuple[bool, int | None, str | None]:
    """(True, None, None) si la cadena es integra; si no, (False, num. de linea, motivo)."""
    esperado = HASH_INICIAL
    with open(ruta, "rb") as f:  # binario: una linea con bytes no UTF-8 se localiza sin abortar
        for n, crudo in enumerate(f, start=1):
            try:
                texto = crudo.decode("utf-8")
            except UnicodeDecodeError:
                return False, n, "bytes no UTF-8"
            try:
                e = json.loads(texto)
                marca, hallazgo, previo, actual = e["marca"], e["hallazgo"], e["hash_previo"], e["hash"]
            except (ValueError, KeyError, TypeError):
                return False, n, "JSON invalido"
            if previo != esperado:
                return False, n, "hash_previo incorrecto"
            if actual != _hash(previo, marca, hallazgo):
                return False, n, "hash incorrecto"
            esperado = actual
    return True, None, None


MAX_LINEA_LECTURA = 64 * 1024  # una linea mas larga se cuenta como ilegible (y no se guarda entera en memoria)
_CAMPOS_TEXTO = ("regla", "severidad", "detalle")  # la huella es opcional ("" si falta)


def _lineas_acotadas(f):
    """Lineas en bruto de `f` (binario) leyendo como mucho MAX_LINEA_LECTURA+1 bytes cada vez; una linea mas
    larga se descarta entera (se produce None en su lugar). Nunca carga el fichero ni una linea gigante."""
    while True:
        crudo = f.readline(MAX_LINEA_LECTURA + 1)
        if not crudo:
            return
        if len(crudo) > MAX_LINEA_LECTURA and not crudo.endswith(b"\n"):
            while True:
                resto = f.readline(MAX_LINEA_LECTURA)
                if not resto or resto.endswith(b"\n"):
                    break
            yield None
        else:
            yield crudo


def _entrada_de(crudo: bytes | None):
    """(entrada, instante_utc) de una linea del log, o None si no se puede interpretar. Sin verificar la cadena."""
    if crudo is None:
        return None
    try:
        e = json.loads(crudo.decode("utf-8"))
        marca, h = e["marca"], e["hallazgo"]
        previo, actual = e["hash_previo"], e["hash"]
        if not (isinstance(marca, str) and isinstance(h, dict) and isinstance(previo, str)
                and isinstance(actual, str) and isinstance(h.get("huella", ""), str) and all(isinstance(h.get(c), str) for c in _CAMPOS_TEXTO)):
            return None
        t = datetime.fromisoformat(marca)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None  # UnicodeDecodeError y JSONDecodeError son ValueError
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return ({"marca": marca, "regla": h["regla"], "severidad": h["severidad"], "detalle": h["detalle"],
             "huella": h.get("huella", ""), "hash": actual, "hash_previo": previo}, t)


def leer_recientes(ruta: str, limite: int, desde: datetime | None = None,
                   regla: str | None = None) -> tuple[list[dict], int]:
    """(entradas, lineas_ilegibles): las ultimas `limite` entradas que cumplen los filtros, la mas reciente
    primero. NO verifica la cadena (eso es verificar-auditoria) y tolera lineas ilegibles (solo las cuenta).
    Lee en streaming y solo conserva `limite` coincidencias (deque con maxlen). `desde` es aware (UTC).
    Lanza OSError si no se puede abrir o leer."""
    ultimas: deque = deque(maxlen=limite)
    ilegibles = 0
    with open(ruta, "rb") as f:
        for crudo in _lineas_acotadas(f):
            if crudo is not None and not crudo.strip():
                continue
            r = _entrada_de(crudo)
            if r is None:
                ilegibles += 1
                continue
            entrada, t = r
            if regla is not None and entrada["regla"] != regla:
                continue
            if desde is not None and t < desde:
                continue
            ultimas.append(entrada)
    return list(reversed(ultimas)), ilegibles
