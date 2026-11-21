"""Politica de contrasena y hash scrypt. Funciones puras: sin ficheros ni red.

Formato de la cadena de hash: "scrypt$N$r$p$SAL_B64$HASH_B64", con base64
ESTANDAR (alfabeto A-Z a-z 0-9 + / con relleno '='; nunca contiene '$').

verificar() devuelve False ante cualquier cadena mal formada o con
parametros fuera de limites (nunca lanza ni calcula scrypt en ese caso), de
modo que el llamador trata igual "mal formada" y "clave incorrecta". No
aplica la politica: una contrasena antigua debe poder verificarse.

La contrasena nunca aparece en excepciones ni mensajes.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
LONGITUD_HASH = 32
LONGITUD_SAL = 16
MAXMEM = 128 * 1024 * 1024

# Limites aceptados al verificar una cadena (defensa ante cadenas manipuladas).
N_MAX = 2 ** 20
R_MAX = 16
P_MAX = 4
SAL_MIN, SAL_MAX = 8, 64
HASH_MIN, HASH_MAX = 16, 64
MEMORIA_MAX = 64 * 1024 * 1024  # tope de 128*N*r

LONGITUD_MIN = 12
LONGITUD_MAX = 128
MIN_POR_CLASE = 2

_RE_NUM = re.compile(r"[0-9]{1,9}")
_MAYUS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_MINUS = frozenset("abcdefghijklmnopqrstuvwxyz")
_DIGS = frozenset("0123456789")
_IMPRIMIBLES = frozenset(chr(c) for c in range(33, 127))


class ErrorClave(ValueError):
    """Contrasena que incumple la politica. El mensaje nunca la contiene."""


def validar_politica(clave) -> list:
    """Lista de incumplimientos (vacia si la clave cumple la politica)."""
    if not isinstance(clave, str):
        return ["la clave debe ser texto"]
    fallos = []
    if not LONGITUD_MIN <= len(clave) <= LONGITUD_MAX:
        fallos.append(
            f"debe tener entre {LONGITUD_MIN} y {LONGITUD_MAX} caracteres"
        )
    if any(c not in _IMPRIMIBLES for c in clave):
        fallos.append("solo puede tener caracteres ASCII imprimibles sin espacios")
    if sum(c in _MAYUS for c in clave) < MIN_POR_CLASE:
        fallos.append("debe tener al menos 2 mayusculas")
    if sum(c in _MINUS for c in clave) < MIN_POR_CLASE:
        fallos.append("debe tener al menos 2 minusculas")
    if sum(c in _DIGS for c in clave) < MIN_POR_CLASE:
        fallos.append("debe tener al menos 2 digitos")
    especiales = sum(
        c in _IMPRIMIBLES and c not in _MAYUS and c not in _MINUS and c not in _DIGS
        for c in clave
    )
    if especiales < MIN_POR_CLASE:
        fallos.append("debe tener al menos 2 caracteres especiales")
    return fallos


def _scrypt(clave: str, sal: bytes, n: int, r: int, p: int, largo: int) -> bytes:
    return hashlib.scrypt(
        clave.encode("utf-8"), salt=sal, n=n, r=r, p=p, maxmem=MAXMEM, dklen=largo
    )


def hashear(clave: str, sal=None) -> str:
    """Valida la politica y devuelve "scrypt$N$r$p$SAL_B64$HASH_B64".

    `sal` (bytes) solo se inyecta en los tests; por defecto 16 bytes aleatorios.
    """
    fallos = validar_politica(clave)
    if fallos:
        raise ErrorClave("la clave incumple la politica: " + "; ".join(fallos))
    if sal is None:
        sal = secrets.token_bytes(LONGITUD_SAL)
    if not isinstance(sal, bytes) or not SAL_MIN <= len(sal) <= SAL_MAX:
        raise ErrorClave("sal invalida")
    derivado = _scrypt(clave, sal, SCRYPT_N, SCRYPT_R, SCRYPT_P, LONGITUD_HASH)
    return "$".join([
        "scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
        base64.b64encode(sal).decode("ascii"),
        base64.b64encode(derivado).decode("ascii"),
    ])


def _parsear(cadena):
    """(n, r, p, sal, hash) o None si esta mal formada o fuera de limites."""
    if not isinstance(cadena, str) or len(cadena) > 512:
        return None
    partes = cadena.split("$")
    if len(partes) != 6 or partes[0] != "scrypt":
        return None
    if not all(_RE_NUM.fullmatch(x) for x in partes[1:4]):
        return None
    n, r, p = (int(x) for x in partes[1:4])
    if n < 2 or n > N_MAX or n & (n - 1):
        return None
    if not 1 <= r <= R_MAX or not 1 <= p <= P_MAX:
        return None
    if 128 * n * r > MEMORIA_MAX:
        return None
    try:
        sal = base64.b64decode(partes[4], validate=True)
        esperado = base64.b64decode(partes[5], validate=True)
    except (binascii.Error, ValueError):
        return None
    if not SAL_MIN <= len(sal) <= SAL_MAX or not HASH_MIN <= len(esperado) <= HASH_MAX:
        return None
    return n, r, p, sal, esperado


def verificar(clave, cadena) -> bool:
    """True si `clave` corresponde a `cadena`; False si no o si esta mal formada."""
    if not isinstance(clave, str):
        return False
    datos = _parsear(cadena)
    if datos is None:
        return False
    n, r, p, sal, esperado = datos
    try:
        derivado = _scrypt(clave, sal, n, r, p, len(esperado))
    except (ValueError, MemoryError, OverflowError):
        return False
    return hmac.compare_digest(derivado, esperado)
