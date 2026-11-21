"""TOTP (RFC 6238) sobre HOTP (RFC 4226), solo con la biblioteca estandar.

Todo son funciones puras: no leen ficheros, no usan red y NO llaman al
reloj; la hora (segundos desde la epoca) llega siempre como parametro.

Formato del secreto: base32 (RFC 4648) en MAYUSCULAS, sin relleno '=' y sin
espacios. Se rechazan minusculas, relleno, espacios y cualquier otro
caracter; tambien longitudes que no corresponden a un base32 sin relleno
valido o menores de 16 caracteres (80 bits). Las funciones que reciben un
secreto invalido lanzan ErrorTotp con un mensaje fijo que no lo incluye.

Ni el secreto ni los codigos aparecen nunca en excepciones.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import struct
from urllib.parse import quote

PASO = 30
DIGITOS = 6
BYTES_SECRETO = 20
_LONGITUD_MIN_SECRETO = 16
_RE_SECRETO = re.compile(r"[A-Z2-7]+")
_DIGITOS_ASCII = frozenset("0123456789")


class ErrorTotp(ValueError):
    """Entrada invalida para TOTP. El mensaje nunca contiene secretos."""


def generar_secreto() -> str:
    """Secreto nuevo: 20 bytes aleatorios en base32 sin relleno (32 chars)."""
    crudo = secrets.token_bytes(BYTES_SECRETO)
    return base64.b32encode(crudo).decode("ascii").rstrip("=")


def _decodificar(secreto) -> bytes:
    if (
        not isinstance(secreto, str)
        or len(secreto) < _LONGITUD_MIN_SECRETO
        or not _RE_SECRETO.fullmatch(secreto)
    ):
        raise ErrorTotp("secreto TOTP invalido")
    relleno = "=" * (-len(secreto) % 8)
    try:
        return base64.b32decode(secreto + relleno)
    except (binascii.Error, ValueError):
        raise ErrorTotp("secreto TOTP invalido") from None


def contador_en(ahora, paso: int = PASO) -> int:
    """Contador de paso para el instante `ahora` (segundos desde la epoca)."""
    if isinstance(ahora, bool) or not isinstance(ahora, (int, float)) or ahora < 0:
        raise ErrorTotp("instante invalido")
    if isinstance(paso, bool) or not isinstance(paso, int) or paso <= 0:
        raise ErrorTotp("paso invalido")
    return int(ahora // paso)


def _hotp(clave: bytes, contador: int, digitos: int) -> str:
    mac = hmac.new(clave, struct.pack(">Q", contador), hashlib.sha1).digest()
    desplazamiento = mac[-1] & 0x0F
    valor = struct.unpack(">I", mac[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF
    return str(valor % (10 ** digitos)).zfill(digitos)


def codigo(secreto: str, contador: int, digitos: int = DIGITOS) -> str:
    """Codigo HOTP/TOTP (HMAC-SHA1, truncado dinamico) con ceros a la izquierda."""
    clave = _decodificar(secreto)
    if isinstance(digitos, bool) or not isinstance(digitos, int) or not 6 <= digitos <= 8:
        raise ErrorTotp("numero de digitos invalido")
    if (
        isinstance(contador, bool)
        or not isinstance(contador, int)
        or not 0 <= contador < 2 ** 64
    ):
        raise ErrorTotp("contador invalido")
    return _hotp(clave, contador, digitos)


def _formato_valido(valor) -> bool:
    return (
        isinstance(valor, str)
        and len(valor) == DIGITOS
        and all(c in _DIGITOS_ASCII for c in valor)
    )


def verificar(secreto, codigo_dado, ahora, ventana: int = 1, ultimo_contador=None):
    """Devuelve el contador que coincide, o None.

    Se prueban los contadores entre c-ventana y c+ventana (c = contador de
    `ahora`). Un codigo con formato distinto de 6 digitos ASCII se rechaza
    (None) sin calcular nada. Si `ultimo_contador` no es None solo se acepta
    un contador estrictamente mayor (anti reutilizacion, RFC 6238 5.2).
    Se evaluan y comparan TODOS los candidatos, sin cortocircuito.
    """
    clave = _decodificar(secreto)
    if isinstance(ventana, bool) or not isinstance(ventana, int) or ventana < 0:
        raise ErrorTotp("ventana invalida")
    actual = contador_en(ahora)
    if not _formato_valido(codigo_dado):
        return None
    dado = codigo_dado.encode("ascii")
    aceptado = None
    for candidato in range(actual - ventana, actual + ventana + 1):
        if candidato < 0:
            continue
        esperado = _hotp(clave, candidato, DIGITOS).encode("ascii")
        coincide = hmac.compare_digest(esperado, dado)
        libre = ultimo_contador is None or candidato > ultimo_contador
        if coincide and libre:
            aceptado = candidato
    return aceptado


def agrupar_secreto(secreto: str) -> str:
    """Secreto en grupos de 4 caracteres separados por un espacio (para mostrar)."""
    _decodificar(secreto)
    return " ".join(secreto[i:i + 4] for i in range(0, len(secreto), 4))


def uri_otpauth(usuario: str, secreto: str, emisor: str = "bastionlx") -> str:
    """URI otpauth://totp/ para apps autenticadoras (SHA1, 6 digitos, 30 s)."""
    _decodificar(secreto)
    if not isinstance(usuario, str) or not usuario or not isinstance(emisor, str) or not emisor:
        raise ErrorTotp("usuario o emisor invalido")
    u = quote(usuario, safe="")
    e = quote(emisor, safe="")
    return (
        f"otpauth://totp/{e}:{u}?secret={secreto}&issuer={e}"
        f"&algorithm=SHA1&digits={DIGITOS}&period={PASO}"
    )
