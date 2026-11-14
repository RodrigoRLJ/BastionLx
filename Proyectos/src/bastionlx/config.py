"""Configuración opcional en TOML. No admite secretos: esos van por variables de entorno."""
import tomllib
from dataclasses import dataclass

from bastionlx.alertas.syslog import DIRECCION_POR_DEFECTO as SYSLOG_POR_DEFECTO

RUTA_POR_DEFECTO = "/etc/bastionlx/config.toml"
AUDITORIA_POR_DEFECTO = "/var/lib/bastionlx/auditoria.log"
CLAVES_PROHIBIDAS = frozenset({"clave", "password", "token", "secret"})


class ConfigError(Exception):
    """Fichero de configuración ilegible o inválido (el mensaje nunca incluye valores)."""


@dataclass(frozen=True)
class Config:
    auditoria_ruta: str = AUDITORIA_POR_DEFECTO
    syslog_direccion: str | tuple = SYSLOG_POR_DEFECTO
    alerta_email: bool = False
    alerta_syslog: bool = True


def _rechazar_secretos(datos: dict, ruta: str, prefijo: str = "") -> None:
    for clave, valor in datos.items():
        nombre = f"{prefijo}{clave}"
        if clave.lower() in CLAVES_PROHIBIDAS:
            raise ConfigError(
                f"{ruta}: la clave '{nombre}' no está permitida: los secretos van en variables de entorno, no en el fichero"
            )
        if isinstance(valor, dict):
            _rechazar_secretos(valor, ruta, f"{nombre}.")


def _seccion(datos: dict, nombre: str, ruta: str) -> dict:
    seccion = datos.get(nombre, {})
    if not isinstance(seccion, dict):
        raise ConfigError(f"{ruta}: [{nombre}] debe ser una tabla")
    return seccion


def _tipo(seccion: dict, seccion_nombre: str, clave: str, tipo: type, defecto, ruta: str):
    valor = seccion.get(clave, defecto)
    if not isinstance(valor, tipo):
        raise ConfigError(f"{ruta}: {seccion_nombre}.{clave} debe ser de tipo {tipo.__name__}")
    return valor


def _direccion_syslog(texto: str, ruta: str) -> str | tuple:
    """'/dev/log' (socket unix) o 'host:puerto' (UDP)."""
    if texto.startswith("/") or ":" not in texto:
        return texto
    host, _, puerto = texto.rpartition(":")
    if not host or not puerto.isdigit():
        raise ConfigError(f"{ruta}: syslog.direccion debe ser una ruta de socket o 'host:puerto'")
    return (host, int(puerto))


def cargar(ruta: str | None = None) -> Config:
    """Sin ruta se usa RUTA_POR_DEFECTO y, si no existe, los valores por defecto.
    Una ruta explícita que no existe es un error."""
    explicita = ruta is not None
    ruta = ruta if explicita else RUTA_POR_DEFECTO
    try:
        with open(ruta, "rb") as f:
            datos = tomllib.load(f)
    except FileNotFoundError:
        if explicita:
            raise ConfigError(f"no existe el fichero de configuración: {ruta}") from None
        return Config(auditoria_ruta=AUDITORIA_POR_DEFECTO)
    except OSError as e:
        raise ConfigError(f"no se pudo leer {ruta}: {e.strerror}") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{ruta}: TOML inválido: {e}") from None
    _rechazar_secretos(datos, ruta)
    auditoria, syslog, alertas = (_seccion(datos, n, ruta) for n in ("auditoria", "syslog", "alertas"))
    direccion = _tipo(syslog, "syslog", "direccion", str, SYSLOG_POR_DEFECTO, ruta)
    return Config(
        auditoria_ruta=_tipo(auditoria, "auditoria", "ruta", str, AUDITORIA_POR_DEFECTO, ruta),
        syslog_direccion=_direccion_syslog(direccion, ruta),
        alerta_email=_tipo(alertas, "alertas", "email", bool, False, ruta),
        alerta_syslog=_tipo(alertas, "alertas", "syslog", bool, True, ruta),
    )
