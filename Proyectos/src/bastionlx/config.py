"""Configuracion opcional en TOML. No admite secretos: esos van por variables de entorno."""
import tomllib
from dataclasses import dataclass

from bastionlx import rutas
from bastionlx.alertas.syslog import DIRECCION_POR_DEFECTO as SYSLOG_POR_DEFECTO

AUDITORIA_POR_DEFECTO = rutas.LOG
GRUPO_ADMIN_POR_DEFECTO = "bastionlx"
PLAZO_INCIERTA_MINUTOS = 10
PLAZO_INCIERTA_MINIMO = 3  # mayor que el timeout de ejecucion (2 minutos)
TOPE_CUARENTENA_POR_DEFECTO = 5
CLAVES_PROHIBIDAS =frozenset({"clave", "password", "token", "secret"})


class ConfigError(Exception):
    """Fichero de configuracion ilegible o invalido (el mensaje nunca incluye valores)."""


@dataclass(frozen=True)
class Config:
    auditoria_ruta: str = AUDITORIA_POR_DEFECTO
    syslog_direccion: str | tuple = SYSLOG_POR_DEFECTO
    alerta_email: bool = False
    alerta_syslog: bool = True
    grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO
    plazo_incierta_minutos: int = PLAZO_INCIERTA_MINUTOS
    cuarentena_activa: bool = False
    cuarentena_tope_por_scan: int = TOPE_CUARENTENA_POR_DEFECTO


def _rechazar_secretos(datos: dict, ruta: str, prefijo: str = "") -> None:
    for clave, valor in datos.items():
        nombre = f"{prefijo}{clave}"
        if clave.lower() in CLAVES_PROHIBIDAS:
            raise ConfigError(
                f"{ruta}: la clave '{nombre}' no esta permitida: los secretos van en variables de entorno, no en el fichero"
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
    """Sin ruta se usa rutas.CONFIG y, si no existe, los valores por defecto.
    Una ruta explicita que no existe es un error."""
    explicita = ruta is not None
    ruta = ruta if explicita else rutas.CONFIG
    try:
        with open(ruta, "rb") as f:
            datos = tomllib.load(f)
    except FileNotFoundError:
        if explicita:
            raise ConfigError(f"no existe el fichero de configuracion: {ruta}") from None
        return Config(auditoria_ruta=AUDITORIA_POR_DEFECTO)
    except OSError as e:
        raise ConfigError(f"no se pudo leer {ruta}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"el fichero de configuracion {ruta} no es UTF-8 valido") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{ruta}: TOML invalido: {e}") from None
    _rechazar_secretos(datos, ruta)
    auditoria, syslog, alertas, bastionlx, cuarentena = (
        _seccion(datos, n, ruta) for n in ("auditoria", "syslog", "alertas", "bastionlx", "cuarentena"))
    direccion = _tipo(syslog, "syslog", "direccion", str, SYSLOG_POR_DEFECTO, ruta)
    plazo = bastionlx.get("plazo_incierta_minutos", PLAZO_INCIERTA_MINUTOS)
    if isinstance(plazo, bool) or not isinstance(plazo, int) or plazo < PLAZO_INCIERTA_MINIMO:
        raise ConfigError(f"{ruta}: bastionlx.plazo_incierta_minutos debe ser un entero >= {PLAZO_INCIERTA_MINIMO}")
    tope = cuarentena.get("tope_por_scan", TOPE_CUARENTENA_POR_DEFECTO)
    if isinstance(tope, bool) or not isinstance(tope, int) or tope < 1:
        raise ConfigError(f"{ruta}: cuarentena.tope_por_scan debe ser un entero >= 1")
    return Config(
        auditoria_ruta=_tipo(auditoria, "auditoria", "ruta", str, AUDITORIA_POR_DEFECTO, ruta),
        syslog_direccion=_direccion_syslog(direccion, ruta),
        alerta_email=_tipo(alertas, "alertas", "email", bool, False, ruta),
        alerta_syslog=_tipo(alertas, "alertas", "syslog", bool, True, ruta),
        grupo_admin=_tipo(bastionlx, "bastionlx", "grupo_admin", str, GRUPO_ADMIN_POR_DEFECTO, ruta),
        plazo_incierta_minutos=plazo,
        cuarentena_activa=_tipo(cuarentena, "cuarentena", "activa", bool, False, ruta),
        cuarentena_tope_por_scan=tope,
    )
