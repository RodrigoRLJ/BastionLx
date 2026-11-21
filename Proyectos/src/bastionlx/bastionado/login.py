"""Logica del login: verificacion de dos factores con anti reutilizacion y bloqueo escalonado (plan 2.4, 2.6).

Vive en un modulo propio (no en credenciales.py) porque une tres piezas distintas -ficheros, estado en la
base, clave y TOTP- y asi credenciales.py queda como simple almacen. No audita, no alerta, no escribe log y
no imprime: solo devuelve un ResultadoLogin con lo que necesitara el bloque 4.4.

Todo el intento va dentro de UN BEGIN IMMEDIATE (store.transaccion_auth). Si no se consigue el bloqueo de la
base en `espera` segundos, o algo falla, se lanza ErrorEstadoAuth y el llamador NIEGA.

Decisiones:
- Bloqueado: no se lee la credencial ni se calcula nada; los intentos rechazados no cuentan como fallos.
- Usuario sin credenciales, nombre invalido o fichero ilegible/invalido: scrypt y TOTP ficticios para igualar
  el coste, resultado "fallo" identico y NO se toca auth_estado (ni fila nueva ni contadores): sin
  crecimiento de la tabla por nombres inventados, y un fichero roto nunca puede dar acceso.
- Reloj incoherente: `ahora` no numerico, no finito o negativo se trata como bloqueado (sin evaluar nada y
  sin tocar el estado). Si el reloj retrocede, bloqueado_hasta queda en el futuro y sigue bloqueando; un
  ultimo_paso_totp futuro hace que ningun codigo sea aceptable. Ambos casos niegan.
"""

import math
from dataclasses import dataclass

from bastionlx.baseline import store
from bastionlx.bastionado import clave, credenciales, totp

MAX_FALLOS = 3
BLOQUEO_PRIMERO = 300
BLOQUEO_SIGUIENTES = 3600
SIN_PASO = -1

# Cadena con formato valido que nunca coincide con una clave real; solo iguala el coste de scrypt.
HASH_RELLENO = "scrypt$32768$8$1$AAECAwQFBgcICQoLDA0ODw==$AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
SECRETO_RELLENO = "A" * 32


@dataclass(frozen=True)
class ResultadoLogin:
    resultado: str  # "ok", "fallo" o "bloqueado"
    bloqueado_hasta: float | None = None  # epoch; en "fallo" solo si este intento provoco el bloqueo
    nuevo_bloqueo: bool = False
    contador_totp: int | None = None  # solo en "ok"


@dataclass(frozen=True)
class EstadoBloqueo:
    fallos: int
    bloqueos: int
    bloqueado_hasta: float
    bloqueado: bool


_FALLO = ResultadoLogin("fallo")


def _ahora_valido(ahora) -> bool:
    return type(ahora) in (int, float) and math.isfinite(ahora) and ahora >= 0


def _calculo_ficticio(clave_dada, codigo) -> None:
    clave.verificar(clave_dada, HASH_RELLENO)
    try:
        totp.verificar(SECRETO_RELLENO, codigo, 0, ventana=1, ultimo_contador=None)
    except totp.ErrorTotp:
        pass


def verificar_login(store_con, directorio, usuario, clave_dada, codigo, ahora, uid_esperado: int = 0,
                    espera: float = store.TIMEOUT_AUTH) -> ResultadoLogin:
    """Un intento de login. `store_con` es la conexion de store.abrir. Lanza ErrorEstadoAuth si no hay estado."""
    if not _ahora_valido(ahora):
        return ResultadoLogin("bloqueado")
    with store.transaccion_auth(store_con, espera):
        fila = store.leer_auth(store_con, usuario)
        fallos, bloqueos, hasta, ultimo = (
            (0, 0, 0.0, SIN_PASO) if fila is None else
            (fila["fallos"], fila["bloqueos"], fila["bloqueado_hasta"], fila["ultimo_paso_totp"])
        )
        if ahora < hasta:
            return ResultadoLogin("bloqueado", bloqueado_hasta=hasta)
        try:
            cred = credenciales.leer(directorio, usuario, uid_esperado)
        except credenciales.ErrorCredenciales:
            _calculo_ficticio(clave_dada, codigo)
            return _FALLO
        # Los dos factores se evaluan siempre, sin cortocircuito, y solo despues se decide.
        clave_ok = clave.verificar(clave_dada, cred.clave)
        try:
            paso = totp.verificar(cred.secreto, codigo, ahora, ventana=1,
                                  ultimo_contador=None if ultimo == SIN_PASO else ultimo)
        except totp.ErrorTotp:
            paso = None
        if clave_ok and paso is not None:
            store.escribir_auth(store_con, usuario, 0, 0, 0.0, paso)
            return ResultadoLogin("ok", contador_totp=paso)
        fallos += 1
        if fallos < MAX_FALLOS:
            store.escribir_auth(store_con, usuario, fallos, bloqueos, hasta, ultimo)
            return _FALLO
        duracion = BLOQUEO_PRIMERO if bloqueos == 0 else BLOQUEO_SIGUIENTES
        hasta = ahora + duracion
        store.escribir_auth(store_con, usuario, 0, bloqueos + 1, hasta, ultimo)
        return ResultadoLogin("fallo", bloqueado_hasta=hasta, nuevo_bloqueo=True)


def estado_bloqueo(store_con, usuario, ahora) -> EstadoBloqueo:
    """Solo marcas. Un reloj invalido cuenta como bloqueado."""
    fila = store.leer_auth(store_con, credenciales.validar_usuario(usuario))
    if fila is None:
        fila = {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0}
    bloqueado = (not _ahora_valido(ahora)) or ahora < fila["bloqueado_hasta"]
    return EstadoBloqueo(fila["fallos"], fila["bloqueos"], fila["bloqueado_hasta"], bloqueado)


def _poner_a_cero(store_con, usuario, tambien_paso: bool, espera: float) -> None:
    credenciales.validar_usuario(usuario)
    with store.transaccion_auth(store_con, espera):
        fila = store.leer_auth(store_con, usuario)
        if fila is None:
            return  # sin fila ya es el estado por defecto; no se crean filas
        paso = SIN_PASO if tambien_paso else fila["ultimo_paso_totp"]
        store.escribir_auth(store_con, usuario, 0, 0, 0.0, paso)


def desbloquear(store_con, usuario, espera: float = store.TIMEOUT_AUTH) -> None:
    """admin-desbloquear: fallos, bloqueos y bloqueado_hasta a 0; no toca ultimo_paso_totp."""
    _poner_a_cero(store_con, usuario, False, espera)


def reiniciar_estado(store_con, usuario, espera: float = store.TIMEOUT_AUTH) -> None:
    """admin-reset: como desbloquear y ademas ultimo_paso_totp = -1 (secreto nuevo)."""
    _poner_a_cero(store_con, usuario, True, espera)


def verificar_clave_actual(store_con, directorio, usuario, clave_dada, ahora, uid_esperado: int = 0,
                           espera: float = store.TIMEOUT_AUTH) -> ResultadoLogin:
    """Comprueba SOLO la contrasena (cambiar-clave, con sesion ya abierta) con las mismas reglas de fallos y
    bloqueo escalonado que verificar_login: misma tabla auth_estado, mismo BEGIN IMMEDIATE, calculo ficticio
    para un usuario sin credenciales utilizables y un bloqueo vigente rechaza sin evaluar nada.

    Decisiones: no lee ni toca ultimo_paso_totp (no hay codigo que consumir) y solo resetea fallos y bloqueos
    cuando ACIERTA. Un fallo cuenta como en el login: asi una sesion robada no permite adivinar la clave
    actual sin limite. Nunca devuelve contador_totp."""
    if not _ahora_valido(ahora):
        return ResultadoLogin("bloqueado")
    with store.transaccion_auth(store_con, espera):
        fila = store.leer_auth(store_con, usuario)
        fallos, bloqueos, hasta, ultimo = (
            (0, 0, 0.0, SIN_PASO) if fila is None else
            (fila["fallos"], fila["bloqueos"], fila["bloqueado_hasta"], fila["ultimo_paso_totp"])
        )
        if ahora < hasta:
            return ResultadoLogin("bloqueado", bloqueado_hasta=hasta)
        try:
            cred = credenciales.leer(directorio, usuario, uid_esperado)
        except credenciales.ErrorCredenciales:
            clave.verificar(clave_dada, HASH_RELLENO)
            return _FALLO
        if clave.verificar(clave_dada, cred.clave):
            if fila is not None:
                store.escribir_auth(store_con, usuario, 0, 0, 0.0, ultimo)
            return ResultadoLogin("ok")
        fallos += 1
        if fallos < MAX_FALLOS:
            store.escribir_auth(store_con, usuario, fallos, bloqueos, hasta, ultimo)
            return _FALLO
        hasta = ahora + (BLOQUEO_PRIMERO if bloqueos == 0 else BLOQUEO_SIGUIENTES)
        store.escribir_auth(store_con, usuario, 0, bloqueos + 1, hasta, ultimo)
        return ResultadoLogin("fallo", bloqueado_hasta=hasta, nuevo_bloqueo=True)


def fijar_ultimo_paso(store_con, usuario, paso: int, poner_a_cero: bool = False,
                      espera: float = store.TIMEOUT_AUTH) -> None:
    """Deja ultimo_paso_totp = paso (contador del codigo de confirmacion de un secreto nuevo) para que ese
    codigo no se pueda reutilizar. Upsert dentro de BEGIN IMMEDIATE; con poner_a_cero tambien fallos,
    bloqueos y bloqueado_hasta a 0 (admin-alta y admin-reset)."""
    credenciales.validar_usuario(usuario)
    if type(paso) is not int or paso < 0:
        raise store.ErrorEstadoAuth(store._MENSAJE_AUTH)
    with store.transaccion_auth(store_con, espera):
        fila = store.leer_auth(store_con, usuario)
        if fila is None or poner_a_cero:
            store.escribir_auth(store_con, usuario, 0, 0, 0.0, paso)
        else:
            store.escribir_auth(store_con, usuario, fila["fallos"], fila["bloqueos"], fila["bloqueado_hasta"], paso)
