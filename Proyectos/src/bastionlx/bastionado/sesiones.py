"""Sesiones de administracion (plan Fase 4, 2.7, 2.9 y 2.10): crear, validar, renovar, caducar y revocar.

Dos tipos de sesion en la tabla `sesiones` (esquema en baseline/store.py):
- CLI: ligada a usuario, uid, terminal (tty) y st_ctime_ns del dispositivo; sin token (token_hash NULL).
- Token (aplicacion grafica): sin ligadura a terminal (tty vacio y tty_ctime_ns 0). El token se genera con
  secrets.token_urlsafe(32), se devuelve UNA vez y solo se guarda su SHA-256 hexadecimal.

Plazos: valida si ahora - ultima_actividad <= inactividad Y ahora - creada <= maximo. Cada validacion
correcta renueva ultima_actividad, salvo con renovar=False (la puerta de sesion valida sin renovar y renueva
despues con renovar_sesion solo si el comando se permite; caducar y borrar ocurren siempre). Si no es valida por plazo, o el reloj es incoherente (creada o
ultima_actividad en el futuro, o ultima_actividad anterior a creada), se borra la fila y el resultado es
"caducada". El reloj (`ahora`, epoch en segundos) siempre lo pasa el llamador: aqui nunca se lee.

Todas las operaciones van dentro de store.transaccion_auth (BEGIN IMMEDIATE con espera acotada): si no se
obtiene el bloqueo, o la base falla, se lanza ErrorEstadoAuth y el llamador niega. Una fila con tipos o
combinaciones raras lanza ErrorEstadoAuth, nunca concede acceso ni se borra en silencio.

Decision: las funciones de acceso a la tabla son privadas de este modulo (store.py solo aporta el esquema),
porque estan acopladas a las reglas de plazos y de ligadura y asi store.py queda con cambios minimos.

Esta capa NO audita, NO alerta, NO escribe log ni imprime: eso es del bloque 4.4. Los mensajes de las
excepciones son fijos y genericos; ni Sesion ni ResultadoSesion llevan token ni hash.
"""

import hashlib
import math
import os
import re
import secrets
import sqlite3
import stat
from dataclasses import dataclass

from bastionlx.baseline import store
from bastionlx.baseline.store import ErrorEstadoAuth
from bastionlx.bastionado.catalogo import RE_NOMBRE

INACTIVIDAD = 900  # 15 minutos
MAXIMO_ABSOLUTO = 14400  # 4 horas

ESTADOS = frozenset({"valida", "caducada", "inexistente"})
_RE_TTY = re.compile(r"/dev/[A-Za-z0-9_./-]{1,59}")  # como mucho 64 caracteres en total
_RE_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,128}")
_COLUMNAS = "id, usuario, uid, tty, tty_ctime_ns, token_hash, restringida, creada, ultima_actividad"


class ErrorSesion(Exception):
    """Parametro invalido o terminal no identificable. Mensaje fijo, sin datos del sistema."""


@dataclass(frozen=True)
class Sesion:
    id: int
    usuario: str
    uid: int
    tty: str
    restringida: bool
    creada: float
    ultima_actividad: float


@dataclass(frozen=True)
class ResultadoSesion:
    estado: str
    sesion: Sesion | None = None

    def __post_init__(self):
        if self.estado not in ESTADOS or (self.estado == "valida") != (self.sesion is not None):
            raise ErrorSesion("resultado de sesion invalido")


# ---------------------------------------------------------------- validacion de parametros

def _es_numero(v) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def _ahora(ahora) -> float:
    if not _es_numero(ahora) or ahora < 0:
        raise ErrorSesion("reloj invalido")
    return ahora


def _plazos(inactividad, maximo) -> tuple:
    if not (_es_numero(inactividad) and inactividad > 0 and _es_numero(maximo) and maximo > 0):
        raise ErrorSesion("plazo invalido")
    return inactividad, maximo


def _usuario(usuario) -> str:
    if not isinstance(usuario, str) or RE_NOMBRE.fullmatch(usuario) is None:
        raise ErrorSesion("nombre de usuario invalido")
    return usuario


def _uid(uid) -> int:
    if type(uid) is not int or uid < 0:
        raise ErrorSesion("uid invalido")
    return uid


def _terminal(tty, ctime_ns) -> tuple:
    if (not isinstance(tty, str) or len(tty) > 64 or ".." in tty or _RE_TTY.fullmatch(tty) is None
            or type(ctime_ns) is not int or ctime_ns <= 0):
        raise ErrorSesion("terminal invalida")
    return tty, ctime_ns


def _formato_token(token) -> bool:
    return isinstance(token, str) and _RE_TOKEN.fullmatch(token) is not None and token.isascii()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def identidad_terminal(ruta_tty, stat_fn=os.stat) -> tuple:
    """(tty, st_ctime_ns) de una terminal real (dispositivo de caracteres bajo /dev/). Cualquier fallo es
    ErrorSesion con mensaje fijo. stat_fn es inyectable solo para los tests."""
    try:
        if (not isinstance(ruta_tty, str) or len(ruta_tty) > 64 or ".." in ruta_tty
                or _RE_TTY.fullmatch(ruta_tty) is None):
            raise ErrorSesion("terminal no identificable")
        st = stat_fn(ruta_tty)
        if not stat.S_ISCHR(st.st_mode):
            raise ErrorSesion("terminal no identificable")
        ctime = st.st_ctime_ns
        if type(ctime) is not int or ctime <= 0:
            raise ErrorSesion("terminal no identificable")
        return ruta_tty, ctime
    except ErrorSesion:
        raise
    except Exception:
        raise ErrorSesion("terminal no identificable") from None


# ---------------------------------------------------------------- acceso a la tabla (privado)

def _fila_a_sesion(fila) -> tuple:
    """(Sesion, tty_ctime_ns, token_hash) de una fila, o ErrorEstadoAuth si algo no cuadra."""
    try:
        (id_, usuario, uid, tty, ctime, thash, restr, creada, ultima) = fila
        ok = (type(id_) is int and isinstance(usuario, str) and RE_NOMBRE.fullmatch(usuario) is not None
              and type(uid) is int and uid >= 0 and isinstance(tty, str) and type(ctime) is int
              and type(restr) is int and restr in (0, 1)
              and type(creada) in (int, float) and type(ultima) in (int, float)
              and math.isfinite(creada) and math.isfinite(ultima) and creada >= 0 and ultima >= 0
              and (thash is None or isinstance(thash, str))
              and ((tty != "" and thash is None) or (tty == "" and thash is not None)))
    except (TypeError, ValueError):
        ok = False
    if not ok:
        raise ErrorEstadoAuth(store._MENSAJE_AUTH)
    return Sesion(id_, usuario, uid, tty, bool(restr), creada, ultima), ctime, thash


def _sin_renovar(con, sesion: Sesion, ahora, inactividad, maximo) -> ResultadoSesion:
    """Aplica plazos sin renovar: devuelve valida tal cual, o borra y devuelve caducada."""
    vigente = (sesion.ultima_actividad <= ahora and sesion.creada <= ahora
               and sesion.ultima_actividad >= sesion.creada
               and ahora - sesion.ultima_actividad <= inactividad and ahora - sesion.creada <= maximo)
    if not vigente:
        con.execute("DELETE FROM sesiones WHERE id = ?", (sesion.id,))
        return ResultadoSesion("caducada")
    return ResultadoSesion("valida", sesion)


def _evaluar(con, sesion: Sesion, ahora, inactividad, maximo) -> ResultadoSesion:
    """Aplica plazos: renueva y devuelve valida, o borra y devuelve caducada."""
    r = _sin_renovar(con, sesion, ahora, inactividad, maximo)
    if r.estado != "valida":
        return r
    con.execute("UPDATE sesiones SET ultima_actividad = ? WHERE id = ?", (float(ahora), sesion.id))
    return ResultadoSesion("valida", Sesion(sesion.id, sesion.usuario, sesion.uid, sesion.tty,
                                            sesion.restringida, sesion.creada, float(ahora)))


def _insertar(con, usuario, uid, tty, ctime, thash, restringida, ahora) -> Sesion:
    # una sola sesion por (usuario, tty): la nueva sustituye a la anterior en la misma transaccion
    con.execute("DELETE FROM sesiones WHERE usuario = ? AND tty = ?", (usuario, tty))
    cur = con.execute(
        "INSERT INTO sesiones (usuario, uid, tty, tty_ctime_ns, token_hash, restringida, creada, "
        "ultima_actividad) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (usuario, uid, tty, ctime, thash, 1 if restringida else 0, float(ahora), float(ahora)),
    )
    return Sesion(cur.lastrowid, usuario, uid, tty, bool(restringida), float(ahora), float(ahora))


def _bool(valor) -> bool:
    if type(valor) is not bool:
        raise ErrorSesion("parametro invalido")
    return valor


# ---------------------------------------------------------------- sesiones de CLI

def crear_sesion_cli(con, usuario, uid, tty, tty_ctime_ns, ahora, restringida=False,
                     espera: float = store.TIMEOUT_AUTH) -> Sesion:
    """Sesion nueva ligada a usuario, uid y terminal; sustituye a la previa del mismo usuario y terminal."""
    ahora, usuario, uid = _ahora(ahora), _usuario(usuario), _uid(uid)
    tty, tty_ctime_ns = _terminal(tty, tty_ctime_ns)
    restringida = _bool(restringida)
    with store.transaccion_auth(con, espera):
        return _insertar(con, usuario, uid, tty, tty_ctime_ns, None, restringida, ahora)


def validar_sesion_cli(con, usuario, uid, tty, tty_ctime_ns, ahora, inactividad=INACTIVIDAD,
                       maximo=MAXIMO_ABSOLUTO, espera: float = store.TIMEOUT_AUTH,
                       renovar: bool = True) -> ResultadoSesion:
    """Valida y renueva (salvo renovar=False: entonces caduca y borra igual, pero no toca ultima_actividad).
    Solo vale si coinciden usuario, uid, tty y tty_ctime_ns con los de la fila."""
    ahora, usuario, uid = _ahora(ahora), _usuario(usuario), _uid(uid)
    tty, tty_ctime_ns = _terminal(tty, tty_ctime_ns)
    inactividad, maximo = _plazos(inactividad, maximo)
    evaluar = _evaluar if _bool(renovar) else _sin_renovar
    with store.transaccion_auth(con, espera):
        fila = con.execute("SELECT %s FROM sesiones WHERE usuario = ? AND tty = ?" % _COLUMNAS,
                           (usuario, tty)).fetchone()
        if fila is None:
            return ResultadoSesion("inexistente")
        sesion, ctime, _ = _fila_a_sesion(fila)
        if sesion.uid != uid or ctime != tty_ctime_ns:
            return ResultadoSesion("inexistente")  # no se borra: es de otro dispositivo o uid
        return evaluar(con, sesion, ahora, inactividad, maximo)


def revocar_sesion_cli(con, usuario, uid, tty, tty_ctime_ns, espera: float = store.TIMEOUT_AUTH) -> bool:
    """Cierra solo la sesion de esa terminal (con la misma ligadura). Devuelve si habia una."""
    usuario, uid = _usuario(usuario), _uid(uid)
    tty, tty_ctime_ns = _terminal(tty, tty_ctime_ns)
    with store.transaccion_auth(con, espera):
        cur = con.execute("DELETE FROM sesiones WHERE usuario = ? AND uid = ? AND tty = ? AND tty_ctime_ns = ?",
                          (usuario, uid, tty, tty_ctime_ns))
        return cur.rowcount > 0


# ---------------------------------------------------------------- sesiones por token

def crear_sesion_token(con, usuario, uid, ahora, restringida=False,
                       espera: float = store.TIMEOUT_AUTH) -> tuple:
    """(token, Sesion). El token se devuelve una sola vez; solo se guarda su SHA-256. Una sola sesion de
    token por usuario: la nueva invalida la anterior."""
    ahora, usuario, uid = _ahora(ahora), _usuario(usuario), _uid(uid)
    restringida = _bool(restringida)
    token = secrets.token_urlsafe(32)
    with store.transaccion_auth(con, espera):
        sesion = _insertar(con, usuario, uid, "", 0, _hash(token), restringida, ahora)
    return token, sesion


def validar_sesion_token(con, token, ahora, inactividad=INACTIVIDAD, maximo=MAXIMO_ABSOLUTO,
                         espera: float = store.TIMEOUT_AUTH, renovar: bool = True) -> ResultadoSesion:
    """Valida y renueva por token (salvo renovar=False). Un token mal formado es "inexistente" sin tocar la base."""
    ahora = _ahora(ahora)
    inactividad, maximo = _plazos(inactividad, maximo)
    evaluar = _evaluar if _bool(renovar) else _sin_renovar
    if not _formato_token(token):
        return ResultadoSesion("inexistente")
    with store.transaccion_auth(con, espera):
        fila = con.execute("SELECT %s FROM sesiones WHERE token_hash = ? AND tty = ''" % _COLUMNAS,
                           (_hash(token),)).fetchone()
        if fila is None:
            return ResultadoSesion("inexistente")
        sesion, _, _ = _fila_a_sesion(fila)
        return evaluar(con, sesion, ahora, inactividad, maximo)


def renovar_sesion(con, id_sesion, ahora, inactividad=INACTIVIDAD, maximo=MAXIMO_ABSOLUTO,
                   espera: float = store.TIMEOUT_AUTH) -> ResultadoSesion:
    """Renueva una vez una sesion ya validada con renovar=False, por su id y en una transaccion propia que
    vuelve a comprobar los plazos: si entretanto se revoco o caduco, no renueva ("inexistente"/"caducada")."""
    ahora = _ahora(ahora)
    inactividad, maximo = _plazos(inactividad, maximo)
    if type(id_sesion) is not int:
        raise ErrorSesion("parametro invalido")
    with store.transaccion_auth(con, espera):
        fila = con.execute("SELECT %s FROM sesiones WHERE id = ?" % _COLUMNAS, (id_sesion,)).fetchone()
        if fila is None:
            return ResultadoSesion("inexistente")
        sesion, _, _ = _fila_a_sesion(fila)
        return _evaluar(con, sesion, ahora, inactividad, maximo)


def revocar_sesion_token(con, token, espera: float = store.TIMEOUT_AUTH) -> bool:
    """Cierra la sesion de ese token. Devuelve si habia una."""
    if not _formato_token(token):
        return False
    with store.transaccion_auth(con, espera):
        cur = con.execute("DELETE FROM sesiones WHERE token_hash = ? AND tty = ''", (_hash(token),))
        return cur.rowcount > 0


# ---------------------------------------------------------------- invalidacion general

def revocar_todas(con, usuario, espera: float = store.TIMEOUT_AUTH) -> int:
    """Borra todas las sesiones del usuario (CLI y token). Devuelve cuantas."""
    usuario = _usuario(usuario)
    with store.transaccion_auth(con, espera):
        return con.execute("DELETE FROM sesiones WHERE usuario = ?", (usuario,)).rowcount


def limpiar_caducadas(con, ahora, inactividad=INACTIVIDAD, maximo=MAXIMO_ABSOLUTO,
                      espera: float = store.TIMEOUT_AUTH) -> int:
    """Borra las vencidas o con reloj incoherente (mantenimiento). Devuelve cuantas."""
    ahora = _ahora(ahora)
    inactividad, maximo = _plazos(inactividad, maximo)
    with store.transaccion_auth(con, espera):
        return con.execute(
            "DELETE FROM sesiones WHERE ultima_actividad > ?1 OR creada > ?1 OR ultima_actividad < creada "
            "OR ?1 - ultima_actividad > ?2 OR ?1 - creada > ?3",
            (float(ahora), inactividad, maximo),
        ).rowcount
