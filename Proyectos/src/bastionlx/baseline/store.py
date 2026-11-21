"""Almacen SQLite de baselines y escaneos."""
import json
import math
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from bastionlx.bastionado.solicitudes import ESQUEMA_SOLICITUDES
from bastionlx.permisos import crear_privado

ESQUEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tipo TEXT NOT NULL CHECK (tipo IN ('baseline', 'scan')),
    creado TEXT NOT NULL,
    datos TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hallazgos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
    severidad TEXT NOT NULL CHECK (severidad IN ('normal', 'sospechoso', 'critico')),
    regla TEXT NOT NULL,
    detalle TEXT NOT NULL,
    huella TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS alertas_vistas (
    huella TEXT PRIMARY KEY,
    primera_vez TEXT NOT NULL,
    ultima_vez TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_estado (
    usuario TEXT PRIMARY KEY,
    fallos INTEGER NOT NULL DEFAULT 0,
    bloqueos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta REAL NOT NULL DEFAULT 0,
    ultimo_paso_totp INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE IF NOT EXISTS sesiones (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario TEXT NOT NULL,
    uid INTEGER NOT NULL,
    tty TEXT NOT NULL,
    tty_ctime_ns INTEGER NOT NULL,
    token_hash TEXT,
    restringida INTEGER NOT NULL DEFAULT 0,
    creada REAL NOT NULL,
    ultima_actividad REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sesiones_usuario_tty ON sesiones (usuario, tty);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sesiones_token_hash ON sesiones (token_hash);
CREATE TABLE IF NOT EXISTS rechazos_sesion (
    uid INTEGER PRIMARY KEY,
    ultimo REAL NOT NULL
);
"""
INTERVALO_RECHAZOS = 300.0  # como mucho una entrada SESION-RECHAZADA por uid cada 5 minutos

TIMEOUT_AUTH = 10.0  # espera maxima por el bloqueo de escritura de la base en el login (luego se niega)
_MENSAJE_AUTH = "estado de autenticacion no disponible"
_CLAVES_AUTH = ("fallos", "bloqueos", "bloqueado_hasta", "ultimo_paso_totp")


class ErrorEstadoAuth(RuntimeError):
    """No se pudo leer o escribir el estado de autenticacion. Mensaje fijo; el llamador niega (fail-closed)."""


def abrir(ruta: str) -> sqlite3.Connection:
    if ruta != ":memory:":
        crear_privado(ruta)  # 0600 al crear, sin depender del umask
    con = sqlite3.connect(ruta)
    con.executescript(ESQUEMA)
    con.executescript(ESQUEMA_SOLICITUDES)  # solo crea la tabla; abrir no escribe ni cambia estados
    columnas = [f[1] for f in con.execute("PRAGMA table_info(hallazgos)")]
    if "huella" not in columnas:  # bases creadas antes de anadir la huella
        con.execute("ALTER TABLE hallazgos ADD COLUMN huella TEXT NOT NULL DEFAULT ''")
        con.commit()
    return con


def guardar_snapshot(con: sqlite3.Connection, tipo: str, datos: dict) -> int:
    cur = con.execute(
        "INSERT INTO snapshots (tipo, creado, datos) VALUES (?, ?, ?)",
        (tipo, datetime.now(timezone.utc).isoformat(), json.dumps(datos, sort_keys=True)),
    )
    con.commit()
    return cur.lastrowid


def ultima_baseline(con: sqlite3.Connection) -> dict | None:
    fila = con.execute(
        "SELECT datos FROM snapshots WHERE tipo = 'baseline' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return json.loads(fila[0]) if fila else None


def guardar_hallazgos(con: sqlite3.Connection, snapshot_id: int, hallazgos: list[dict]) -> None:
    con.executemany(
        "INSERT INTO hallazgos (snapshot_id, severidad, regla, detalle, huella) VALUES (?, ?, ?, ?, ?)",
        [(snapshot_id, h["severidad"], h["regla"], h["detalle"], h["huella"]) for h in hallazgos],
    )
    con.commit()


def listar_hallazgos(con: sqlite3.Connection, limite: int) -> list[tuple]:
    return con.execute(
        "SELECT id, severidad, regla, detalle, huella FROM hallazgos ORDER BY id DESC LIMIT ?",
        (limite,),
    ).fetchall()


def huellas_vistas(con: sqlite3.Connection) -> set[str]:
    return {f[0] for f in con.execute("SELECT huella FROM alertas_vistas")}


def registrar_vistas(con: sqlite3.Connection, huellas: list[str]) -> None:
    """Marca como notificadas; si ya existian solo actualiza ultima_vez."""
    ahora = datetime.now(timezone.utc).isoformat()
    con.executemany(
        "INSERT INTO alertas_vistas (huella, primera_vez, ultima_vez) VALUES (?, ?, ?) "
        "ON CONFLICT(huella) DO UPDATE SET ultima_vez = excluded.ultima_vez",
        [(h, ahora, ahora) for h in huellas],
    )
    con.commit()


@contextmanager
def transaccion_auth(con: sqlite3.Connection, espera: float = TIMEOUT_AUTH):
    """BEGIN IMMEDIATE ... COMMIT (ROLLBACK si el cuerpo lanza). Cualquier error de SQLite, incluida la
    base bloqueada mas de `espera` segundos, sale como ErrorEstadoAuth sin detalles."""
    try:
        if con.in_transaction:
            raise ErrorEstadoAuth(_MENSAJE_AUTH)
        con.execute("PRAGMA busy_timeout = %d" % max(0, int(espera * 1000)))
        con.execute("BEGIN IMMEDIATE")
    except sqlite3.Error:
        raise ErrorEstadoAuth(_MENSAJE_AUTH) from None
    try:
        yield con
        con.commit()
    except sqlite3.Error:
        _deshacer(con)
        raise ErrorEstadoAuth(_MENSAJE_AUTH) from None
    except BaseException:
        _deshacer(con)
        raise


def _deshacer(con: sqlite3.Connection) -> None:
    try:
        con.rollback()
    except sqlite3.Error:
        pass


def leer_auth(con: sqlite3.Connection, usuario: str) -> dict | None:
    """Marcas de estado del usuario o None si no tiene fila. Una fila con tipos raros es un error."""
    try:
        fila = con.execute(
            "SELECT fallos, bloqueos, bloqueado_hasta, ultimo_paso_totp FROM auth_estado WHERE usuario = ?",
            (usuario,),
        ).fetchone()
    except sqlite3.Error:
        raise ErrorEstadoAuth(_MENSAJE_AUTH) from None
    if fila is None:
        return None
    estado = dict(zip(_CLAVES_AUTH, fila))
    enteros = ("fallos", "bloqueos", "ultimo_paso_totp")
    if any(type(estado[k]) is not int for k in enteros) or estado["fallos"] < 0 or estado["bloqueos"] < 0:
        raise ErrorEstadoAuth(_MENSAJE_AUTH)
    h = estado["bloqueado_hasta"]
    if type(h) not in (int, float) or not math.isfinite(h) or h < 0:
        raise ErrorEstadoAuth(_MENSAJE_AUTH)
    return estado


def escribir_auth(con: sqlite3.Connection, usuario: str, fallos: int, bloqueos: int,
                  bloqueado_hasta: float, ultimo_paso_totp: int) -> None:
    """Inserta o actualiza la fila del usuario (solo marcas). No hace commit: va dentro de transaccion_auth."""
    try:
        con.execute(
            "INSERT INTO auth_estado (usuario, fallos, bloqueos, bloqueado_hasta, ultimo_paso_totp) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(usuario) DO UPDATE SET fallos = excluded.fallos, "
            "bloqueos = excluded.bloqueos, bloqueado_hasta = excluded.bloqueado_hasta, "
            "ultimo_paso_totp = excluded.ultimo_paso_totp",
            (usuario, fallos, bloqueos, float(bloqueado_hasta), ultimo_paso_totp),
        )
    except sqlite3.Error:
        raise ErrorEstadoAuth(_MENSAJE_AUTH) from None


def rechazo_a_auditar(con: sqlite3.Connection, uid: int, ahora: float, intervalo: float = INTERVALO_RECHAZOS) -> bool:
    """Limite de SESION-RECHAZADA: True si toca escribir la entrada (y anota la hora), False si ya hubo una
    para ese uid hace menos de `intervalo`. Si el reloj retrocedio (ultimo > ahora) o la fila es rara, True y se
    actualiza. Solo limita el log: el rechazo del comando no depende de esto. Si la tabla no esta disponible
    lanza ErrorEstadoAuth y el llamador audita sin limitar (mejor ruido que silencio)."""
    if (type(uid) is not int or type(ahora) not in (int, float) or not math.isfinite(ahora)
            or type(intervalo) not in (int, float)):
        raise ErrorEstadoAuth(_MENSAJE_AUTH)
    with transaccion_auth(con):
        fila = con.execute("SELECT ultimo FROM rechazos_sesion WHERE uid = ?", (uid,)).fetchone()
        ultimo = fila[0] if fila else None
        if type(ultimo) in (int, float) and math.isfinite(ultimo) and 0 <= ultimo <= ahora and ahora - ultimo < intervalo:
            return False
        con.execute("INSERT INTO rechazos_sesion (uid, ultimo) VALUES (?, ?) "
                    "ON CONFLICT(uid) DO UPDATE SET ultimo = excluded.ultimo", (uid, float(ahora)))
        return True
