"""Almacen SQLite de baselines y escaneos."""
import json
import sqlite3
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
"""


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
