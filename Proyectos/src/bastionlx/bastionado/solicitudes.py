"""Solicitudes de operaciones sensibles: modelo, estados y transiciones (plan Fase 3, 2.4).

Estados: pendiente -> ejecutando -> ejecutada | fallida | incierta; además rechazada y caducada.
SQLite con una conexión por hilo, timeout y BEGIN IMMEDIATE. Este módulo no importa baseline.store
(es store.abrir quien importa el esquema de aquí) y abrir nunca cambia estados.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Callable

from bastionlx.permisos import crear_privado

ESTADOS = ("pendiente", "ejecutando", "ejecutada", "fallida", "incierta", "rechazada", "caducada")
TIPOS = ("operacion", "proceso")
SEVERIDADES = ("normal", "sospechoso", "critico")

TRANSICIONES: dict[str, frozenset[str]] = {
    "pendiente": frozenset({"ejecutando", "rechazada", "caducada"}),
    "ejecutando": frozenset({"ejecutada", "fallida", "incierta"}),
    "incierta": frozenset({"ejecutada", "fallida"}),  # la resuelve el admin (resolver)
    "ejecutada": frozenset(),
    "fallida": frozenset(),
    "rechazada": frozenset(),
    "caducada": frozenset(),
}

CADUCIDAD_POR_DEFECTO = timedelta(hours=1)
PLAZO_INCIERTA_POR_DEFECTO = timedelta(minutes=10)
TIMEOUT_SQLITE = 30.0

ESQUEMA_SOLICITUDES = """
CREATE TABLE IF NOT EXISTS solicitudes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tipo TEXT NOT NULL CHECK (tipo IN ('operacion', 'proceso')),
    solicitante_uid INTEGER NOT NULL,
    solicitante_nombre TEXT NOT NULL,
    argv TEXT,
    hash_argv TEXT,
    severidad TEXT NOT NULL CHECK (severidad IN ('normal', 'sospechoso', 'critico')),
    efecto TEXT,
    estado TEXT NOT NULL CHECK (estado IN
        ('pendiente', 'ejecutando', 'ejecutada', 'fallida', 'incierta', 'rechazada', 'caducada')),
    creada TEXT NOT NULL,
    caduca TEXT NOT NULL,
    decidida_por TEXT,
    decidida TEXT,
    resultado TEXT
);
CREATE INDEX IF NOT EXISTS idx_solicitudes_estado ON solicitudes(estado);
"""


class TransicionInvalida(ValueError):
    pass


def ahora_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t: datetime) -> str:
    """ISO UTC de formato fijo, comparable como texto."""
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def hash_argv(argv: list[str]) -> str:
    return hashlib.sha256(json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class Solicitudes:
    """Acceso a la tabla `solicitudes`. Cada hilo abre su propia conexión."""

    def __init__(
        self,
        ruta: str,
        reloj: Callable[[], datetime] = ahora_utc,
        caducidad: timedelta = CADUCIDAD_POR_DEFECTO,
    ):
        self.ruta = ruta
        self._reloj = reloj
        self._caducidad = caducidad
        self._local = threading.local()
        if ruta != ":memory:":
            crear_privado(ruta)
        with self._tx() as con:
            for sentencia in ESQUEMA_SOLICITUDES.split(";"):
                if sentencia.strip():
                    con.execute(sentencia)

    def _con(self) -> sqlite3.Connection:
        con = getattr(self._local, "con", None)
        if con is None:
            con = sqlite3.connect(self.ruta, timeout=TIMEOUT_SQLITE, isolation_level=None)
            con.row_factory = sqlite3.Row
            self._local.con = con
        return con

    @contextmanager
    def _tx(self):
        con = self._con()
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
        except BaseException:
            con.execute("ROLLBACK")
            raise
        con.execute("COMMIT")

    def cerrar(self) -> None:
        """Cierra la conexión del hilo actual."""
        con = getattr(self._local, "con", None)
        if con is not None:
            con.close()
            self._local.con = None

    def crear(
        self,
        tipo: str,
        solicitante_uid: int,
        solicitante_nombre: str,
        severidad: str,
        argv: list[str] | None = None,
        efecto: dict | None = None,
    ) -> int:
        if tipo not in TIPOS:
            raise ValueError(f"tipo inválido: {tipo}")
        if severidad not in SEVERIDADES:
            raise ValueError(f"severidad inválida: {severidad}")
        ahora = self._reloj()
        with self._tx() as con:
            cur = con.execute(
                "INSERT INTO solicitudes (tipo, solicitante_uid, solicitante_nombre, argv, hash_argv, severidad,"
                " efecto, estado, creada, caduca) VALUES (?, ?, ?, ?, ?, ?, ?, 'pendiente', ?, ?)",
                (
                    tipo, solicitante_uid, solicitante_nombre,
                    json.dumps(argv, ensure_ascii=False) if argv is not None else None,
                    hash_argv(argv) if argv is not None else None,
                    severidad,
                    json.dumps(efecto, sort_keys=True) if efecto is not None else None,
                    _iso(ahora), _iso(ahora + self._caducidad),
                ),
            )
            return cur.lastrowid

    @staticmethod
    def _a_dict(fila: sqlite3.Row) -> dict:
        d = dict(fila)
        for campo in ("argv", "efecto"):
            if d[campo] is not None:
                d[campo] = json.loads(d[campo])
        return d

    def obtener(self, id_: int) -> dict | None:
        fila = self._con().execute("SELECT * FROM solicitudes WHERE id = ?", (id_,)).fetchone()
        return self._a_dict(fila) if fila else None

    def listar(self, estado: str | None = None) -> list[dict]:
        if estado is None:
            filas = self._con().execute("SELECT * FROM solicitudes ORDER BY id").fetchall()
        else:
            filas = self._con().execute("SELECT * FROM solicitudes WHERE estado = ? ORDER BY id", (estado,)).fetchall()
        return [self._a_dict(f) for f in filas]

    def argv_integro(self, id_: int) -> bool:
        """Recalcula el sha256 del argv guardado y lo compara con el hash almacenado."""
        s = self.obtener(id_)
        return bool(s) and s["argv"] is not None and hash_argv(s["argv"]) == s["hash_argv"]

    def transicionar(
        self,
        id_: int,
        desde: str,
        a: str,
        por: str | None = None,
        resultado: str | None = None,
    ) -> bool:
        """Cambia de estado de forma atómica (UPDATE condicionado al estado actual).

        Devuelve False si la solicitud ya no estaba en `desde` (otro hilo o proceso llegó antes) o,
        para pendiente -> ejecutando, si ya caducó. Lanza TransicionInvalida si desde -> a no existe.
        """
        if desde not in TRANSICIONES or a not in TRANSICIONES[desde]:
            raise TransicionInvalida(f"transición no válida: {desde} -> {a}")
        ahora = _iso(self._reloj())
        sql = (
            "UPDATE solicitudes SET estado = ?, decidida_por = COALESCE(?, decidida_por), "
            "decidida = ?, resultado = COALESCE(?, resultado) WHERE id = ? AND estado = ?"
        )
        params: list = [a, por, ahora, resultado, id_, desde]
        if desde == "pendiente" and a == "ejecutando":
            sql += " AND caduca > ?"
            params.append(ahora)
        with self._tx() as con:
            return con.execute(sql, params).rowcount == 1

    def pasar_a_ejecutando(self, id_: int, por: str) -> bool:
        """Un solo uso: solo un llamante obtiene True para una solicitud pendiente y vigente."""
        return self.transicionar(id_, "pendiente", "ejecutando", por=por)

    def caducar_vencidas(self) -> list[int]:
        """Pasa a caducada las pendientes cuyo plazo venció. Devuelve sus ids."""
        ahora = _iso(self._reloj())
        with self._tx() as con:
            ids = [f[0] for f in con.execute(
                "SELECT id FROM solicitudes WHERE estado = 'pendiente' AND caduca <= ?", (ahora,))]
            for i in ids:
                con.execute(
                    "UPDATE solicitudes SET estado = 'caducada', decidida = ? WHERE id = ? AND estado = 'pendiente'",
                    (ahora, i))
        return ids

    def marcar_inciertas(self, plazo: timedelta = PLAZO_INCIERTA_POR_DEFECTO) -> list[int]:
        """Pasa a incierta las ejecutando con más de `plazo` desde que se marcaron. Devuelve sus ids.

        Función explícita: solo la llamará `pendientes`; abrir/show/init-baseline nunca.
        """
        limite = _iso(self._reloj() - plazo)
        with self._tx() as con:
            ids = [f[0] for f in con.execute(
                "SELECT id FROM solicitudes WHERE estado = 'ejecutando' AND decidida <= ?", (limite,))]
            for i in ids:
                con.execute(
                    "UPDATE solicitudes SET estado = 'incierta' WHERE id = ? AND estado = 'ejecutando'", (i,))
        return ids
