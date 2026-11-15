"""Solicitudes de operaciones sensibles: modelo, estados y transiciones (plan Fase 3, 2.4).

Estados: pendiente -> ejecutando -> ejecutada | fallida | incierta; ademas rechazada. Una pendiente con mas
de ANTIGUEDAD_MAXIMA (7 dias) no se puede aprobar (caduca > ahora). Ademas, rechazar_vencidas la pasa a
rechazada (decidida_por "sistema"); nadie la llama desde fuera: se dispara sola al principio de obtener y
listar, es decir, en el primer acceso tras vencer el plazo (no en el segundo exacto en que vence).
SQLite con una conexion por hilo, timeout y BEGIN IMMEDIATE. Este modulo no importa baseline.store
(es store.abrir quien importa el esquema de aqui) y abrir nunca cambia estados.
"""
import hashlib
import json
import sqlite3
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Callable

from bastionlx.permisos import crear_privado

ESTADOS = ("pendiente", "ejecutando", "ejecutada", "fallida", "incierta", "rechazada")
TIPOS = ("operacion", "proceso")
SEVERIDADES = ("normal", "sospechoso", "critico")

TRANSICIONES: dict[str, frozenset[str]] = {
    "pendiente": frozenset({"ejecutando", "rechazada"}),
    "ejecutando": frozenset({"ejecutada", "fallida", "incierta"}),
    "incierta": frozenset({"ejecutada", "fallida"}),  # la resuelve el admin (resolver)
    "ejecutada": frozenset(),
    "fallida": frozenset(),
    "rechazada": frozenset(),
}

ANTIGUEDAD_MAXIMA = timedelta(days=7)  # plazo de una pendiente (columna caduca) y de la ingesta del buzon
VENTANA_EFECTO = timedelta(days=7)  # un efecto esperado (bloque 5) sin observar en scan caduca pasado este plazo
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
        ('pendiente', 'ejecutando', 'ejecutada', 'fallida', 'incierta', 'rechazada')),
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


def _plazo_texto(plazo: timedelta) -> str:
    """'7 dias', '5 minutos', '1 hora'...: el texto del plazo configurado."""
    segundos = int(plazo.total_seconds())
    for unidad, singular, plural in ((86400, "dia", "dias"), (3600, "hora", "horas"), (60, "minuto", "minutos")):
        if segundos >= unidad and segundos % unidad == 0:
            n = segundos // unidad
            return f"{n} {singular if n == 1 else plural}"
    return f"{segundos} segundo{'' if segundos == 1 else 's'}"


class Solicitudes:
    """Acceso a la tabla `solicitudes`. Cada hilo abre su propia conexion."""

    def __init__(
        self,
        ruta: str,
        reloj: Callable[[], datetime] = ahora_utc,
        antiguedad_maxima: timedelta = ANTIGUEDAD_MAXIMA,
        al_rechazar_auto: Callable[[dict], None] | None = None,
        ventana_efecto: timedelta = VENTANA_EFECTO,
    ):
        """`al_rechazar_auto(solicitud)` se llama por cada pendiente que rechazar_vencidas rechaza (auditoria)."""
        self.ruta = ruta
        self._reloj = reloj
        self._antiguedad_maxima = antiguedad_maxima
        self._ventana_efecto = ventana_efecto
        self._al_rechazar_auto = al_rechazar_auto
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
        """Cierra la conexion del hilo actual."""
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
            raise ValueError(f"tipo invalido: {tipo}")
        if severidad not in SEVERIDADES:
            raise ValueError(f"severidad invalida: {severidad}")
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
                    _iso(ahora), _iso(ahora + self._antiguedad_maxima),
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

    def rechazar_vencidas(self) -> list[dict]:
        """Pasa a rechazada (por "sistema") las pendientes de tipo operacion con caduca <= ahora y devuelve las
        afectadas ya actualizadas. Uso interno: la disparan obtener y listar; ningun otro modulo la llama.
        Las de tipo proceso (cuarentena) NO se rechazan solas: el proceso seguiria suspendido para siempre sin
        que nadie lo liberara; solo las decide el admin (liberar o terminar).

        Un solo UPDATE condicionado a estado = 'pendiente': si otro hilo o proceso la aprobo o rechazo antes,
        no se toca. Cada solicitud se rechaza una sola vez, luego el callback no se repite.
        """
        ahora = _iso(self._reloj())
        with self._tx() as con:
            ids = [f[0] for f in con.execute(
                "UPDATE solicitudes SET estado = 'rechazada', decidida_por = 'sistema', decidida = ?, resultado = ?"
                " WHERE estado = 'pendiente' AND tipo = 'operacion' AND caduca <= ? RETURNING id",
                (ahora, f"rechazada automaticamente: mas de {_plazo_texto(self._antiguedad_maxima)} pendiente", ahora),
            )]
        if not ids:
            return []
        filas = self._con().execute(
            f"SELECT * FROM solicitudes WHERE id IN ({','.join('?' * len(ids))}) ORDER BY id", ids).fetchall()
        rechazadas = [self._a_dict(f) for f in filas]
        if self._al_rechazar_auto is not None:
            for s in rechazadas:
                try:
                    self._al_rechazar_auto(s)
                except Exception as e:  # la auditoria no interrumpe el acceso
                    print(f"Aviso: fallo al auditar el rechazo automatico de #{s['id']}: {e}", file=sys.stderr)
        return rechazadas

    _rechazar_vencidas = rechazar_vencidas  # alias interno

    def obtener(self, id_: int) -> dict | None:
        self.rechazar_vencidas()
        fila = self._con().execute("SELECT * FROM solicitudes WHERE id = ?", (id_,)).fetchone()
        return self._a_dict(fila) if fila else None

    def listar(self, estado: str | None = None) -> list[dict]:
        self.rechazar_vencidas()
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
        """Cambia de estado de forma atomica (UPDATE condicionado al estado actual).

        Devuelve False si la solicitud ya no estaba en `desde` (otro hilo o proceso llego antes) o,
        para pendiente -> ejecutando de una operacion, si ya vencio su plazo (caduca <= ahora); las de tipo
        proceso no caducan. Lanza TransicionInvalida si desde -> a no existe.
        """
        if desde not in TRANSICIONES or a not in TRANSICIONES[desde]:
            raise TransicionInvalida(f"transicion no valida: {desde} -> {a}")
        ahora = _iso(self._reloj())
        sql = (
            "UPDATE solicitudes SET estado = ?, decidida_por = COALESCE(?, decidida_por), "
            "decidida = ?, resultado = COALESCE(?, resultado) WHERE id = ? AND estado = ?"
        )
        params: list = [a, por, ahora, resultado, id_, desde]
        if desde == "pendiente" and a == "ejecutando":
            sql += " AND (caduca > ? OR tipo = 'proceso')"
            params.append(ahora)
        with self._tx() as con:
            return con.execute(sql, params).rowcount == 1

    def actualizar_severidad(self, id_: int, severidad: str) -> bool:
        """Solo de una pendiente (al recalcularla al aprobar). Devuelve False si ya no estaba pendiente."""
        if severidad not in SEVERIDADES:
            raise ValueError(f"severidad invalida: {severidad}")
        with self._tx() as con:
            return con.execute("UPDATE solicitudes SET severidad = ? WHERE id = ? AND estado = 'pendiente'",
                               (severidad, id_)).rowcount == 1

    def pasar_a_ejecutando(self, id_: int, por: str) -> bool:
        """Un solo uso: solo un llamante obtiene True para una solicitud pendiente y vigente."""
        return self.transicionar(id_, "pendiente", "ejecutando", por=por)

    def marcar_inciertas(self, plazo: timedelta = PLAZO_INCIERTA_POR_DEFECTO) -> list[int]:
        """Pasa a incierta las ejecutando con mas de `plazo` desde que se marcaron. Devuelve sus ids.

        Funcion explicita: solo la llama `revisar` (bastionado.ejecutor); abrir/show/init-baseline nunca.
        """
        limite = _iso(self._reloj() - plazo)
        with self._tx() as con:
            ids = [f[0] for f in con.execute(
                "SELECT id FROM solicitudes WHERE estado = 'ejecutando' AND decidida <= ?", (limite,))]
            for i in ids:
                con.execute(
                    "UPDATE solicitudes SET estado = 'incierta' WHERE id = ? AND estado = 'ejecutando'", (i,))
        return ids

    # --- efectos esperados (bloque 5): columna `efecto`, JSON; un solo uso y con ventana ----------

    def guardar_efecto(self, id_: int, efecto: dict, ahora: datetime | None = None) -> bool:
        """Guarda el efecto esperado de una solicitud YA ejecutada (vigente desde `ahora`, sin consumir).
        Devuelve False si no existe o no esta en estado ejecutada (fallida, rechazada, incierta: no se guarda)."""
        datos = {**efecto, "guardado": _iso(ahora or self._reloj()), "consumido": None}
        with self._tx() as con:
            return con.execute(
                "UPDATE solicitudes SET efecto = ? WHERE id = ? AND estado = 'ejecutada'",
                (json.dumps(datos, sort_keys=True), id_),
            ).rowcount == 1

    def efectos_vigentes(self, ahora: datetime | None = None) -> list[dict]:
        """Efectos sin consumir guardados hace menos de la ventana, por id: el efecto con su `id` de solicitud."""
        limite = _iso((ahora or self._reloj()) - self._ventana_efecto)
        filas = self._con().execute(
            "SELECT id, efecto FROM solicitudes WHERE estado = 'ejecutada' AND efecto IS NOT NULL ORDER BY id"
        ).fetchall()
        vigentes = []
        for f in filas:
            try:
                e = json.loads(f["efecto"])
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("guardado") and e.get("consumido") is None and e["guardado"] > limite:
                vigentes.append({**e, "id": f["id"]})
        return vigentes

    def consumir_efecto(self, id_: int, ahora: datetime | None = None) -> bool:
        """Marca el efecto como usado (un solo uso). False si no hay efecto guardado o ya estaba consumido."""
        with self._tx() as con:  # BEGIN IMMEDIATE: leer y escribir sin que otro proceso lo consuma entre medias
            fila = con.execute("SELECT efecto FROM solicitudes WHERE id = ?", (id_,)).fetchone()
            try:
                e = json.loads(fila["efecto"]) if fila and fila["efecto"] else None
            except ValueError:
                e = None
            if not isinstance(e, dict) or not e.get("guardado") or e.get("consumido") is not None:
                return False
            e["consumido"] = _iso(ahora or self._reloj())
            con.execute("UPDATE solicitudes SET efecto = ? WHERE id = ?", (json.dumps(e, sort_keys=True), id_))
            return True
