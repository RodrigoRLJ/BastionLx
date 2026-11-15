"""Limite de frecuencia de INTENTO-NO-AUTORIZADO en el log de auditoria (bloque 4b).

Por clave (el uid del que lo intenta), como mucho una entrada en el log cada INTERVALO; los repetidos
dentro del intervalo van solo a syslog con un contador. Tabla pequena `intentos` en la base de datos; la
base no se crea aqui (si no existe o no se puede abrir, p. ej. sin root, no se limita nada). Nunca lanza.
"""
import os
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from bastionlx.bastionado.solicitudes import TIMEOUT_SQLITE, _iso, ahora_utc

INTERVALO = timedelta(minutes=5)

ESQUEMA = """CREATE TABLE IF NOT EXISTS intentos (
    clave INTEGER PRIMARY KEY,
    ultimo TEXT NOT NULL,
    suprimidos INTEGER NOT NULL DEFAULT 0
)"""


class LimiteIntentos:
    def __init__(self, ruta: str, intervalo: timedelta = INTERVALO, reloj: Callable[[], datetime] = ahora_utc):
        self.ruta, self.intervalo, self.reloj = ruta, intervalo, reloj

    def comprobar(self, clave: int) -> tuple[bool, int]:
        """(al_log, suprimidos). al_log=True: escribir en el log; `suprimidos` son los repetidos que se
        callaron desde la ultima entrada. al_log=False: solo syslog; `suprimidos` incluye este.
        Ante cualquier error, (True, 0): mejor una entrada de mas que perder un intento."""
        try:
            return self._comprobar(int(clave))
        except Exception:
            return True, 0

    def _comprobar(self, clave: int) -> tuple[bool, int]:
        uri = Path(os.path.abspath(self.ruta)).as_uri() + "?mode=rw"  # no crea la base
        con = sqlite3.connect(uri, uri=True, timeout=TIMEOUT_SQLITE, isolation_level=None)
        try:
            con.execute(ESQUEMA)
            ahora = self.reloj()
            con.execute("BEGIN IMMEDIATE")
            try:
                fila = con.execute("SELECT ultimo, suprimidos FROM intentos WHERE clave = ?", (clave,)).fetchone()
                if fila is not None and fila[0] > _iso(ahora - self.intervalo):
                    con.execute("UPDATE intentos SET suprimidos = suprimidos + 1 WHERE clave = ?", (clave,))
                    resultado = (False, fila[1] + 1)
                else:
                    con.execute("INSERT INTO intentos (clave, ultimo, suprimidos) VALUES (?, ?, 0)"
                                " ON CONFLICT(clave) DO UPDATE SET ultimo = excluded.ultimo, suprimidos = 0",
                                (clave, _iso(ahora)))
                    resultado = (True, fila[1] if fila is not None else 0)
            except BaseException:
                con.execute("ROLLBACK")
                raise
            con.execute("COMMIT")
            return resultado
        finally:
            con.close()
