"""Hilo de trabajo unico (Fase 5, bloque 5.2) SIN Tkinter.

Las llamadas al nucleo se serializan (una a la vez: cada comando renueva la sesion) en un hilo propio. Los
resultados vuelven por una cola que el hilo de Tk vacia con recoger() (desde after()). Una excepcion en la tarea
llega como Fallo(), sin datos: nunca se propaga ni se muestra (podria arrastrar secretos).
"""

import queue
import threading
from collections.abc import Callable


class Fallo:
    """Resultado de una tarea que lanzo una excepcion inesperada."""

    def __repr__(self) -> str:
        return "Fallo()"


class Trabajador:
    def __init__(self):
        self._tareas: queue.Queue = queue.Queue()
        self._resultados: queue.Queue = queue.Queue()
        self._hilo: threading.Thread | None = None

    def enviar(self, tarea: Callable[[], object], al_terminar: Callable[[object], None]) -> None:
        if self._hilo is None:
            self._hilo = threading.Thread(target=self._bucle, name="bastionlx-gui-trabajo", daemon=True)
            self._hilo.start()
        self._tareas.put((tarea, al_terminar))

    def _bucle(self) -> None:
        while True:
            tarea, al_terminar = self._tareas.get()
            try:
                resultado = tarea()
            except Exception:
                resultado = Fallo()
            self._resultados.put((al_terminar, resultado))

    def recoger(self) -> int:
        """Entrega los resultados pendientes a sus callbacks (en el hilo que llama). Devuelve cuantos."""
        n = 0
        while True:
            try:
                al_terminar, resultado = self._resultados.get_nowait()
            except queue.Empty:
                return n
            n += 1
            al_terminar(resultado)
