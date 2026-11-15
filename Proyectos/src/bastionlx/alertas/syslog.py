"""Notificador por syslog (SysLogHandler)."""
import logging
import logging.handlers

from bastionlx.alertas.base import Notificador

DIRECCION_POR_DEFECTO = "/dev/log"
NIVELES = {"critico": logging.CRITICAL, "sospechoso": logging.WARNING}  # crit / warning


def crear_logger(direccion: str | tuple = DIRECCION_POR_DEFECTO, handler: logging.Handler | None = None) -> logging.Logger:
    """Logger privado (fuera del registro global) para no duplicar handlers entre instancias."""
    if handler is None:
        handler = logging.handlers.SysLogHandler(address=direccion, facility=logging.handlers.SysLogHandler.LOG_AUTH)
    logger = logging.Logger("bastionlx")
    logger.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("bastionlx: %(message)s"))
    logger.addHandler(handler)
    return logger


class NotificadorSyslog(Notificador):
    def __init__(self, direccion: str | tuple = DIRECCION_POR_DEFECTO, handler: logging.Handler | None = None):
        self._logger = crear_logger(direccion, handler)

    def enviar(self, hallazgo: dict) -> None:
        nivel = NIVELES.get(hallazgo["severidad"], logging.INFO)
        self._logger.log(
            nivel,
            "severidad=%s regla=%s huella=%s detalle=%s",
            hallazgo["severidad"], hallazgo["regla"], hallazgo["huella"],
            " ".join(str(hallazgo["detalle"]).split()),  # una sola linea
        )

    def anclar(self, hash_ultimo: str) -> None:
        """Ancla externa: publica el hash de la ultima entrada del log de auditoria."""
        self._logger.info("auditoria ancla hash=%s", hash_ultimo)
