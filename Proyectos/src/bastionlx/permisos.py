"""Creación de ficheros privados sin depender del umask."""
import os


def crear_privado(ruta: str) -> None:
    """Crea el fichero con modo 0600 si no existe; si existe, no lo toca."""
    fd = os.open(ruta, os.O_RDWR | os.O_CREAT, 0o600)
    os.close(fd)
