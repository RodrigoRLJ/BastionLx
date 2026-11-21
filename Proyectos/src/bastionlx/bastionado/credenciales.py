"""Ficheros de credenciales de los admins (plan Fase 4, 2.10).

Un fichero por admin: DIRECTORIO/USUARIO.cred, JSON con version (1), clave ("scrypt$..."), secreto (base32
TOTP), alta (cadena ISO o epoch, la pasa el llamador: aqui nunca se lee el reloj) y debe_cambiar (bool).

Seguridad: el directorio debe ser real (no enlace), 0700 y del uid esperado (0 en produccion; los tests usan
el uid real). El fichero se abre con O_NOFOLLOW y se comprueba con fstat sobre el descriptor ya abierto:
regular, dueno, modo exactamente 0600, un solo enlace y tamano acotado. Se escribe en un temporal del mismo
directorio (O_EXCL, 0600 con fchmod explicito, fsync) y se publica de forma atomica. Todo se hace relativo
al descriptor del directorio ya comprobado.

Todos los fallos son ErrorCredenciales con un mensaje FIJO: nunca contienen rutas con datos ni contenido
del fichero. Un usuario sin fichero lleva no_existe=True para que el llamador lo trate igual que un fichero
invalido. Decisiones: hay borrar() (para tests y para el bloque 4.4); no hay listar_usuarios (no hace falta).
"""

import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field

from bastionlx.bastionado import clave as modulo_clave
from bastionlx.bastionado import totp
from bastionlx.bastionado.catalogo import RE_NOMBRE

VERSION = 1
SUFIJO = ".cred"
TAM_MAX = 4096
MODO_FICHERO = 0o600
MODO_DIRECTORIO = 0o700
_CAMPOS = frozenset({"version", "clave", "secreto", "alta", "debe_cambiar"})
_RE_ALTA = re.compile(r"[0-9A-Za-z:+.,\- ]{1,64}")


class ErrorCredenciales(Exception):
    """Fallo con las credenciales. Mensaje fijo, sin datos. no_existe=True si simplemente no hay fichero."""

    def __init__(self, mensaje: str, no_existe: bool = False):
        super().__init__(mensaje)
        self.no_existe = no_existe


@dataclass(frozen=True)
class Credencial:
    clave: str = field(repr=False)
    secreto: str = field(repr=False)
    alta: str | int | float
    debe_cambiar: bool = False

    def __str__(self) -> str:
        return f"Credencial(alta={self.alta!r}, debe_cambiar={self.debe_cambiar!r})"


def validar_usuario(usuario) -> str:
    """Devuelve el usuario si cumple la expresion de nombres del catalogo; si no, ErrorCredenciales."""
    if not isinstance(usuario, str) or RE_NOMBRE.fullmatch(usuario) is None:
        raise ErrorCredenciales("nombre de usuario invalido")
    return usuario


def _credencial_desde(datos) -> Credencial:
    """Valida el diccionario (version, tipos, formato de clave y secreto) sin calcular scrypt."""
    if not isinstance(datos, dict) or set(datos) != _CAMPOS:
        raise ValueError
    v = datos["version"]
    if type(v) is not int or v != VERSION:
        raise ValueError
    if modulo_clave._parsear(datos["clave"]) is None:
        raise ValueError
    totp._decodificar(datos["secreto"])  # ErrorTotp es ValueError
    alta = datos["alta"]
    if isinstance(alta, str):
        if _RE_ALTA.fullmatch(alta) is None:
            raise ValueError
    elif type(alta) not in (int, float) or alta != alta or alta in (float("inf"), float("-inf")):
        raise ValueError
    if type(datos["debe_cambiar"]) is not bool:
        raise ValueError
    return Credencial(datos["clave"], datos["secreto"], alta, datos["debe_cambiar"])


def _abrir_directorio(directorio, uid_esperado: int, mensaje: str) -> int:
    """Descriptor del directorio, tras comprobar que es real, 0700 y del uid esperado."""
    try:
        fd = os.open(os.fspath(directorio), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, TypeError, ValueError):
        raise ErrorCredenciales(mensaje) from None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != uid_esperado
                or stat.S_IMODE(st.st_mode) != MODO_DIRECTORIO):
            raise ErrorCredenciales(mensaje)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _escribir_todo(fd: int, datos: bytes) -> None:
    vista = memoryview(datos)
    while vista:
        n = os.write(fd, vista)
        vista = vista[n:]


def guardar(directorio, usuario, credencial, uid_esperado: int = 0, reemplazar: bool = False) -> None:
    """Escribe USUARIO.cred de forma atomica. Con reemplazar=False falla (sin tocarlo) si ya existe."""
    mensaje = "no se pudo guardar la credencial"
    validar_usuario(usuario)
    try:
        if not isinstance(credencial, Credencial):
            raise ValueError
        datos = {"version": VERSION, "clave": credencial.clave, "secreto": credencial.secreto,
                 "alta": credencial.alta, "debe_cambiar": credencial.debe_cambiar}
        _credencial_desde(datos)
        contenido = json.dumps(datos, sort_keys=True).encode("ascii")
    except (ValueError, TypeError):
        raise ErrorCredenciales(mensaje) from None
    destino = usuario + SUFIJO
    temporal = f".{usuario}.{secrets.token_hex(8)}.tmp"
    dfd = _abrir_directorio(directorio, uid_esperado, mensaje)
    try:
        fd = None
        try:
            fd = os.open(temporal, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, MODO_FICHERO, dir_fd=dfd)
            os.fchmod(fd, MODO_FICHERO)
            _escribir_todo(fd, contenido)
            os.fsync(fd)
            os.close(fd)
            fd = None
            if reemplazar:
                os.replace(temporal, destino, src_dir_fd=dfd, dst_dir_fd=dfd)
            else:
                # link falla con EEXIST si el destino existe (aunque sea un enlace): publica sin pisar nada
                os.link(temporal, destino, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
                os.unlink(temporal, dir_fd=dfd)
            os.fsync(dfd)
        except OSError:
            raise ErrorCredenciales(mensaje) from None
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(temporal, dir_fd=dfd)  # ya no existe si se publico con rename
            except OSError:
                pass
    finally:
        os.close(dfd)


def leer(directorio, usuario, uid_esperado: int = 0) -> Credencial:
    """Lee y valida USUARIO.cred. Cualquier problema: ErrorCredenciales de mensaje fijo."""
    mensaje = "credencial no disponible"
    validar_usuario(usuario)
    dfd = _abrir_directorio(directorio, uid_esperado, mensaje)
    try:
        try:
            fd = os.open(usuario + SUFIJO, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except FileNotFoundError:
            raise ErrorCredenciales(mensaje, no_existe=True) from None
        except OSError:
            raise ErrorCredenciales(mensaje) from None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid_esperado
                    or stat.S_IMODE(st.st_mode) != MODO_FICHERO or st.st_nlink != 1
                    or st.st_size > TAM_MAX):
                raise ErrorCredenciales(mensaje)
            crudo = os.read(fd, TAM_MAX + 1)
            if len(crudo) > TAM_MAX:
                raise ErrorCredenciales(mensaje)
            return _credencial_desde(json.loads(crudo.decode("utf-8")))
        except ErrorCredenciales:
            raise
        except Exception:  # OSError, JSON corrupto, tipos, RecursionError...
            raise ErrorCredenciales(mensaje) from None
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def existe(directorio, usuario) -> bool:
    """True si hay algo llamado USUARIO.cred (aunque sea invalido o un enlace). Error raro: ErrorCredenciales."""
    validar_usuario(usuario)
    try:
        os.lstat(os.path.join(os.fspath(directorio), usuario + SUFIJO))
    except FileNotFoundError:
        return False
    except (OSError, TypeError, ValueError):
        raise ErrorCredenciales("credencial no disponible") from None
    return True


def borrar(directorio, usuario, uid_esperado: int = 0) -> bool:
    """Borra USUARIO.cred (directorio comprobado como en guardar). False si no existia."""
    mensaje = "no se pudo borrar la credencial"
    validar_usuario(usuario)
    dfd = _abrir_directorio(directorio, uid_esperado, mensaje)
    try:
        os.unlink(usuario + SUFIJO, dir_fd=dfd)
        os.fsync(dfd)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        raise ErrorCredenciales(mensaje) from None
    finally:
        os.close(dfd)


def listar(directorio, uid_esperado: int = 0) -> list[str]:
    """Usuarios con fichero USUARIO.cred (solo nombres validos; ordenados). Directorio comprobado como en leer."""
    mensaje = "credencial no disponible"
    dfd = _abrir_directorio(directorio, uid_esperado, mensaje)
    try:
        try:
            nombres = os.listdir(dfd)
        except OSError:
            raise ErrorCredenciales(mensaje) from None
    finally:
        os.close(dfd)
    return sorted(n[:-len(SUFIJO)] for n in nombres
                  if n.endswith(SUFIJO) and RE_NOMBRE.fullmatch(n[:-len(SUFIJO)]) is not None)


def asegurar_directorio(directorio, uid_esperado: int = 0) -> bool:
    """Crea el directorio con modo 0700 si no existe y uid_esperado es 0 (produccion: lo crea root, asi que su
    dueno es root; el padre debe existir). Con otro uid_esperado (tests) no crea nada. Devuelve si lo creo.
    Despues el uso normal (_abrir_directorio) vuelve a comprobar dueno y modo."""
    if uid_esperado != 0:
        return False
    try:
        os.mkdir(os.fspath(directorio), MODO_DIRECTORIO)
        os.chmod(os.fspath(directorio), MODO_DIRECTORIO)  # el umask no debe recortarlo
    except FileExistsError:
        return False
    except (OSError, TypeError, ValueError):
        raise ErrorCredenciales("no se pudo crear el directorio de credenciales") from None
    return True
