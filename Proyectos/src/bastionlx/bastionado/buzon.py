"""Buzon de solicitudes (plan Fase 3, 2.2): `solicitar`, `estado` y la ingesta segura de `pendientes`.

Un empleado sin privilegios deja un JSON en el buzon (directorio root 1733). El solicitante es el dueno
del inodo, nunca un campo del JSON. Root ingiere los ficheros con `pendientes`: nunca se fia del contenido
ni del tipo de fichero, y todo lo que escribio el solicitante se sanea antes de mostrarlo o guardarlo.
Las rutas salen de `bastionlx.rutas` (se leen en el momento de uso para poder sustituirlas en los tests).
"""
import errno
import json
import os
import pwd
import re
import secrets
import sqlite3
import shlex
import stat
import unicodedata
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable

from bastionlx import rutas
from bastionlx.alertas.auditlog import LogAuditoria
from bastionlx.bastionado import catalogo
from bastionlx.bastionado.catalogo import Entorno, ErrorCatalogo
from bastionlx.bastionado.solicitudes import ANTIGUEDAD_MAXIMA, Solicitudes, _iso, ahora_utc, hash_argv

MAX_BYTES = 4096
MAX_FICHEROS = 200  # elementos procesados (ingeridos o descartados y borrados) por pasada
MAX_POR_UID = 20  # de ellos, como mucho estos por uid y pasada (reparto justo)
MAX_EXAMINADOS = 5000  # cota de trabajo por pasada, contando lo que no se puede borrar ni ingerir
TOPE_POR_UID = 5
MAX_MOSTRAR = 300
MAX_ARGV_TEXTO = 2 * MAX_BYTES  # el argv ya viene acotado por el catalogo y por los 4 KiB del JSON
MAX_COMENTARIO_LISTADO = 40
MOTIVO_NO_INGERIBLE = "no ingerible"
MAX_HISTORIAL_ESTADO = 20
UID_NOBODY = 65534
UID_DUENO = 0  # dueno esperado del buzon y de los padres (root); los tests lo sustituyen
MODO_BUZON = 0o1733  # modo exacto del buzon; los tests lo sustituyen para simular un dueno sin lectura
REGLA_DESCARTE = "BUZON-DESCARTE"
REGLA_RECIBIDA = "SOLICITUD-RECIBIDA"
REGLA_RECHAZADA_AUTO = "SOLICITUD-RECHAZADA-AUTO"
MOTIVO_ANTIGUA = f"demasiado antigua (mas de {ANTIGUEDAD_MAXIMA.days} dias)"
# Descartes que no son una anomalia: no generan alerta (solo aparecen en el resumen)
MOTIVOS_SIN_ALERTA = frozenset({MOTIVO_ANTIGUA, "duplicada"})


class ErrorBuzon(Exception):
    """Problema de configuracion o permisos del buzon; el mensaje es apto para el usuario."""


# --- saneado -------------------------------------------------------------------------------------

_RE_ESC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b.?", re.DOTALL)
_CATEGORIAS_PROHIBIDAS = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def _limpiar(texto: str) -> str:
    """Quita secuencias ESC/ANSI y caracteres de control, de formato (bidi, ancho cero) y separadores de linea."""
    texto = _RE_ESC.sub("", texto)
    return "".join(c for c in texto if unicodedata.category(c) not in _CATEGORIAS_PROHIBIDAS)


def sanear(texto, maximo: int = MAX_MOSTRAR) -> str:
    """Texto seguro para mostrar o enviar: sin control ni ESC/ANSI y con longitud limitada."""
    limpio = _limpiar(str(texto))
    return limpio if len(limpio) <= maximo else limpio[: maximo - 3] + "..."


def argv_completo(argv) -> str:
    """argv entero y saneado, sin recortar (ya lo acota el catalogo: comentario de 256 como mucho)."""
    return sanear(shlex.join(argv), MAX_ARGV_TEXTO) if argv is not None else "-"


def _recortar_centro(texto: str, maximo: int) -> str:
    if len(texto) <= maximo:
        return texto
    cabeza = (maximo - 3) // 2
    return texto[:cabeza] + "..." + texto[len(texto) - (maximo - 3 - cabeza):]


def argv_listado(argv) -> str:
    """argv para listados: solo se acorta el comentario (-c) y por el centro; nunca el final de la linea,
    asi que la shell y el nombre siempre se ven."""
    if argv is None:
        return "-"
    corto = list(argv)
    if corto and corto[0] == catalogo.USERADD and "-c" in corto[:-1]:
        i = corto.index("-c") + 1
        corto[i] = _recortar_centro(_limpiar(str(corto[i])), MAX_COMENTARIO_LISTADO)
    return argv_completo(corto)


MAX_CMDLINE = 200  # cmdline de un proceso en cuarentena: saneada y recortada


def texto_proceso(s: dict, con_cmdline: bool = False) -> str:
    """pid, nombre, exe, usuario y regla de una solicitud de tipo proceso (columna efecto), todo saneado."""
    d = (s.get("efecto") or {}).get("proceso") or {}
    texto = (f"pid={sanear(d.get('pid', '?'), 12)} nombre={sanear(d.get('nombre') or '-', 64)}"
             f" exe={sanear(d.get('exe') or '-', 200)} usuario={sanear(d.get('usuario') or '-', 64)}"
             f" regla={sanear(d.get('regla') or '-', 40)}")
    if con_cmdline:
        texto += f" cmdline={sanear(d.get('cmdline') or '-', MAX_CMDLINE)}"
    return texto


def _columnas(s: dict) -> str:
    """operacion, objetivo y grupos en columnas separadas (del argv guardado)."""
    r = catalogo.resumen(s["argv"])
    grupos = ",".join(r["grupos"]) or "-"
    return f"{r['operacion']}  {sanear(r['objetivo'], 64)}  grupos={sanear(grupos, MAX_ARGV_TEXTO)}"


def linea_listado(s: dict) -> str:
    if s["tipo"] == "proceso":  # cuarentena: sin argv, el detalle esta en la columna efecto
        return f"#{s['id']}  {sanear(s['solicitante_nombre'], 32)}  [{s['severidad']}]  proceso  {texto_proceso(s)}"
    return (f"#{s['id']}  {sanear(s['solicitante_nombre'], 32)}  [{s['severidad']}]  {_columnas(s)}"
            f"  {argv_listado(s['argv'])}")


def describir(argv, severidad: str) -> str:
    """Texto de auditoria y alertas: operacion, objetivo, grupos, severidad y argv completo."""
    r = catalogo.resumen(argv)
    grupos = ",".join(r["grupos"]) or "-"
    return (f"operacion={r['operacion']} objetivo={sanear(r['objetivo'], 64)} grupos={sanear(grupos, MAX_ARGV_TEXTO)}"
            f" severidad={severidad} argv={argv_completo(argv)}")


def hallazgo_solicitud(regla: str, severidad: str, s: dict, huella: str, texto: str) -> dict:
    """Hallazgo de auditoria sobre una solicitud; si tiene argv lleva el argv completo saneado y su hash."""
    h = {
        "severidad": severidad, "regla": regla, "huella": huella,
        "detalle": f"#{s['id']} de {sanear(s['solicitante_nombre'], 64)} (uid {s['solicitante_uid']}): {texto}",
    }
    if s.get("argv") is not None:
        h["detalle"] += f"; {describir(s['argv'], s['severidad'])}"
        h["argv"] = argv_completo(s["argv"])
        h["hash_argv"] = s.get("hash_argv") or hash_argv(s["argv"])
    return h


# --- directorios ---------------------------------------------------------------------------------

def _abrir_directorio(ruta: str, que: str, modo: int = os.O_RDONLY) -> int:
    """Abre el directorio sin seguir enlaces. `modo` es O_RDONLY (necesita permiso de lectura: root) u O_PATH
    (solo ruta: basta con poder atravesar los padres; sirve con fstat y como dir_fd de openat/unlinkat)."""
    try:
        fd = os.open(ruta, modo | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):  # con O_PATH, un enlace simbolico da ENOTDIR
            raise ErrorBuzon(f"{que} {ruta} debe ser un directorio, no un enlace simbolico ni otro tipo") from None
        raise ErrorBuzon(f"{que} {ruta} no es utilizable: {e.strerror}") from None
    return fd


def _validar_padres(ruta: str) -> None:
    """Ningun directorio padre debe poder ser modificado por otros (escribible por otros sin sticky,
    o con dueno no fiable): si no, podrian sustituir el buzon."""
    padre = os.path.dirname(os.path.realpath(ruta))
    fiables = {0, UID_DUENO}
    while True:
        try:
            st = os.stat(padre)
        except OSError as e:
            raise ErrorBuzon(f"no se pudo comprobar {padre}: {e.strerror}") from None
        if st.st_uid not in fiables:
            raise ErrorBuzon(f"el directorio {padre} (padre de {ruta}) no pertenece a root")
        escribible_por_otros = st.st_mode & stat.S_IWOTH and not st.st_mode & stat.S_ISVTX
        if escribible_por_otros:
            raise ErrorBuzon(f"el directorio {padre} (padre de {ruta}) es escribible por otros")
        if padre == os.path.dirname(padre):
            return
        padre = os.path.dirname(padre)


def _abrir_buzon(ruta: str | None = None, solo_ruta: bool = False) -> int:
    """Abre el buzon y exige: root, modo 1733 y padres no escribibles por otros. El buzon es 1733: los
    usuarios normales NO tienen lectura, asi que `solicitar` lo abre con O_PATH (`solo_ruta=True`); la
    ingesta de root lo abre con lectura para poder listarlo."""
    ruta = ruta or rutas.BUZON
    fd = _abrir_directorio(ruta, "el buzon", os.O_PATH if solo_ruta else os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if st.st_uid != UID_DUENO:
            raise ErrorBuzon(f"el buzon {ruta} debe pertenecer a root")
        if stat.S_IMODE(st.st_mode) != MODO_BUZON:
            raise ErrorBuzon(f"el buzon {ruta} debe tener modo {MODO_BUZON:o} (tiene {stat.S_IMODE(st.st_mode):04o})")
        _validar_padres(ruta)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _abrir_trabajo() -> int:
    """Directorio de trabajo de root (0700), lo crea si falta."""
    ruta = rutas.TRABAJO
    try:
        os.makedirs(ruta, mode=0o700, exist_ok=True)
    except OSError as e:
        raise ErrorBuzon(f"no se pudo crear el directorio de trabajo {ruta}: {e.strerror}") from None
    fd = _abrir_directorio(ruta, "el directorio de trabajo")
    st = os.fstat(fd)
    if st.st_uid != UID_DUENO or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise ErrorBuzon(f"el directorio de trabajo {ruta} debe ser de root y sin acceso para otros (0700)")
    return fd


class _Cuarentena:
    """Cuarentena (root 0700, la crea el despliegue, no el programa); se abre solo si hace falta. Si falta o
    no es segura, fd() devuelve None con un aviso: lo que no se pueda borrar se queda donde esta."""

    def __init__(self, avisos: list[str]):
        self._avisos, self._fd, self._abierta = avisos, None, False

    def fd(self) -> int | None:
        if not self._abierta:
            self._abierta = True
            ruta = rutas.CUARENTENA
            try:
                fd = _abrir_directorio(ruta, "la cuarentena")
            except ErrorBuzon as e:
                self._avisos.append(f"{e}: lo que no se pueda borrar se queda en su sitio")
                return None
            st = os.fstat(fd)
            if st.st_uid != UID_DUENO or stat.S_IMODE(st.st_mode) & 0o077:
                os.close(fd)
                self._avisos.append(f"la cuarentena {ruta} debe ser de root y 0700: no se usa")
                return None
            self._fd = fd
        return self._fd

    def cerrar(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


# --- solicitar (sin privilegios) -----------------------------------------------------------------

def solicitar(argv: list[str], entorno: Entorno) -> tuple[int, str]:
    """Valida el argv con el catalogo y deja el JSON en el buzon. Devuelve (codigo, mensaje)."""
    try:
        catalogo.validar(argv, entorno)
    except ErrorCatalogo as e:
        return 1, f"Solicitud rechazada: {e}"
    try:
        datos = json.dumps({"argv": argv}, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return 1, "Solicitud rechazada: los argumentos contienen caracteres no validos"
    if len(datos) > MAX_BYTES:
        return 1, f"Solicitud rechazada: ocupa {len(datos)} bytes (maximo {MAX_BYTES})"
    try:
        dfd = _abrir_buzon(solo_ruta=True)  # el buzon 1733 no es legible para usuarios normales
    except ErrorBuzon as e:
        return 1, f"Error: {e}"
    nombre = secrets.token_hex(16) + ".json"
    try:
        fd = os.open(nombre, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            ok = os.write(fd, datos) == len(datos)
        finally:
            os.close(fd)
        if not ok:
            raise OSError(errno.EIO, "escritura incompleta")
    except OSError as e:
        try:
            os.unlink(nombre, dir_fd=dfd)
        except OSError:
            pass
        return 1, f"Error: no se pudo dejar la solicitud en el buzon: {e.strerror}"
    finally:
        os.close(dfd)
    return 0, "Solicitud enviada. Consulta su estado con 'bastionlx estado'."


# --- estado publico ------------------------------------------------------------------------------

def registro_publico(sol: Solicitudes, uid: int) -> list[dict]:
    """Solo id, estado y fecha de las solicitudes del uid (las ultimas)."""
    propias = [s for s in sol.listar() if s["solicitante_uid"] == uid]
    return [{"id": s["id"], "estado": s["estado"], "fecha": s["decidida"] or s["creada"]}
            for s in propias[-MAX_HISTORIAL_ESTADO:]]


def escribir_estado(uid: int, solicitudes: list[dict], chown: Callable = os.chown) -> str:
    """Escribe ESTADO/<uid>.json (chown al uid, modo 0400) en un directorio root 755. `chown(ruta, uid, gid)`
    es inyectable. Se escribe a un temporal y se renombra: el lector nunca ve un fichero a medias."""
    directorio = rutas.ESTADO
    os.makedirs(directorio, mode=0o755, exist_ok=True)
    os.chmod(directorio, 0o755)
    registros = [{"id": int(s["id"]), "estado": str(s["estado"]), "fecha": str(s["fecha"])} for s in solicitudes]
    datos = json.dumps({"uid": uid, "solicitudes": registros}, ensure_ascii=False, indent=1).encode("utf-8")
    final = os.path.join(directorio, f"{int(uid)}.json")
    temporal = os.path.join(directorio, f".{int(uid)}.{secrets.token_hex(8)}.tmp")
    fd = os.open(temporal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(datos)
        chown(temporal, int(uid), -1)
        os.chmod(temporal, 0o400)
        os.replace(temporal, final)
    except BaseException:
        try:
            os.unlink(temporal)
        except OSError:
            pass
        raise
    return final


def mostrar_estado(uid: int) -> tuple[int, str]:
    """Lee ESTADO/<uid>.json del usuario y devuelve (codigo, texto)."""
    ruta = os.path.join(rutas.ESTADO, f"{int(uid)}.json")
    try:
        fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return 0, "No tienes solicitudes registradas."
    except OSError as e:
        return 1, f"Error: no se pudo leer {ruta}: {e.strerror}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return 1, f"Error: {ruta} no es un fichero regular"
        crudo = os.read(fd, 65536)
    finally:
        os.close(fd)
    try:
        solicitudes = json.loads(crudo.decode("utf-8"))["solicitudes"]
        lineas = [f"#{int(s['id'])}  {sanear(s['estado'], 20)}  {sanear(s['fecha'], 40)}" for s in solicitudes]
    except (ValueError, KeyError, TypeError):
        return 1, f"Error: {ruta} no tiene un formato valido"
    return 0, "\n".join(lineas) if lineas else "No tienes solicitudes registradas."


# --- ingesta (root) ------------------------------------------------------------------------------

@dataclass
class Contexto:
    """Dependencias de la ingesta; todas inyectables para los tests."""
    entorno: Entorno
    getpwuid: Callable = pwd.getpwuid
    reloj: Callable[[], datetime] = ahora_utc
    fstat: Callable = os.fstat
    lstat: Callable = lambda nombre, dir_fd: os.stat(nombre, dir_fd=dir_fd, follow_symlinks=False)
    chown: Callable = os.chown
    log: LogAuditoria | None = None


@dataclass
class Resultado:
    ingeridas: list[int] = field(default_factory=list)
    descartes: Counter = field(default_factory=Counter)  # motivo -> num.
    descartes_por_uid: dict = field(default_factory=dict)  # uid -> Counter de motivos con alerta
    hallazgos: list[dict] = field(default_factory=list)  # BUZON-DESCARTE agregados
    avisos: list[str] = field(default_factory=list)
    pendientes: list[dict] = field(default_factory=list)


class _Descarte(Exception):
    def __init__(self, motivo: str, uid: int | None = None, ya_quitado: bool = False):
        super().__init__(motivo)
        self.motivo, self.uid, self.ya_quitado = motivo, uid, ya_quitado


class _RelojFijable:
    """Reloj de Solicitudes: devuelve `fijo` mientras se crea una solicitud (min(ctime, ahora))."""

    def __init__(self, base: Callable[[], datetime]):
        self.base, self.fijo = base, None

    def __call__(self) -> datetime:
        return self.fijo if self.fijo is not None else self.base()


def contexto_real(grupo_admin: str, log: LogAuditoria | None = None) -> Contexto:
    return Contexto(entorno=catalogo.entorno_real(grupo_admin), log=log)


def _cuenta_humana(ctx: Contexto, uid: int) -> str:
    """Nombre del dueno si tiene cuenta humana en passwd; si no, _Descarte."""
    try:
        p = ctx.getpwuid(uid)
    except KeyError:
        raise _Descarte("dueno sin cuenta en passwd", uid) from None
    if uid < ctx.entorno.uid_min() or uid == UID_NOBODY:
        raise _Descarte("dueno no es cuenta humana (UID bajo)", uid)
    if p.pw_shell not in ctx.entorno.shells() or os.path.basename(p.pw_shell) in ("nologin", "false"):
        raise _Descarte("dueno sin shell interactiva", uid)
    return p.pw_name


def _leer(ctx: Contexto, dfd: int, nombre: str):
    """Abre sin seguir enlaces ni bloquear, comprueba SOBRE EL DESCRIPTOR y lee una sola vez.
    Devuelve (stat, nombre del dueno, datos)."""
    try:
        fd = os.open(nombre, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except OSError as e:
        try:  # solo para atribuir la alerta; no se decide nada con esto
            uid = os.stat(nombre, dir_fd=dfd, follow_symlinks=False).st_uid
        except OSError:
            uid = None
        raise _Descarte("enlace simbolico" if e.errno == errno.ELOOP else "no se pudo abrir", uid) from None
    try:
        st = ctx.fstat(fd)
        uid = st.st_uid
        if not stat.S_ISREG(st.st_mode):
            raise _Descarte("no es fichero regular", uid)
        if st.st_nlink != 1:
            raise _Descarte("enlace duro", uid)
        if uid == 0:
            raise _Descarte("dueno root", uid)
        if st.st_size > MAX_BYTES:
            raise _Descarte("mas de 4 KiB", uid)
        usuario = _cuenta_humana(ctx, uid)
        datos = os.read(fd, MAX_BYTES + 1)
        if len(datos) > MAX_BYTES:
            raise _Descarte("mas de 4 KiB", uid)
    finally:
        os.close(fd)
    return st, usuario, datos


def _argv_de(datos: bytes, uid: int, entorno: Entorno) -> dict:
    """Parsea y revalida desde cero contra el catalogo."""
    try:
        doc = json.loads(datos.decode("utf-8"))
        argv = doc["argv"]
    except (ValueError, KeyError, TypeError):
        raise _Descarte("JSON invalido", uid) from None
    try:
        r = catalogo.validar(argv, entorno)
    except ErrorCatalogo:
        raise _Descarte("fuera del catalogo", uid) from None
    if any(_limpiar(a) != a for a in r["argv_normalizado"]):  # control C1, bidi, ancho cero...
        raise _Descarte("caracteres de control", uid)
    return r


def _quitar(dfd: int, nombre: str) -> None:
    try:
        os.unlink(nombre, dir_fd=dfd)
    except IsADirectoryError:
        os.rmdir(nombre, dir_fd=dfd)


def _estado_de(ctx: Contexto, sol: Solicitudes, uid: int, res: Resultado) -> None:
    try:
        escribir_estado(uid, registro_publico(sol, uid), ctx.chown)
    except OSError as e:
        res.avisos.append(f"no se pudo escribir el estado del uid {uid}: {e.strerror or e}")


def _ingerir_uno(ctx, sol, reloj, res, tfd, dfd, nombre, del_buzon, por_uid) -> None:
    st, usuario, datos = _leer(ctx, dfd, nombre)
    uid = st.st_uid
    r = _argv_de(datos, uid, ctx.entorno)
    argv = r["argv_normalizado"]
    ahora = ctx.reloj()
    base = min(datetime.fromtimestamp(st.st_ctime, timezone.utc), ahora)  # ctime, no mtime
    if base + ANTIGUEDAD_MAXIMA <= ahora:
        raise _Descarte(MOTIVO_ANTIGUA, uid)
    if any(s["solicitante_uid"] == uid and s["hash_argv"] == hash_argv(argv) for s in sol.listar("pendiente")):
        raise _Descarte("duplicada", uid)  # reintento tras un fallo entre INSERT y borrado, o repetida
    if por_uid[uid] >= TOPE_POR_UID:
        raise _Descarte(f"tope de {TOPE_POR_UID} pendientes por uid", uid)
    if del_buzon:  # primero a TRABAJO (solo root); el INSERT y el borrado ya no dependen del solicitante
        destino = secrets.token_hex(16)
        os.rename(nombre, destino, src_dir_fd=dfd, dst_dir_fd=tfd)
        nombre, dfd = destino, tfd
        movido = os.stat(nombre, dir_fd=tfd, follow_symlinks=False)
        if (movido.st_dev, movido.st_ino) != (st.st_dev, st.st_ino):
            try:
                _quitar(tfd, destino)
            except OSError:
                pass
            raise _Descarte("fichero sustituido durante la ingesta", uid, ya_quitado=True)
    reloj.fijo = base
    try:
        id_ = sol.crear("operacion", uid, sanear(usuario, 64), r["severidad"], argv=argv)
    finally:
        reloj.fijo = None
    por_uid[uid] += 1
    res.ingeridas.append(id_)
    try:
        os.unlink(nombre, dir_fd=dfd)
    except OSError as e:
        res.avisos.append(f"no se pudo borrar {nombre} de {rutas.TRABAJO}: {e.strerror}")  # no duplica: ver "duplicada"
    if ctx.log is not None:
        s = {"id": id_, "solicitante_nombre": usuario, "solicitante_uid": uid, "argv": argv, "severidad": r["severidad"]}
        try:
            ctx.log.registrar(hallazgo_solicitud(REGLA_RECIBIDA, "normal", s, f"{REGLA_RECIBIDA}:{id_}", "recibida"))
        except Exception as e:
            res.avisos.append(f"no se pudo escribir en el log de auditoria: {e}")
    _estado_de(ctx, sol, uid, res)


def _hallazgos_descarte(res: Resultado, ahora: datetime) -> list[dict]:
    """Una alerta por uid y pasada, sin contenido escrito por el solicitante."""
    marca = _iso(ahora)
    hallazgos = []
    for uid, motivos in sorted(res.descartes_por_uid.items(), key=lambda kv: str(kv[0])):
        total = sum(motivos.values())
        detalle = ", ".join(f"{m}: {n}" for m, n in sorted(motivos.items()))
        origen = f"uid {uid}" if uid is not None else "uid desconocido"
        hallazgos.append({
            "severidad": "sospechoso", "regla": REGLA_DESCARTE, "huella": f"{REGLA_DESCARTE}:{uid}:{marca}",
            "detalle": f"{total} fichero(s) del buzon descartados ({origen}): {detalle}",
        })
    return hallazgos


def _auditar_rechazo_auto(ctx: Contexto, sol_de: Callable[[], Solicitudes], res: Resultado) -> Callable[[dict], None]:
    """Callback al_rechazar_auto de Solicitudes: log de auditoria (mejor esfuerzo) y estado del usuario."""
    def auditar(s: dict) -> None:
        if ctx.log is not None:
            try:
                ctx.log.registrar(hallazgo_solicitud(REGLA_RECHAZADA_AUTO, "normal", s,
                                                     f"{REGLA_RECHAZADA_AUTO}:{s['id']}:rechazada",
                                                     sanear(s["resultado"], 120)))
            except Exception as e:
                res.avisos.append(f"no se pudo escribir en el log de auditoria: {e}")
        _estado_de(ctx, sol_de(), s["solicitante_uid"], res)
    return auditar


def _colas_por_uid(ctx: Contexto, entradas: list[tuple]) -> dict:
    """Agrupa las entradas por el uid de su dueno (lstat, sin seguir enlaces). Solo sirve para repartir el
    lote; quien es el solicitante se decide despues sobre el descriptor."""
    colas: dict = {}
    for origen, nombre, del_buzon in entradas:
        try:
            uid = ctx.lstat(nombre, dir_fd=origen).st_uid
        except OSError:
            uid = None
        colas.setdefault(uid, deque()).append((origen, nombre, del_buzon))
    return colas


def _a_cuarentena(cuarentena: _Cuarentena, origen: int, nombre: str, uid, res: Resultado) -> None:
    """Mueve a la cuarentena (rename con dir_fd y nombre unico; nunca borrado recursivo) lo que no se pudo
    borrar. Sin cuarentena, o si falla el rename, se queda donde esta."""
    cfd = cuarentena.fd()
    if cfd is None:
        return
    destino = f"{uid if uid is not None else 'x'}-{secrets.token_hex(16)}"
    try:
        os.rename(nombre, destino, src_dir_fd=origen, dst_dir_fd=cfd)
    except OSError as e:
        res.avisos.append(f"no se pudo mover a la cuarentena un elemento del uid {uid}: {e.strerror}")


def _procesar(ctx, sol, reloj, res, tfd, cuarentena, entrada, uid_cola, por_uid) -> bool:
    """Ingiere o descarta una entrada. Devuelve True si cuenta contra el lote (ingerida, o descartada y
    borrada); lo que no se puede borrar ni ingerir no cuenta."""
    origen, nombre, del_buzon = entrada
    try:
        _ingerir_uno(ctx, sol, reloj, res, tfd, origen, nombre, del_buzon, por_uid)
        return True
    except _Descarte as d:
        uid = d.uid if d.uid is not None else uid_cola
        if not d.ya_quitado:
            try:
                _quitar(origen, nombre)
            except OSError as e:  # p. ej. un directorio no vacio que dejo el solicitante
                res.avisos.append(f"no se pudo eliminar un elemento descartado ({d.motivo}) del uid {uid}: {e.strerror}")
                res.descartes[MOTIVO_NO_INGERIBLE] += 1
                res.descartes_por_uid.setdefault(uid, Counter())[MOTIVO_NO_INGERIBLE] += 1
                _a_cuarentena(cuarentena, origen, nombre, uid, res)
                return False
        res.descartes[d.motivo] += 1
        if d.motivo not in MOTIVOS_SIN_ALERTA:
            res.descartes_por_uid.setdefault(d.uid, Counter())[d.motivo] += 1
        return True
    except (OSError, sqlite3.Error) as e:  # transitorio (base bloqueada...): se reintenta en la proxima pasada
        res.avisos.append(f"error durante la ingesta: {getattr(e, 'strerror', None) or e}")
        return False


def pasada(ctx: Contexto, max_ficheros: int = MAX_FICHEROS, max_por_uid: int = MAX_POR_UID) -> Resultado:
    """Una pasada de `pendientes`: ingiere el buzon (y lo que quedo en TRABAJO) y lista las pendientes.
    Reparto justo: por turnos entre uids, como mucho `max_por_uid` por uid y `max_ficheros` en total; lo que
    no se puede borrar ni ingerir no cuenta y va a la cuarentena. No marca inciertas. Las vencidas no las
    rechaza la pasada: las rechaza Solicitudes sola en el primer acceso (listar/obtener) y el callback lo
    audita y actualiza el estado del usuario."""
    res = Resultado()
    dfd = _abrir_buzon()
    try:
        tfd = _abrir_trabajo()
    except ErrorBuzon:
        os.close(dfd)
        raise
    cuarentena = _Cuarentena(res.avisos)
    reloj = _RelojFijable(ctx.reloj)
    try:
        sol = Solicitudes(rutas.DB, reloj=reloj, al_rechazar_auto=_auditar_rechazo_auto(ctx, lambda: sol, res))
        por_uid = Counter(s["solicitante_uid"] for s in sol.listar("pendiente"))
        # dentro de cada uid, lo que quedo en TRABAJO de una pasada interrumpida va primero
        entradas = [(tfd, n, False) for n in sorted(os.listdir(tfd))]
        entradas += [(dfd, n, True) for n in sorted(os.listdir(dfd))]
        colas = _colas_por_uid(ctx, entradas)
        usados, total, examinados = Counter(), 0, 0
        turno = sorted(colas, key=lambda u: (u is None, u if u is not None else 0))
        while turno and total < max_ficheros and examinados < MAX_EXAMINADOS:
            siguiente = []
            for uid in turno:
                if total >= max_ficheros or examinados >= MAX_EXAMINADOS:
                    break
                examinados += 1
                if _procesar(ctx, sol, reloj, res, tfd, cuarentena, colas[uid].popleft(), uid, por_uid):
                    usados[uid] += 1
                    total += 1
                if colas[uid] and usados[uid] < max_por_uid:
                    siguiente.append(uid)
            turno = siguiente
        quedan = sum(len(c) for c in colas.values())
        if quedan:
            res.avisos.append(f"quedan {quedan} elemento(s) para la proxima pasada (maximo {max_ficheros} por pasada"
                              f" y {max_por_uid} por uid)")
        for aviso in ctx.entorno.avisos:  # p. ej. sudoers no legible: severidad sin sus %grupos
            if aviso not in res.avisos:
                res.avisos.append(aviso)
        res.hallazgos = _hallazgos_descarte(res, ctx.reloj())
        res.pendientes = sol.listar("pendiente")
        sol.cerrar()
    finally:
        os.close(dfd)
        os.close(tfd)
        cuarentena.cerrar()
    return res


def formatear(res: Resultado) -> str:
    """Resumen de la pasada y listado de pendientes; todo saneado."""
    lineas = [f"Ingeridas: {len(res.ingeridas)}", f"Descartadas: {sum(res.descartes.values())}"]
    lineas += [f"  - {sanear(m, 80)}: {n}" for m, n in sorted(res.descartes.items())]
    lineas.append("")
    if not res.pendientes:
        lineas.append("Sin solicitudes pendientes.")
    for s in res.pendientes:
        lineas.append(linea_listado(s))
    return "\n".join(lineas)
