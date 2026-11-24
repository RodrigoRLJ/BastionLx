"""Comandos de autenticacion (plan Fase 4, bloque 4.4): login, logout, sesion, cambiar-clave, totp-reiniciar
y, solo desde root directo, admin-alta, admin-reset, admin-desbloquear y admin-estado.

Este modulo no conoce el CLI: recibe un Contexto con todo lo inyectable (base, directorio de credenciales,
log, notificador, Entrada, reloj, entorno de roles) y devuelve codigos de salida. Imprime por stdout/stderr
resolviendo sys.stdout/sys.stderr al llamar (los tests los capturan).

SECRETOS: la contrasena, el codigo, el secreto TOTP, el hash y el token no salen nunca por stderr, ni van al
log, a las alertas ni a mensajes de error. Solo el secreto TOTP se muestra, una vez, por stdout (alta, reset
y totp-reiniciar) y el token una vez por stdout en 'login --token'. Las excepciones de las capas inferiores
se traducen a un mensaje generico (decorador _seguro): su texto no se imprime.

Auditoria y alertas (misma convencion que el ejecutor): cada evento es un hallazgo (severidad, regla, huella,
detalle). Se escribe en el log y, si es sospechoso o critico, se notifica. Un fallo del log o de un
notificador solo produce un "Aviso:" por stderr y no deshace lo ya hecho; la unica excepcion es LOGIN-OK:
la sesion se abre ANTES de auditar y, si la auditoria falla, se cierra y el login se niega (fail-closed).

Reloj: cada comando lee ctx.reloj() UNA vez, DESPUES de la entrada interactiva (contrasena y/o codigo), no
antes de mostrar el prompt: entre el prompt y el codigo puede pasar mas que la ventana de +-30 s. Esa hora
se pasa hacia abajo. La confirmacion del codigo del secreto nuevo vuelve a leerlo en cada intento.

Modo token: admiten --token-stdin logout, sesion, cambiar-clave y totp-reiniciar (y 'login --token' lo crea).
En cambiar-clave y totp-reiniciar el modo token es un dialogo por stdin/stdout para la GUI (Fase 5, 5.1):
todo son lineas; la primera de stdin es el token (la lee la puerta) y el resto, las contrasenas y codigos;
stdout lleva SOLO lineas JSON de estado (salida.emitir_json) y los mensajes para personas van a stderr. Todas
las lecturas de stdin pasan por el mismo lector con buffer propio (leer_linea_fd), asi que el token y las
lineas siguientes no se pierden aunque lleguen juntas, y las de totp-reiniciar tienen un plazo total
(EntradaToken, con reloj y lector inyectables) medido con select sobre el descriptor.
La puerta unica de sesion (bloque 4.5, bastionado/autenticador.py) valida la sesion UNA vez por comando y
entrega el resultado a logout, sesion, cambiar-clave y totp-reiniciar (parametro `r`); si no se les entrega
(llamada directa, o el autenticador permisivo de los tests) la comprueban ellos con exigir_sesion.
"""
import getpass
import hmac
import os
import secrets
import select
import sqlite3
import sys
import time
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from bastionlx import salida
from bastionlx.baseline import store
from bastionlx.baseline.store import ErrorEstadoAuth
from bastionlx.bastionado import clave, credenciales, roles, sesiones, totp
from bastionlx.bastionado import login as modulo_login
from bastionlx.bastionado.buzon import sanear
from bastionlx.bastionado.clave import ErrorClave
from bastionlx.bastionado.credenciales import ErrorCredenciales
from bastionlx.bastionado.sesiones import ErrorSesion
from bastionlx.bastionado.totp import ErrorTotp

MSG_CRED = "credenciales incorrectas"
MSG_SESION = "no hay sesion: haz login"
MSG_GENERICO = "no se pudo completar la operacion (autenticacion no disponible)"
INTENTOS_CONFIRMACION = 3
MAX_LINEA = 1024
PLAZO_CONFIRMACION_TOKEN = 300.0  # segundos en total para confirmar el secreto nuevo en 'totp-reiniciar --token-stdin'

LOGIN_OK = "LOGIN-OK"
LOGIN_FALLIDO = "LOGIN-FALLIDO"
LOGIN_BLOQUEO = "LOGIN-BLOQUEO"
LOGOUT = "LOGOUT"
SESION_EXPIRADA = "SESION-EXPIRADA"
SESION_RECHAZADA = "SESION-RECHAZADA"
CLAVE_CAMBIADA = "CLAVE-CAMBIADA"
TOTP_REINICIADO = "TOTP-REINICIADO"
ADMIN_ALTA = "ADMIN-ALTA"
ADMIN_RESET = "ADMIN-RESET"
ADMIN_DESBLOQUEO = "ADMIN-DESBLOQUEO"


class ErrorEntrada(Exception):
    """No se pudo leer la entrada (sin terminal, fin de entrada...). Mensaje fijo."""


class ErrorTiempoAgotado(ErrorEntrada):
    """Vencio el plazo total de lectura (modo token)."""


class ErrorFinEntrada(ErrorEntrada):
    """stdin se cerro (EOF) antes de recibir la linea esperada."""


class Entrada:
    """Interfaz de la entrada interactiva (como Aprobador): los tests inyectan una falsa."""

    def leer_secreto(self, prompt: str) -> str:
        """Una linea sin eco (contrasena o codigo) pedida por terminal."""
        raise NotImplementedError

    def leer_linea(self) -> str:
        """Una linea de stdin (modo token), sin el salto de linea final."""
        raise NotImplementedError

    def empezar_plazo(self, segundos: float) -> None:
        """Desde ahora las lecturas de linea comparten un plazo total de `segundos` (ErrorTiempoAgotado al
        vencer). Sin efecto por defecto: solo lo implementa EntradaToken."""


def _abrir_tty() -> None:
    """Comprueba que hay /dev/tty (getpass, si no, caeria a leer de stdin con eco)."""
    os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))


_PENDIENTE: dict[int, bytearray] = {}  # bytes ya leidos de cada descriptor y aun no entregados (buffer unico)


def leer_linea_fd(fd: int, restante: float | None, reloj: Callable[[], float] = time.monotonic,
                  esperar=select.select, leer=os.read, pendiente: dict | None = None) -> str:
    """Una linea del descriptor `fd` (sin el salto final), con plazo opcional de `restante` segundos
    (select sobre el descriptor; el plazo que falta se recalcula en cada espera; solo Linux/POSIX).
    El buffer es compartido por todos los llamadores del mismo descriptor (la puerta de sesion lee el token y el
    comando las lineas siguientes con Entradas distintas): lo ya leido de mas no se pierde. EOF sin datos:
    ErrorFinEntrada; EOF tras datos parciales entrega esos datos como ultima linea; mas de MAX_LINEA: ErrorEntrada."""
    buf = (_PENDIENTE if pendiente is None else pendiente).setdefault(fd, bytearray())
    fin = None if restante is None else reloj() + restante
    while True:
        i = buf.find(b"\n")
        if i >= 0:
            crudo = bytes(buf[:i + 1])
            del buf[:i + 1]
            break
        if len(buf) > MAX_LINEA:
            raise ErrorEntrada("no se pudo leer la entrada")
        if fin is not None:
            falta = fin - reloj()
            if falta <= 0 or not esperar([fd], [], [], falta)[0]:
                raise ErrorTiempoAgotado("tiempo agotado")
        try:
            datos = leer(fd, 4096)
        except OSError:
            raise ErrorEntrada("no se pudo leer la entrada") from None
        if not datos:
            if not buf:
                raise ErrorFinEntrada("entrada cerrada")
            crudo = bytes(buf)
            buf.clear()
            break
        buf += datos
    if len(crudo) > MAX_LINEA:
        raise ErrorEntrada("no se pudo leer la entrada")
    try:
        return crudo.decode("utf-8").rstrip("\n").rstrip("\r")
    except UnicodeDecodeError:
        raise ErrorEntrada("no se pudo leer la entrada") from None


class EntradaReal(Entrada):
    """getpass sobre /dev/tty (sin eco; sin terminal falla en vez de leer de stdin) y stdin (por su descriptor,
    con buffer propio compartido; si stdin no tiene descriptor, por sys.stdin.readline y sin plazo)."""

    def leer_secreto(self, prompt: str) -> str:
        try:
            _abrir_tty()
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)  # sin control de eco: se niega
                return getpass.getpass(prompt)
        except (OSError, EOFError, getpass.GetPassWarning):
            raise ErrorEntrada("no se pudo leer de la terminal") from None

    def leer_linea(self) -> str:
        return self._leer(None)

    def _leer(self, restante: float | None) -> str:
        try:
            fd = sys.stdin.fileno()
        except (OSError, ValueError, AttributeError):
            fd = None
        if fd is not None:
            return leer_linea_fd(fd, restante)
        try:
            linea = sys.stdin.readline(MAX_LINEA + 1)
        except (OSError, ValueError):
            raise ErrorEntrada("no se pudo leer la entrada") from None
        if linea == "" or len(linea) > MAX_LINEA:
            raise ErrorEntrada("no se pudo leer la entrada")
        return linea.rstrip("\n").rstrip("\r")


class EntradaToken(EntradaReal):
    """EntradaReal con plazo total para las lineas de stdin (modo token). `lector(restante)` devuelve una linea
    y lanza TimeoutError si vence `restante` (segundos, o None si no hay plazo) o EOFError si stdin se cerro;
    `reloj` es monotono. Ambos son inyectables (los tests no duermen). Sin `lector`, lee de stdin con select."""

    def __init__(self, lector: Callable[[float | None], str] | None = None,
                 reloj: Callable[[], float] = time.monotonic):
        self._lector, self._reloj, self._limite = lector, reloj, None

    def empezar_plazo(self, segundos: float) -> None:
        self._limite = self._reloj() + segundos

    def leer_linea(self) -> str:
        restante = None
        if self._limite is not None:
            restante = self._limite - self._reloj()  # se recalcula en cada lectura
            if restante <= 0:
                raise ErrorTiempoAgotado("tiempo agotado")
        if self._lector is None:
            return self._leer(restante)
        try:
            valor = self._lector(restante)
        except TimeoutError:
            raise ErrorTiempoAgotado("tiempo agotado") from None
        except EOFError:
            raise ErrorFinEntrada("entrada cerrada") from None
        except (OSError, ValueError):
            raise ErrorEntrada("no se pudo leer la entrada") from None
        if not isinstance(valor, str) or len(valor) > MAX_LINEA:
            raise ErrorEntrada("no se pudo leer la entrada")
        return valor.rstrip("\n").rstrip("\r")


@dataclass
class Contexto:
    """Todo lo inyectable. `log.registrar(hallazgo)` y `notificar(lista_de_hallazgos)` como en el ejecutor;
    `env` es el EntornoRoles (SUDO_TTY y la comprobacion de grupo); `uid_esperado` es el dueno de las
    credenciales (0 en produccion)."""
    con: object
    directorio: str
    uid_esperado: int
    log: object
    notificar: Callable[[list], None]
    entrada: Entrada
    reloj: Callable[[], float]
    env: roles.EntornoRoles
    grupo: str
    stat_fn: Callable = os.stat


@dataclass(frozen=True)
class ResultadoSesion:
    """estado: "valida", "caducada" o "inexistente". modo: "cli" o "token". Sin datos secretos en repr."""
    estado: str
    modo: str = ""
    sesion: sesiones.Sesion | None = None
    tty_ctime_ns: int = 0
    token: str = field(default="", repr=False)


def _decir(texto: str, error: bool = True) -> None:
    print(texto, file=sys.stderr if error else sys.stdout)


_ultimo_error = ""  # texto del ultimo _error: el modo token lo responde como "motivo" (nunca lleva secretos)


def _error(texto: str) -> None:
    global _ultimo_error
    _ultimo_error = texto
    _decir(f"Error: {texto}")


def _seguro(fn):
    """Traduce las excepciones de las capas inferiores a un mensaje generico y codigo 1, sin traceback."""
    def envoltorio(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ErrorCredenciales, ErrorSesion, ErrorEstadoAuth, ErrorClave, ErrorTotp, ErrorEntrada,
                sqlite3.Error, OSError, ValueError, TypeError):
            _error(MSG_GENERICO)
            return 1
    envoltorio.__name__ = fn.__name__
    envoltorio.__doc__ = fn.__doc__
    return envoltorio


# --- auditoria y alertas ----------------------------------------------------------------------

def _emitir(ctx: Contexto, regla: str, severidad: str, usuario: str, uid: int, texto: str, ahora: float) -> bool:
    """Audita y, si es sospechoso o critico, notifica. False si no se pudo escribir el log."""
    h = {"severidad": severidad, "regla": regla,
         "huella": f"{regla}:{usuario}:{int(ahora)}:{secrets.token_hex(4)}",
         "detalle": sanear(f"usuario={usuario} uid={uid} {texto}", 400)}
    auditado = True
    try:
        ctx.log.registrar(h)
    except Exception as e:
        auditado = False
        _decir(f"Aviso: no se pudo escribir el log de auditoria: {e}")
    if severidad in ("sospechoso", "critico"):
        try:
            ctx.notificar([h])
        except Exception as e:
            _decir(f"Aviso: fallo al notificar: {e}")
    return auditado


def _hora_utc(epoch: float) -> str:
    """HH:MM UTC redondeando hacia arriba al minuto (nunca se anuncia un desbloqueo antes de tiempo)."""
    minuto = -(-int(epoch) // 60) * 60
    return datetime.fromtimestamp(minuto, timezone.utc).strftime("%H:%M UTC")


def _mensaje_bloqueo(hasta: float) -> str:
    return f"cuenta bloqueada hasta {_hora_utc(hasta)}"


# --- entrada ----------------------------------------------------------------------------------

def _secreto(ctx: Contexto, prompt: str) -> str:
    valor = ctx.entrada.leer_secreto(prompt)
    if not isinstance(valor, str):
        raise ErrorEntrada("entrada invalida")
    return valor


def _linea(ctx: Contexto) -> str:
    valor = ctx.entrada.leer_linea()
    if not isinstance(valor, str):
        raise ErrorEntrada("entrada invalida")
    return valor


def _terminal(ctx: Contexto):
    """(tty, ctime_ns) de SUDO_TTY o None si no hay terminal identificable."""
    ruta = ctx.env.environ.get("SUDO_TTY")
    if not ruta:
        return None
    try:
        return sesiones.identidad_terminal(ruta, ctx.stat_fn)
    except ErrorSesion:
        return None


def _modo(tty: str) -> str:
    return f"terminal {tty}" if tty else "modo token"


# --- sesion (reutilizable: el bloque 4.5 la usara como puerta) ---------------------------------

def obtener_sesion(ctx: Contexto, admin: roles.Admin, ahora: float, token_stdin: bool = False,
                   renovar: bool = True) -> ResultadoSesion:
    """Determina el modo y valida/renueva (salvo renovar=False) la sesion de `admin` con sesiones.py. No imprime ni audita.
    Modo token si token_stdin (la primera linea de stdin es el token); si no, modo CLI con SUDO_TTY.
    Sin terminal identificable y sin token: "inexistente". Una sesion que no es de `admin` (otro usuario o
    uid) cuenta como "inexistente". Las excepciones de sesiones.py (ErrorEstadoAuth, ErrorSesion) se
    propagan: el llamador niega."""
    if token_stdin:
        try:
            token = _linea(ctx).strip()
        except ErrorEntrada:
            return ResultadoSesion("inexistente", "token")
        r = sesiones.validar_sesion_token(ctx.con, token, ahora, renovar=renovar)
        modo, ctime = "token", 0
    else:
        term = _terminal(ctx)
        if term is None:
            return ResultadoSesion("inexistente", "cli")
        token = ""
        r = sesiones.validar_sesion_cli(ctx.con, admin.nombre, admin.uid, term[0], term[1], ahora,
                                         renovar=renovar)
        modo, ctime = "cli", term[1]
    if r.estado == "valida" and (r.sesion.usuario != admin.nombre or r.sesion.uid != admin.uid):
        return ResultadoSesion("inexistente", modo)
    return ResultadoSesion(r.estado, modo, r.sesion, ctime, token)


def exigir_sesion(ctx: Contexto, admin: roles.Admin, ahora: float, token_stdin: bool = False,
                  permitir_restringida: bool = True) -> ResultadoSesion | None:
    """obtener_sesion con la reaccion estandar: devuelve el resultado si hay sesion valida; si no imprime
    "no hay sesion: haz login" (un solo mensaje para caducada, inexistente o sin terminal, sin datos
    internos), audita SESION-EXPIRADA si habia caducado, y devuelve None (el llamador sale con 1)."""
    return reaccionar_sesion(ctx, admin, obtener_sesion(ctx, admin, ahora, token_stdin), ahora, permitir_restringida)


def reaccionar_sesion(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion, ahora: float,
                      permitir_restringida: bool = True) -> ResultadoSesion | None:
    """La reaccion estandar de exigir_sesion ante un resultado ya obtenido (la puerta la usa para conocer el
    motivo del rechazo sin evaluar la sesion dos veces)."""
    if r.estado == "caducada":
        _emitir(ctx, SESION_EXPIRADA, "normal", admin.nombre, admin.uid, f"sesion caducada ({r.modo})", ahora)
    if r.estado != "valida":
        _error(MSG_SESION)
        return None
    if r.sesion.restringida and not permitir_restringida:
        _error("sesion restringida: solo puedes ejecutar 'cambiar-clave'")
        return None
    return r


def _cerrar_sesion(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion) -> bool:
    if r.modo == "token":
        return sesiones.revocar_sesion_token(ctx.con, r.token)
    return sesiones.revocar_sesion_cli(ctx.con, admin.nombre, admin.uid, r.sesion.tty, r.tty_ctime_ns)


# --- fallos de autenticacion (login, cambiar-clave, totp-reiniciar) -----------------------------

def _rechazo(ctx: Contexto, usuario: str, uid: int, r, ahora: float, donde: str) -> int:
    """Mensaje, eventos y codigo 1 para un ResultadoLogin que no es "ok"."""
    if r.resultado == "bloqueado":
        _error(_mensaje_bloqueo(r.bloqueado_hasta) if r.bloqueado_hasta else "cuenta bloqueada")
        return 1
    _emitir(ctx, LOGIN_FALLIDO, "sospechoso", usuario, uid, f"credenciales incorrectas en {donde}", ahora)
    if r.nuevo_bloqueo:
        _emitir(ctx, LOGIN_BLOQUEO, "critico", usuario, uid,
                f"cuenta bloqueada hasta {_hora_utc(r.bloqueado_hasta)} tras fallos en {donde}", ahora)
        _error(_mensaje_bloqueo(r.bloqueado_hasta))
    else:
        _error(MSG_CRED)
    return 1


# --- login ------------------------------------------------------------------------------------

@_seguro
def login(ctx: Contexto, admin: roles.Admin, token: bool = False) -> int:
    term = None
    if not token:
        term = _terminal(ctx)
        if term is None:
            _error("no se identifica la terminal (SUDO_TTY): sin terminal usa 'login --token'")
            return 1
    if token:
        clave_dada, codigo = _linea(ctx), _linea(ctx)
    else:
        clave_dada, codigo = _secreto(ctx, "Contrasena: "), _secreto(ctx, "Codigo TOTP: ")
    ahora = ctx.reloj()  # despues de teclear: el codigo se verifica con la hora a la que se entrego
    r = modulo_login.verificar_login(ctx.con, ctx.directorio, admin.nombre, clave_dada, codigo.strip(), ahora,
                                     ctx.uid_esperado)
    del clave_dada, codigo
    if r.resultado != "ok":
        return _rechazo(ctx, admin.nombre, admin.uid, r, ahora, "login")
    restringida = credenciales.leer(ctx.directorio, admin.nombre, ctx.uid_esperado).debe_cambiar
    tok = ""
    if token:
        tok, ses = sesiones.crear_sesion_token(ctx.con, admin.nombre, admin.uid, ahora, restringida)
        resumen = "modo token"
    else:
        ses = sesiones.crear_sesion_cli(ctx.con, admin.nombre, admin.uid, term[0], term[1], ahora, restringida)
        resumen = f"terminal {term[0]}"
    extra = ", sesion restringida (debe cambiar la clave)" if restringida else ""
    if not _emitir(ctx, LOGIN_OK, "normal", admin.nombre, admin.uid, f"login correcto en {resumen}{extra}", ahora):
        try:  # fail-closed: sin auditoria no queda sesion abierta
            if token:
                sesiones.revocar_sesion_token(ctx.con, tok)
            else:
                sesiones.revocar_sesion_cli(ctx.con, admin.nombre, admin.uid, term[0], term[1])
        except Exception:
            pass
        _error("no se pudo auditar el login: no se abre la sesion")
        return 1
    salida_humana = not token  # en modo token stdout es solo el token
    _decir(f"Sesion abierta para {admin.nombre} ({resumen}).", error=not salida_humana)
    if restringida:
        _decir("Debes cambiar la contrasena: ejecuta 'cambiar-clave'. Hasta entonces solo funcionan cambiar-clave, logout y sesion.",
               error=not salida_humana)
    if token:
        print(tok)
    return 0


# --- logout y sesion --------------------------------------------------------------------------

@_seguro
def logout(ctx: Contexto, admin: roles.Admin, todas: bool = False, token_stdin: bool = False,
           r: ResultadoSesion | None = None) -> int:
    ahora = ctx.reloj()
    if r is None:
        r = exigir_sesion(ctx, admin, ahora, token_stdin)
        if r is None:
            return 1
    if todas:
        n = sesiones.revocar_todas(ctx.con, admin.nombre)
        texto = f"cierra {n} sesion(es)"
        _decir(f"{n} sesion(es) cerrada(s).", error=False)
    else:
        if not _cerrar_sesion(ctx, admin, r):
            _error(MSG_GENERICO)
            return 1
        texto = f"cierra la sesion ({r.modo})"
        _decir("Sesion cerrada.", error=False)
    _emitir(ctx, LOGOUT, "normal", admin.nombre, admin.uid, texto, ahora)
    return 0


def _duracion(segundos: float) -> str:
    s = max(0, int(segundos))
    return f"{s // 3600}h {s % 3600 // 60:02d}m {s % 60:02d}s" if s >= 3600 else f"{s // 60}m {s % 60:02d}s"


@_seguro
def sesion(ctx: Contexto, admin: roles.Admin, token_stdin: bool = False, r: ResultadoSesion | None = None,
           como_json: bool = False) -> int:
    """Consulta; como todo comando autenticado, al validar renueva la inactividad (por eso el tiempo que queda
    por inactividad es siempre el plazo completo, salvo que el maximo absoluto llegue antes). Con como_json,
    stdout es un unico documento JSON (docs/formato-json.md) en lugar del texto."""
    ahora = ctx.reloj()
    if r is None:
        r = exigir_sesion(ctx, admin, ahora, token_stdin)
        if r is None:
            return 1
    s = r.sesion
    absoluto = s.creada + sesiones.MAXIMO_ABSOLUTO - ahora
    inactividad = min(sesiones.INACTIVIDAD, absoluto)
    if como_json:
        salida.emitir_json({
            "usuario": s.usuario,
            "modo": "token" if r.modo == "token" else "terminal",
            "terminal": None if r.modo == "token" else s.tty,
            "restringida": bool(s.restringida),
            "segundos_inactividad_restantes": max(0, int(inactividad)),
            "segundos_maximo_restantes": max(0, int(absoluto)),
        })
        return 0
    _decir(f"usuario: {s.usuario}", error=False)
    _decir(f"modo: {'token' if r.modo == 'token' else 'terminal ' + s.tty}", error=False)
    _decir(f"restringida: {'si (solo cambiar-clave)' if s.restringida else 'no'}", error=False)
    _decir(f"caduca por inactividad en: {_duracion(inactividad)}", error=False)
    _decir(f"caduca por maximo absoluto en: {_duracion(absoluto)}", error=False)
    return 0


# --- contrasenas y secretos nuevos --------------------------------------------------------------

def _leer_dato(ctx: Contexto, prompt: str, token: bool) -> str:
    """Un dato secreto: por terminal sin eco (getpass) o, en modo token, una linea de stdin."""
    return _linea(ctx) if token else _secreto(ctx, prompt)


def _pedir_clave_nueva(ctx: Contexto, prompt1: str, prompt2: str, token: bool = False) -> str | None:
    """Pide la clave nueva dos veces; comprueba coincidencia y politica. Los mensajes nombran la regla y
    nunca repiten la contrasena. None si no vale (ya se ha mostrado el error)."""
    nueva, repetida = _leer_dato(ctx, prompt1, token), _leer_dato(ctx, prompt2, token)
    if not hmac.compare_digest(nueva.encode("utf-8"), repetida.encode("utf-8")):
        _error("las contrasenas no coinciden")
        return None
    fallos = clave.validar_politica(nueva)
    if fallos:
        _error("la contrasena no cumple la politica: " + "; ".join(fallos))
        return None
    return nueva


def _confirmar_secreto(ctx: Contexto, usuario: str, secreto: str) -> int | None:
    """Muestra el secreto UNA vez (grupos de 4 y URI otpauth) y exige un codigo valido del secreto nuevo
    (hasta 3 intentos). Devuelve el contador del codigo aceptado o None (no se guarda nada)."""
    print("Secreto TOTP (base32, en grupos de 4; se muestra solo esta vez):")
    print(f"  {totp.agrupar_secreto(secreto)}")
    print("URI para la aplicacion autenticadora:")
    print(f"  {totp.uri_otpauth(usuario, secreto)}")
    sys.stdout.flush()
    for _ in range(INTENTOS_CONFIRMACION):
        codigo = _secreto(ctx, "Codigo de confirmacion del secreto nuevo: ").strip()
        paso = totp.verificar(secreto, codigo, ctx.reloj(), ventana=1, ultimo_contador=None)
        if paso is not None:
            return paso
        _error("codigo incorrecto")
    _error("no se confirmo el codigo: no se ha guardado ni cambiado nada")
    return None


def _requiere_terminal(ctx: Contexto) -> bool:
    if _terminal(ctx) is None:
        _error("este comando necesita una terminal (SUDO_TTY) y no admite modo token")
        return False
    return True


# --- cambiar-clave ----------------------------------------------------------------------------

class _Respuesta:
    """Estado del dialogo del modo token: `fase` es el "estado" con el que se responde un fallo ("abortado" una
    vez mostrado el secreto nuevo y mientras no se ha guardado nada)."""
    fase = "error"


def _responder_token(nucleo: Callable[[_Respuesta], int]) -> int:
    """Ejecuta el comando en modo token y cierra el dialogo con una linea JSON: {"estado":"ok"} si el codigo es 0
    y, si no, {"estado": fase, "motivo": ...} con el mismo texto que el mensaje de error (stderr, sin secretos)."""
    global _ultimo_error
    _ultimo_error = ""
    resp = _Respuesta()
    codigo = nucleo(resp)
    if codigo == 0:
        salida.emitir_json({"estado": "ok"})
    else:
        salida.emitir_json({"estado": resp.fase, "motivo": _ultimo_error or MSG_GENERICO})
    return codigo


def cambiar_clave(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion | None = None,
                  token_stdin: bool = False) -> int:
    """Por terminal (getpass) o, con token_stdin, por stdin: token (si no lo trae `r`), contrasena actual,
    nueva y repeticion; responde una linea JSON de estado (ver _responder_token)."""
    if not token_stdin:
        return _cambiar_clave(ctx, admin, r, False)
    return _responder_token(lambda resp: _cambiar_clave(ctx, admin, r, True))


@_seguro
def _cambiar_clave(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion | None, token: bool) -> int:
    if not token and not _requiere_terminal(ctx):
        return 1
    # vale tambien la sesion restringida
    if r is None and exigir_sesion(ctx, admin, ctx.reloj(), token_stdin=token) is None:
        return 1
    actual = _leer_dato(ctx, "Contrasena actual: ", token)
    nueva = _pedir_clave_nueva(ctx, "Contrasena nueva: ", "Repite la contrasena nueva: ", token)
    if nueva is None:
        return 1
    ahora = ctx.reloj()  # despues de teclear
    r = modulo_login.verificar_clave_actual(ctx.con, ctx.directorio, admin.nombre, actual, ahora, ctx.uid_esperado)
    del actual
    if r.resultado != "ok":
        return _rechazo(ctx, admin.nombre, admin.uid, r, ahora, "cambiar-clave")
    cred = credenciales.leer(ctx.directorio, admin.nombre, ctx.uid_esperado)
    credenciales.guardar(ctx.directorio, admin.nombre,
                         credenciales.Credencial(clave.hashear(nueva), cred.secreto, cred.alta, False),
                         ctx.uid_esperado, reemplazar=True)  # si falla, no se revoca ni se audita nada
    del nueva
    fallo = None
    try:
        n = sesiones.revocar_todas(ctx.con, admin.nombre)
    except Exception:
        n, fallo = None, True
    _emitir(ctx, CLAVE_CAMBIADA, "critico", admin.nombre, admin.uid,
            "contrasena cambiada" + (f"; {n} sesion(es) cerrada(s)" if fallo is None else
                                     "; FALLO al cerrar las sesiones"), ahora)
    if fallo:
        _error("la clave nueva ya vale, pero no se pudieron cerrar las sesiones: cierralas con 'logout --todas'")
        return 1
    _decir("Contrasena cambiada. Se han cerrado todas tus sesiones: haz login de nuevo.", error=token)
    return 0


# --- totp-reiniciar ---------------------------------------------------------------------------

def _confirmar_secreto_token(ctx: Contexto, secreto: str, resp: _Respuesta) -> int | None:
    """Fase 2 del dialogo de 'totp-reiniciar --token-stdin': emite UNA vez el secreto nuevo en una linea JSON y
    espera hasta INTENTOS_CONFIRMACION lineas con codigos del secreto nuevo, con un plazo total de
    PLAZO_CONFIRMACION_TOKEN segundos. Responde {"estado":"codigo_incorrecto","intentos_restantes":N} a cada
    fallo. Devuelve el contador del codigo aceptado o None (intentos agotados, plazo vencido o EOF: no se
    guarda nada; el llamador sale con 1 y se responde "abortado"). El reloj de verificacion se lee DESPUES de
    recibir cada linea."""
    resp.fase = "abortado"
    salida.emitir_json({"estado": "secreto", "secreto_agrupado": totp.agrupar_secreto(secreto)})
    ctx.entrada.empezar_plazo(PLAZO_CONFIRMACION_TOKEN)
    for restantes in range(INTENTOS_CONFIRMACION - 1, -1, -1):
        try:
            codigo = _linea(ctx).strip()
        except ErrorTiempoAgotado:
            _error("tiempo agotado: no se ha guardado ni cambiado nada")
            return None
        except ErrorFinEntrada:
            _error("entrada cerrada sin confirmar: no se ha guardado ni cambiado nada")
            return None
        paso = totp.verificar(secreto, codigo, ctx.reloj(), ventana=1, ultimo_contador=None)
        if paso is not None:
            return paso
        _error("codigo incorrecto")
        salida.emitir_json({"estado": "codigo_incorrecto", "intentos_restantes": restantes})
    _error("no se confirmo el codigo: no se ha guardado ni cambiado nada")
    return None


def totp_reiniciar(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion | None = None,
                   token_stdin: bool = False) -> int:
    """Por terminal (getpass) o, con token_stdin, dialogo por stdin/stdout en dos fases: token (si no lo trae
    `r`), contrasena actual y codigo TOTP actual; despues una linea JSON con el secreto nuevo y hasta 3 lineas
    con codigos de confirmacion (ver _confirmar_secreto_token y _responder_token)."""
    if not token_stdin:
        return _totp_reiniciar(ctx, admin, r, False, None)
    return _responder_token(lambda resp: _totp_reiniciar(ctx, admin, r, True, resp))


@_seguro
def _totp_reiniciar(ctx: Contexto, admin: roles.Admin, r: ResultadoSesion | None, token: bool,
                    resp: _Respuesta | None) -> int:
    if not token and not _requiere_terminal(ctx):
        return 1
    if r is None:
        r = exigir_sesion(ctx, admin, ctx.reloj(), token_stdin=token, permitir_restringida=False)
        if r is None:
            return 1
    elif r.sesion is None or r.sesion.restringida:  # la puerta ya lo niega; aqui no se confia
        _error("sesion restringida: solo puedes ejecutar 'cambiar-clave'")
        return 1
    actual, codigo = _leer_dato(ctx, "Contrasena actual: ", token), _leer_dato(ctx, "Codigo TOTP actual: ", token)
    ahora = ctx.reloj()  # despues de teclear
    r = modulo_login.verificar_login(ctx.con, ctx.directorio, admin.nombre, actual, codigo.strip(), ahora,
                                     ctx.uid_esperado)
    del actual, codigo
    if r.resultado != "ok":
        return _rechazo(ctx, admin.nombre, admin.uid, r, ahora, "totp-reiniciar")
    cred = credenciales.leer(ctx.directorio, admin.nombre, ctx.uid_esperado)
    secreto = totp.generar_secreto()
    paso = _confirmar_secreto_token(ctx, secreto, resp) if token else _confirmar_secreto(ctx, admin.nombre, secreto)
    if paso is None:
        return 1
    if resp is not None:
        resp.fase = "error"  # desde aqui puede haberse guardado algo: ya no es un "abortado sin cambios"
    credenciales.guardar(ctx.directorio, admin.nombre,
                         credenciales.Credencial(cred.clave, secreto, cred.alta, cred.debe_cambiar),
                         ctx.uid_esperado, reemplazar=True)
    del secreto
    errores = []
    for tarea in (lambda: modulo_login.fijar_ultimo_paso(ctx.con, admin.nombre, paso),
                  lambda: sesiones.revocar_todas(ctx.con, admin.nombre)):
        try:
            tarea()
        except Exception:
            errores.append(True)
    _emitir(ctx, TOTP_REINICIADO, "critico", admin.nombre, admin.uid,
            "secreto TOTP reiniciado" + ("; FALLO en el estado o al cerrar sesiones" if errores else
                                         "; sesiones cerradas"), ahora)
    if errores:
        _error("el secreto nuevo ya vale, pero no se pudo actualizar el estado o cerrar las sesiones:"
               " ejecuta 'logout --todas'")
        return 1
    _decir("Secreto TOTP reiniciado. Se han cerrado todas tus sesiones: haz login de nuevo.", error=token)
    return 0


# --- comandos de root directo -----------------------------------------------------------------

def _objetivo(ctx: Contexto, usuario: str) -> int | None:
    """Uid del usuario objetivo si el nombre es valido y es miembro del grupo de admins; si no, None."""
    try:
        credenciales.validar_usuario(usuario)
        return roles.comprobar_miembro(ctx.grupo, usuario, ctx.env)
    except (ErrorCredenciales, roles.NoAutorizado) as e:
        _error(str(e))
        return None


def _alta_o_reset(ctx: Contexto, usuario: str, reset: bool) -> int:
    uid = _objetivo(ctx, usuario)
    if uid is None:
        return 1
    if not reset:
        credenciales.asegurar_directorio(ctx.directorio, ctx.uid_esperado)
    credenciales.listar(ctx.directorio, ctx.uid_esperado)  # directorio utilizable (0700, dueno): si no, se niega ya
    tiene = credenciales.existe(ctx.directorio, usuario)
    if tiene != reset:
        _error(f"{usuario} no tiene credenciales: usa admin-alta" if reset else
               f"{usuario} ya tiene credenciales: usa admin-reset")
        return 1
    nueva = _pedir_clave_nueva(ctx, "Contrasena inicial: ", "Repite la contrasena inicial: ")
    if nueva is None:
        return 1
    secreto = totp.generar_secreto()
    paso = _confirmar_secreto(ctx, usuario, secreto)
    if paso is None:
        return 1
    ahora = ctx.reloj()  # despues de teclear la contrasena y confirmar el secreto
    marca = datetime.fromtimestamp(ahora, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    credenciales.guardar(ctx.directorio, usuario,
                         credenciales.Credencial(clave.hashear(nueva), secreto, marca, True),
                         ctx.uid_esperado, reemplazar=reset)
    del nueva, secreto
    errores = []
    n = 0
    try:
        modulo_login.fijar_ultimo_paso(ctx.con, usuario, paso, poner_a_cero=True)
    except Exception:
        errores.append(True)
    if reset:
        try:
            n = sesiones.revocar_todas(ctx.con, usuario)
        except Exception:
            errores.append(True)
    regla = ADMIN_RESET if reset else ADMIN_ALTA
    texto = (f"objetivo={usuario} (uid {uid}) " + ("credenciales reiniciadas; " if reset else "alta de credenciales; ")
             + ("debe_cambiar activado" + (f"; {n} sesion(es) cerrada(s)" if reset else ""))
             + ("; FALLO al actualizar el estado" if errores else ""))
    _emitir(ctx, regla, "critico", "root", 0, texto, ahora)
    if errores:
        _error("las credenciales se guardaron pero no se pudo actualizar el estado o cerrar las sesiones:"
               f" repite 'admin-reset {usuario}'")
        return 1
    _decir(f"Credenciales de {usuario} {'reiniciadas' if reset else 'dadas de alta'}: debera cambiar la"
           " contrasena en su primer login.", error=False)
    return 0


@_seguro
def admin_alta(ctx: Contexto, usuario: str) -> int:
    """Crea el directorio de credenciales (0700) si no existe y uid_esperado es 0: es el primer comando que
    se ejecuta en un equipo nuevo y root es el unico que puede; si no se puede, falla con mensaje generico."""
    return _alta_o_reset(ctx, usuario, reset=False)


@_seguro
def admin_reset(ctx: Contexto, usuario: str) -> int:
    return _alta_o_reset(ctx, usuario, reset=True)


@_seguro
def admin_desbloquear(ctx: Contexto, usuario: str) -> int:
    ahora = ctx.reloj()
    uid = _objetivo(ctx, usuario)
    if uid is None:
        return 1
    if not credenciales.existe(ctx.directorio, usuario):
        _error(f"{usuario} no tiene credenciales")
        return 1
    modulo_login.desbloquear(ctx.con, usuario)
    _emitir(ctx, ADMIN_DESBLOQUEO, "critico", "root", 0, f"objetivo={usuario} (uid {uid}) bloqueo levantado", ahora)
    _decir(f"Bloqueo de {usuario} levantado.", error=False)
    return 0


def _contar_sesiones(con, usuario: str, ahora: float) -> int:
    """Sesiones abiertas y no caducadas del usuario (solo cuenta; no renueva ni borra nada)."""
    try:
        return con.execute(
            "SELECT COUNT(*) FROM sesiones WHERE usuario = ?1 AND ultima_actividad <= ?2 AND creada <= ?2 "
            "AND ?2 - ultima_actividad <= ?3 AND ?2 - creada <= ?4",
            (usuario, float(ahora), sesiones.INACTIVIDAD, sesiones.MAXIMO_ABSOLUTO)).fetchone()[0]
    except sqlite3.Error:
        raise ErrorEstadoAuth(store._MENSAJE_AUTH) from None


def _estado_de(ctx: Contexto, usuario: str, ahora: float) -> str:
    try:
        cred = credenciales.leer(ctx.directorio, usuario, ctx.uid_esperado)
        tiene, cambiar = "si", "si" if cred.debe_cambiar else "no"
    except ErrorCredenciales as e:
        tiene, cambiar = ("no", "-") if e.no_existe else ("ilegible", "?")
    b = modulo_login.estado_bloqueo(ctx.con, usuario, ahora)
    return "\n".join([
        f"{usuario}:",
        f"  credenciales: {tiene}",
        f"  debe_cambiar: {cambiar}",
        f"  fallos: {b.fallos}",
        f"  bloqueos: {b.bloqueos}",
        f"  bloqueado hasta: {_hora_utc(b.bloqueado_hasta) if b.bloqueado else 'no bloqueado'}",
        f"  sesiones abiertas: {_contar_sesiones(ctx.con, usuario, ahora)}",
    ])


@_seguro
def admin_estado(ctx: Contexto, usuario: str | None = None) -> int:
    """Solo lectura (como show o verificar-auditoria, no se audita). Nunca muestra secretos, hashes ni tokens."""
    ahora = ctx.reloj()
    if usuario is not None:
        if _objetivo(ctx, usuario) is None:
            return 1
        usuarios = [usuario]
    else:
        usuarios = credenciales.listar(ctx.directorio, ctx.uid_esperado)
        if not usuarios:
            print("No hay usuarios con credenciales.")
            return 0
    for u in usuarios:
        print(_estado_de(ctx, u, ahora))
    return 0
