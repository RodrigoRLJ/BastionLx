"""Cliente del nucleo para la GUI (Fase 5, bloque 5.2): envoltorio de subprocess SIN Tkinter.

La orden es siempre [SUDO, "-n", "--", ENVOLTORIO, subcomando, ...opciones]: lista de argumentos (nunca shell),
rutas absolutas, entorno minimo y cwd fijo. El token, las contrasenas y los codigos van SOLO por stdin (el token
es la primera linea con --token-stdin); jamas en argumentos ni en el entorno.

Los errores son clases con un mensaje para mostrar al usuario, sin secretos. Todo texto que llega del nucleo o de
terceros (stderr, motivos) se trata como texto: se sanea (sin caracteres de control ni saltos de linea) y se recorta.

Clasificacion de errores (LC_ALL=C: los mensajes de sudo salen en ingles):
- sudo -n: "a password is required", "a terminal is required", "is not allowed", "not in the sudoers",
  "may not run sudo" -> SudoNoDisponible (falta el sudoers restringido).
- nucleo (auth_cmd.py): "no hay sesion" (MSG_SESION) -> SinSesion; "credenciales incorrectas" (MSG_CRED) ->
  CredencialesIncorrectas; "cuenta bloqueada hasta HH:MM UTC" -> CuentaBloqueada.
- totp-reiniciar es INTERACTIVO (el secreto sale antes de pedir los codigos): lo lleva DialogoTotp (cliente_totp.py),
  con Popen inyectable, plazo total de 300 s, hilo lector y limpieza siempre (ver su docstring).
- TimeoutExpired del ejecutor -> TiempoAgotado. Cualquier otro codigo distinto de 0 -> ErrorNucleo con el mensaje
  saneado. Salida que no cumple el formato documentado (docs/formato-json.md) -> SalidaInvalida.
"""

import json
import re
import subprocess
import time
import unicodedata
from collections.abc import Callable, Sequence

SUDO = "/usr/bin/sudo"
ENVOLTORIO = "/opt/bastionlx/bin/bastionlx-env"
ENTORNO = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
DIRECTORIO = "/"
TIMEOUT_DEFECTO = 30.0
TIMEOUT_MAXIMO = 600.0
MAX_MENSAJE = 200

# Misma expresion que usa bastionado/sesiones.py (_RE_TOKEN).
_RE_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,128}")
_RE_BLOQUEO = re.compile(r"cuenta bloqueada(?: hasta \d{2}:\d{2} UTC)?", re.IGNORECASE)

SUBCOMANDOS = frozenset({
    "login", "logout", "sesion", "cambiar-clave", "totp-reiniciar", "init-baseline", "scan", "show",
    "verificar-auditoria", "pendientes", "ver", "aprobar", "rechazar", "resolver", "revisar", "liberar", "terminar",
    "auditoria",
})
_BANDERAS = frozenset({"--json", "--todas", "--ejecutada", "--no-ejecutada"})
_CON_VALOR = frozenset({"--motivo", "--desde", "--regla", "--limite"})
_PALABRAS = frozenset({"baseline", "hallazgos"})  # argumento posicional de `show` (coincidencia exacta)

MSG_SIN_SESION = "Sesion caducada o cerrada: entra de nuevo"
MSG_SUDO = ("No se puede usar sudo sin contrasena para bastionlx: falta el sudoers restringido "
            "(despliegue/03-instalar-sudoers.sh)")
_PATRONES_SUDO = ("a password is required", "a terminal is required", "is not allowed", "not in the sudoers",
                  "may not run sudo", "no tty present")


class ErrorCliente(Exception):
    """Base. El mensaje es para mostrar al usuario y nunca lleva secretos."""

    def __init__(self, mensaje: str):
        super().__init__(mensaje)
        self.mensaje = mensaje

    def __str__(self) -> str:
        return self.mensaje


class SinSesion(ErrorCliente):
    """El nucleo no reconoce la sesion: la interfaz vuelve al login."""


class CredencialesIncorrectas(ErrorCliente):
    pass


class CuentaBloqueada(ErrorCliente):
    pass


class SudoNoDisponible(ErrorCliente):
    pass


class TiempoAgotado(ErrorCliente):
    pass


class SalidaInvalida(ErrorCliente):
    pass


class ErrorNucleo(ErrorCliente):
    pass


class EntradaInvalida(ErrorCliente):
    """Argumento rechazado antes de ejecutar nada."""


def sanear(texto, limite: int = MAX_MENSAJE) -> str:
    """Texto de terceros -> una linea sin caracteres de control, recortada."""
    s = "".join(" " if (unicodedata.category(c)[0] == "C" or unicodedata.category(c) in ("Zl", "Zp")) else c
                for c in str(texto))
    s = " ".join(s.split())
    return s if len(s) <= limite else s[:limite - 3] + "..."


def _sin_secretos(texto: str, secretos: Sequence[str]) -> str:
    for s in secretos:
        if isinstance(s, str) and len(s) >= 4:
            texto = texto.replace(s, "***")
    return texto


def ejecutor_real(orden: list[str], entrada: str, timeout: float) -> tuple[int, str, str]:
    """Ejecutor por defecto: subprocess.run sin shell, entorno minimo, stdin por input=. Los tests inyectan otro."""
    r = subprocess.run(orden, input=entrada, capture_output=True, text=True, errors="replace",
                       timeout=timeout, cwd=DIRECTORIO, env=dict(ENTORNO), shell=False, check=False)
    return r.returncode, r.stdout or "", r.stderr or ""


def _linea_valida(valor) -> str:
    if not isinstance(valor, str) or any(c in valor for c in "\n\r\0"):
        raise EntradaInvalida("dato no valido para el nucleo")
    return valor


def _token_valido(token) -> str:
    if not isinstance(token, str) or not _RE_TOKEN.fullmatch(token):
        raise EntradaInvalida("token de sesion no valido")
    return token


def _valor_opcion(valor) -> str:
    if (not isinstance(valor, str) or not valor or len(valor) > 500
            or any(unicodedata.category(c)[0] == "C" for c in valor)):
        raise EntradaInvalida("valor de opcion no valido")
    return valor


def validar_argumentos(argumentos: Sequence) -> list[str]:
    """Banderas y palabras conocidas, IDs numericos (> 0) y opciones con valor (se emiten como --opcion=valor, de modo que el
    valor nunca se interpreta como opcion). Cualquier otra cosa se rechaza."""
    if isinstance(argumentos, str):
        raise EntradaInvalida("argumentos no validos")
    salida: list[str] = []
    it = iter(argumentos)
    for a in it:
        if isinstance(a, bool):
            raise EntradaInvalida("argumento no valido")
        if isinstance(a, int):
            a = str(a)
        if not isinstance(a, str):
            raise EntradaInvalida("argumento no valido")
        if a in _BANDERAS or a in _PALABRAS:
            salida.append(a)
        elif a in _CON_VALOR:
            valor = _valor_opcion(next(it, None))
            if a == "--limite" and not (valor.isascii() and valor.isdigit() and len(valor) <= 6):
                raise EntradaInvalida("valor de opcion no valido")
            salida.append(f"{a}={valor}")
        elif a.isascii() and a.isdigit() and len(a) <= 9 and int(a) > 0:
            salida.append(str(int(a)))
        else:
            raise EntradaInvalida("argumento no valido")
    return salida


def _clasificar(codigo: int, stderr: str, secretos: Sequence[str] = ()) -> ErrorCliente:
    msg = sanear(_sin_secretos(sanear(stderr, 2000), secretos))
    bajo = msg.lower()
    if any(p in bajo for p in _PATRONES_SUDO):
        return SudoNoDisponible(MSG_SUDO)
    if "no hay sesion" in bajo:
        return SinSesion(MSG_SIN_SESION)
    if "credenciales incorrectas" in bajo:
        return CredencialesIncorrectas("credenciales incorrectas")
    m = _RE_BLOQUEO.search(msg)
    if m:
        return CuentaBloqueada(m.group(0))
    return ErrorNucleo(msg or f"error del nucleo (codigo {codigo})")


class ClienteNucleo:
    def __init__(self, ejecutor: Callable[[list[str], str, float], tuple[int, str, str]] = ejecutor_real, *,
                 fabrica_procesos: Callable[[list[str]], object] | None = None,
                 reloj: Callable[[], float] = time.monotonic, ajustes_totp: dict | None = None):
        self._ejecutor = ejecutor
        self._fabrica = fabrica_procesos  # None: Popen real (cliente_totp.proceso_real)
        self._reloj = reloj
        self._ajustes_totp = dict(ajustes_totp or {})

    def __repr__(self) -> str:
        return "ClienteNucleo()"

    __str__ = __repr__

    # ------------------------------------------------------------------ nivel bajo

    def _lanzar(self, subcomando: str, opciones: list[str], lineas: list[str], timeout, secretos) -> tuple:
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not 0 < timeout <= TIMEOUT_MAXIMO):
            raise EntradaInvalida("tiempo maximo no valido")
        orden = [SUDO, "-n", "--", ENVOLTORIO, subcomando, *opciones]
        entrada = "".join(_linea_valida(x) + "\n" for x in lineas)
        try:
            codigo, salida, error = self._ejecutor(orden, entrada, float(timeout))
        except subprocess.TimeoutExpired:
            raise TiempoAgotado("El nucleo no respondio a tiempo") from None
        except OSError:
            raise ErrorNucleo("No se pudo ejecutar sudo") from None
        if not isinstance(codigo, int) or not isinstance(salida, str) or not isinstance(error, str):
            raise SalidaInvalida("respuesta del ejecutor no valida")
        if codigo != 0:  # los fallos de sudo y de sesion son comunes a todo comando
            e = _clasificar(codigo, error, secretos)
            if isinstance(e, (SudoNoDisponible, SinSesion)):
                raise e
        return codigo, salida, error

    def ejecutar(self, subcomando: str, argumentos: Sequence = (), token: str | None = None,
                 lineas_extra: Sequence[str] = (), timeout: float = TIMEOUT_DEFECTO) -> tuple[int, str, str]:
        """Devuelve (codigo, stdout, stderr). Solo lanza SudoNoDisponible, SinSesion, TiempoAgotado y errores de
        validacion: el resto de codigos distintos de 0 los interpreta el llamador (p. ej. scan)."""
        if subcomando not in SUBCOMANDOS or subcomando == "login":  # login solo por el metodo login()
            raise EntradaInvalida("subcomando no permitido")
        opciones = validar_argumentos(argumentos)
        lineas = list(lineas_extra)
        if token is not None:
            opciones.append("--token-stdin")
            lineas.insert(0, _token_valido(token))
        secretos = [x for x in lineas if isinstance(x, str)]
        return self._lanzar(subcomando, opciones, lineas, timeout, secretos)

    def ejecutar_json(self, subcomando: str, argumentos: Sequence = (), token: str | None = None,
                      lineas_extra: Sequence[str] = (), timeout: float = TIMEOUT_DEFECTO,
                      codigos_ok: Sequence[int] = (0,)):
        """Como ejecutar, pero stdout debe ser UN documento JSON (una linea). Un codigo fuera de codigos_ok es un
        error clasificado."""
        codigo, salida, error = self.ejecutar(subcomando, argumentos, token, lineas_extra, timeout)
        if codigo not in codigos_ok:
            raise _clasificar(codigo, error, [x for x in lineas_extra if isinstance(x, str)] + [token or ""])
        return _un_json(salida)

    # ------------------------------------------------------------------ nivel alto

    def login(self, clave: str, codigo: str, timeout: float = TIMEOUT_DEFECTO) -> str:
        c, salida, error = self._login(clave, codigo, timeout)
        if c != 0:
            raise _clasificar(c, error, (clave, codigo))
        lineas = salida.splitlines()
        if len(lineas) != 1 or not _RE_TOKEN.fullmatch(lineas[0].strip()):
            raise SalidaInvalida("El nucleo devolvio una respuesta de login no valida")
        return lineas[0].strip()

    def _login(self, clave: str, codigo: str, timeout: float):
        orden_lineas = [_linea_valida(clave), _linea_valida(codigo)]
        return self._lanzar("login", ["--token"], orden_lineas, timeout, orden_lineas)

    def sesion(self, token: str, timeout: float = TIMEOUT_DEFECTO) -> dict:
        datos = self.ejecutar_json("sesion", ("--json",), token, timeout=timeout)
        if (not isinstance(datos, dict) or not isinstance(datos.get("usuario"), str)
                or not isinstance(datos.get("restringida"), bool)):
            raise SalidaInvalida("El nucleo devolvio datos de sesion no validos")
        return datos

    def logout(self, token: str, todas: bool = False, timeout: float = TIMEOUT_DEFECTO) -> None:
        codigo, _, error = self.ejecutar("logout", ("--todas",) if todas else (), token, timeout=timeout)
        if codigo != 0:
            raise _clasificar(codigo, error, [token])

    def cambiar_clave(self, token: str, actual: str, nueva: str, repeticion: str,
                      timeout: float = TIMEOUT_DEFECTO) -> dict:
        lineas = (actual, nueva, repeticion)
        codigo, salida, error = self.ejecutar("cambiar-clave", (), token, lineas, timeout)
        secretos = [token, *lineas]
        if not salida.strip():
            if codigo != 0:
                raise _clasificar(codigo, error, secretos)
            raise SalidaInvalida("El nucleo no devolvio respuesta")
        datos = _un_json(salida)
        estado = datos.get("estado") if isinstance(datos, dict) else None
        if estado == "ok" and codigo == 0:
            return {"estado": "ok"}
        if estado == "error" and isinstance(datos.get("motivo"), str):
            return {"estado": "error", "motivo": sanear(_sin_secretos(datos["motivo"], secretos))}
        raise SalidaInvalida("El nucleo devolvio una respuesta no valida")

    def totp_reiniciar(self):
        """Dialogo interactivo de `totp-reiniciar --token-stdin`: no lanza nada hasta DialogoTotp.iniciar()."""
        from bastionlx.gui import cliente_totp  # perezoso: cliente_totp importa este modulo
        return cliente_totp.DialogoTotp(self._fabrica or cliente_totp.proceso_real, self._reloj,
                                        **self._ajustes_totp)


def _un_json(salida: str):
    lineas = salida.splitlines()
    if len(lineas) != 1 or not lineas[0].strip():
        raise SalidaInvalida("El nucleo devolvio una salida no valida")
    try:
        return json.loads(lineas[0])
    except ValueError:
        raise SalidaInvalida("El nucleo devolvio una salida que no es JSON") from None
