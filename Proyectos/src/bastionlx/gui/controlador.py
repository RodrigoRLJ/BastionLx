"""Controlador de la GUI (Fase 5, bloque 5.2) SIN Tkinter: decide la pantalla siguiente a partir de resultados.

Las vistas solo pintan y reenvian eventos; aqui esta la maquina de estados. Los metodos que llaman al nucleo
bloquean y se ejecutan en el hilo de trabajo (trabajo.py); tick() es barato y sin red (no llama al nucleo).

Fail-closed: ante cualquier excepcion inesperada se descarta el token y se vuelve al login con un mensaje
generico (sin traza, sin texto de la excepcion).
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from bastionlx.gui import estado as estado_mod
from bastionlx.gui.cliente import ClienteNucleo, ErrorCliente, SinSesion, sanear
from bastionlx.gui.cliente_totp import RespuestaTotp

LOGIN = "login"
RESTRINGIDA = "restringida"
PRINCIPAL = "principal"

TIMEOUT_CIERRE = 5.0
MSG_CADUCADA = "Sesion caducada"
MSG_CERRADA = "Sesion cerrada"
MSG_SIN_SESION = "Sesion caducada o cerrada: entra de nuevo"
MSG_CLAVE_CAMBIADA = "Contrasena cambiada. Entra de nuevo."
MSG_TOTP_REINICIADO = "TOTP reiniciado. Entra de nuevo con el codigo nuevo."
MSG_TOTP_ERROR_POSTERIOR = ("El nucleo guardo el secreto TOTP nuevo pero informo de un fallo despues: entra de nuevo "
                            "con el codigo nuevo y, si hace falta, cierra tus sesiones (logout --todas)")
MSG_INESPERADO ="Error inesperado: se ha cerrado la sesion. Entra de nuevo."
MSG_CIERRE_NO_CONFIRMADO = "No se pudo confirmar el cierre en el nucleo; la sesion local se ha descartado"


@dataclass(frozen=True)
class Transicion:
    pantalla: str
    mensaje: str = ""
    valor: Any = None
    exito: bool = False


def formatear_cuenta(inactividad: int, maximo: int) -> str:
    return (f"Inactividad: {inactividad // 60:02d}:{inactividad % 60:02d}  "
            f"Maximo: {maximo // 3600}:{maximo % 3600 // 60:02d}:{maximo % 60:02d}")


def _seguro(fn):
    def envoltorio(self, *args, **kwargs):
        try:
            return fn(self, *args, **kwargs)
        except Exception:
            self.estado.cerrar()
            self.pantalla = LOGIN
            return Transicion(LOGIN, MSG_INESPERADO)
    envoltorio.__name__ = fn.__name__
    envoltorio.__doc__ = fn.__doc__
    return envoltorio


class Controlador:
    def __init__(self, cliente: ClienteNucleo, estado: estado_mod.EstadoSesion | None = None,
                 reloj: Callable[[], float] = time.monotonic):
        self.cliente = cliente
        self.estado = estado if estado is not None else estado_mod.EstadoSesion()
        self.reloj = reloj
        self.pantalla = LOGIN

    def __repr__(self) -> str:
        return f"Controlador(pantalla={self.pantalla!r})"

    __str__ = __repr__

    # ------------------------------------------------------------------ utilidades

    def _al_login(self, mensaje: str) -> Transicion:
        self.estado.cerrar()
        self.pantalla = LOGIN
        return Transicion(LOGIN, mensaje)

    def _pantalla_de_sesion(self) -> str:
        return RESTRINGIDA if self.estado.restringida else PRINCIPAL

    def _cierre_silencioso(self, token: str) -> None:
        """Mejor esfuerzo: no deja una sesion huerfana en el nucleo. Cualquier error se ignora."""
        try:
            self.cliente.logout(token, timeout=TIMEOUT_CIERRE)
        except Exception:
            pass

    # ------------------------------------------------------------------ login

    def fallo_inesperado(self) -> Transicion:
        """Excepcion inesperada en el hilo de trabajo o en Tk: se descarta el token (fail-closed)."""
        return self._al_login(MSG_INESPERADO)

    @_seguro
    def iniciar_sesion(self, clave: str, codigo: str) -> Transicion:
        self.estado.cerrar()
        try:
            token = self.cliente.login(clave, codigo)
        except ErrorCliente as e:  # credenciales, bloqueo, sudo, tiempo...: texto del nucleo ya saneado
            return self._al_login(str(e))
        try:
            datos = self.cliente.sesion(token)
            self.estado.abrir(token, datos, self.reloj())
        except SinSesion:
            return self._al_login(MSG_SIN_SESION)
        except Exception as e:
            self._cierre_silencioso(token)
            self.estado.cerrar()
            if isinstance(e, ErrorCliente):
                return self._al_login(str(e))
            raise
        finally:
            token = ""
        self.pantalla = self._pantalla_de_sesion()
        return Transicion(self.pantalla, exito=True)

    # ------------------------------------------------------------------ acciones con sesion

    @_seguro
    def ejecutar_accion(self, accion: Callable[[ClienteNucleo, str], Any], refrescar: bool = False) -> Transicion:
        """Punto comun de los bloques 5.3 a 5.6: accion(cliente, token) -> valor. Si sale bien aplica tocar() y,
        con refrescar=True, ajusta la cuenta atras con `sesion --json`. SinSesion vuelve al login; sudo y tiempo
        agotado dejan la pantalla; otros ErrorCliente se muestran sin salir. Lo inesperado cierra la sesion."""
        if not self.estado.abierta:
            return self._al_login(MSG_SIN_SESION)
        try:
            valor = accion(self.cliente, self.estado.token)
            if not self.estado.abierta:  # caducada en local mientras se esperaba
                return self._al_login(MSG_CADUCADA)
            self.estado.tocar(self.reloj())
            if refrescar:
                self.estado.actualizar_desde(self.cliente.sesion(self.estado.token), self.reloj())
        except SinSesion:
            return self._al_login(MSG_SIN_SESION)
        except ErrorCliente as e:  # incluye SudoNoDisponible y TiempoAgotado: mensaje y se mantiene la pantalla
            return Transicion(self.pantalla, str(e))
        self.pantalla = self._pantalla_de_sesion()
        return Transicion(self.pantalla, valor=valor, exito=True)

    @_seguro
    def cambiar_clave(self, actual: str, nueva: str, repeticion: str) -> Transicion:
        if not self.estado.abierta:
            return self._al_login(MSG_SIN_SESION)
        try:
            r = self.cliente.cambiar_clave(self.estado.token, actual, nueva, repeticion)
        except SinSesion:
            return self._al_login(MSG_SIN_SESION)
        except ErrorCliente as e:
            return Transicion(self.pantalla, str(e))
        if r.get("estado") == "ok":  # el nucleo ya cerro todas las sesiones
            return self._al_login(MSG_CLAVE_CAMBIADA)
        self.estado.tocar(self.reloj())
        return Transicion(self.pantalla, sanear(r.get("motivo", "")) or "No se pudo cambiar la contrasena")

    @_seguro
    def totp_paso(self, paso: Callable[[ClienteNucleo, str], Any]) -> Transicion:
        """Un paso del dialogo interactivo de totp-reiniciar (bloque 5.6): paso(cliente, token) -> valor. Como
        ejecutar_accion (SinSesion vuelve al login; otros ErrorCliente se muestran sin salir) y ademas: una
        RespuestaTotp `ok` (el nucleo cerro todas las sesiones) o `error` (secreto guardado, fallo posterior) descarta
        el token y vuelve al login con el mensaje correspondiente."""
        if not self.estado.abierta:
            return self._al_login(MSG_SIN_SESION)
        try:
            valor = paso(self.cliente, self.estado.token)
        except SinSesion:
            return self._al_login(MSG_SIN_SESION)
        except ErrorCliente as e:
            return Transicion(self.pantalla, str(e))
        if isinstance(valor, RespuestaTotp) and valor.estado in ("ok", "error"):
            return self._al_login(MSG_TOTP_REINICIADO if valor.estado == "ok" else MSG_TOTP_ERROR_POSTERIOR)
        if not self.estado.abierta:
            return self._al_login(MSG_CADUCADA)
        self.estado.tocar(self.reloj())
        return Transicion(self._pantalla_de_sesion(), valor=valor, exito=True)

    @_seguro
    def cerrar_sesion(self, todas: bool = False) -> Transicion:
        """Siempre descarta el token local, haya o no confirmacion del nucleo."""
        token = self.estado.token
        if not token:
            return self._al_login(MSG_CERRADA)
        try:
            self.cliente.logout(token, todas=todas)
        except SinSesion:
            return self._al_login(MSG_CERRADA)
        except ErrorCliente:
            return self._al_login(MSG_CIERRE_NO_CONFIRMADO)
        finally:
            token = ""
        return self._al_login(MSG_CERRADA)

    def cerrar_ventana(self) -> None:
        """Logout con plazo corto si hay sesion; en cualquier caso se borra el token."""
        try:
            token = self.estado.token
            if token:
                self._cierre_silencioso(token)
        finally:
            self.estado.cerrar()
            self.pantalla = LOGIN

    # ------------------------------------------------------------------ cuenta atras local (sin red)

    def tick(self) -> Transicion | None:
        """Llamado cada segundo desde Tk. Si la cuenta atras local llega a cero descarta el token (el nucleo la
        habria rechazado igualmente). No llama al nucleo."""
        if self.estado.caducada(self.reloj()):
            return self._al_login(MSG_CADUCADA)
        return None

    def texto_cuenta(self) -> str:
        return formatear_cuenta(*self.estado.restante(self.reloj()))
