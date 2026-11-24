"""Puerta unica de sesion de la zona de administracion (plan Fase 4, bloque 4.5; 2.2, 2.7 y 2.11).

cli.main ejecuta la puerta lo PRIMERO de la zona de administracion: despues de roles.comprobar_admin y antes
de despachar el subcomando. La logica esta invertida: lo que se puede hacer SIN sesion es una lista cerrada
(SIN_SESION; mas los comandos de root directo, que ni siquiera llegan aqui) y todo lo demas pasa por la puerta.
Un subcomando que no esta en SIN_SESION ni en CON_SESION se NIEGA (fail-closed): hay que clasificarlo a
proposito. Un test recorre el parser real y falla si queda alguno sin clasificar.

Sesion restringida (debe_cambiar): solo valen los comandos de PERMITIDOS_RESTRINGIDA; el resto se niega con un
mensaje que remite a cambiar-clave.

Cada rechazo (sin sesion, caducada, restringida, o no verificable) se audita y alerta como SESION-RECHAZADA
(sospechoso), como mucho una entrada por uid cada 5 minutos (store.rechazo_a_auditar); el rechazo en si se
aplica siempre. Nunca va al log ningun dato sensible (ni siquiera el token).

NO hay interruptor para desactivar la autenticacion: el autenticador permisivo de los tests vive solo en
tests/conftest.py y esta clase no lee configuracion, entorno ni argumentos para decidir si exige sesion.
Cualquier error inesperado en la puerta niega el comando (codigo 1, sin traceback).
"""
import sys
from dataclasses import dataclass
from typing import Callable

from bastionlx.baseline import store
from bastionlx.bastionado import auth_cmd, sesiones
from bastionlx.bastionado.roles import Admin

# Sin sesion: empleados sin privilegios (solicitar, estado) y login (es lo que crea la sesion).
SIN_SESION = ("solicitar", "estado", "login")
# Con sesion: toda la zona de administracion.
CON_SESION = ("init-baseline", "scan", "show", "verificar-auditoria", "pendientes", "ver", "aprobar", "rechazar",
              "resolver", "revisar", "liberar", "terminar", "logout", "sesion", "cambiar-clave", "totp-reiniciar",
              "auditoria")
# Con sesion restringida (debe_cambiar) solo estos (los que ya permitia el bloque 4.4).
PERMITIDOS_RESTRINGIDA = ("logout", "sesion", "cambiar-clave")
# Comandos que no admiten --token-stdin. Vacia desde la Fase 5 (5.1): cambiar-clave y totp-reiniciar tienen un
# dialogo por stdin para la GUI. Se mantiene para que anadir uno que lo rechace siga siendo una decision explicita.
SIN_TOKEN = ()

MSG_RESTRINGIDA = "debes cambiar la clave: ejecuta cambiar-clave"
MSG_SIN_CLASIFICAR = "comando sin clasificar en la puerta de sesion: se niega"


@dataclass(frozen=True)
class Permiso:
    """Resultado de una puerta que deja pasar. `sesion` es la sesion ya validada (None si el comando no la
    necesita o si el autenticador no la evalua)."""
    sesion: auth_cmd.ResultadoSesion | None = None


class Autenticador:
    """Interfaz (como Aprobador): decide si `admin` puede ejecutar el subcomando de `args`. Devuelve un Permiso,
    o None si lo niega (el mensaje ya se ha mostrado; quien llama sale con 1)."""

    def exigir(self, args, admin: Admin) -> Permiso | None:
        raise NotImplementedError


def clasificar(cmd: str) -> str | None:
    """"sin-sesion", "con-sesion" o None (sin clasificar: se niega)."""
    if cmd in SIN_SESION:
        return "sin-sesion"
    if cmd in CON_SESION:
        return "con-sesion"
    return None


class AutenticadorSesion(Autenticador):
    """La implementacion real. `fabrica_contexto()` devuelve un auth_cmd.Contexto (base y directorio reales)."""

    def __init__(self, fabrica_contexto: Callable[[], auth_cmd.Contexto]):
        self._fabrica = fabrica_contexto

    def exigir(self, args, admin: Admin) -> Permiso | None:
        cmd = getattr(args, "cmd", None)
        clase = clasificar(cmd) if isinstance(cmd, str) else None
        if clase is None:
            print(f"Error: {MSG_SIN_CLASIFICAR}", file=sys.stderr)
            return None
        if clase == "sin-sesion":
            return Permiso()
        ctx = None
        try:
            ctx = self._fabrica()
            return self._con_sesion(ctx, cmd, getattr(args, "token_stdin", False) is True, admin)
        except KeyboardInterrupt:
            print("Cancelado.", file=sys.stderr)
            return None
        except Exception:  # base bloqueada o corrupta, fila rara, reloj incoherente, fallo inesperado: se niega
            print(f"Error: {auth_cmd.MSG_GENERICO}", file=sys.stderr)
            if ctx is not None:
                self._auditar_rechazo(ctx, admin, cmd, "no verificable", "-", self._hora(ctx))
            return None
        finally:
            if ctx is not None:
                try:
                    ctx.con.close()
                except Exception:
                    pass

    @staticmethod
    def _hora(ctx: auth_cmd.Contexto) -> float:
        try:
            return ctx.reloj()
        except Exception:
            return 0.0

    def _con_sesion(self, ctx: auth_cmd.Contexto, cmd: str, token_stdin: bool, admin: Admin) -> Permiso | None:
        ahora = ctx.reloj()
        r = auth_cmd.obtener_sesion(ctx, admin, ahora, token_stdin, renovar=False)  # la unica evaluacion
        donde = self._donde(ctx, r)
        if auth_cmd.reaccionar_sesion(ctx, admin, r, ahora) is None:
            self._auditar_rechazo(ctx, admin, cmd, "caducada" if r.estado == "caducada" else "sin sesion", donde, ahora)
            return None
        if r.sesion.restringida and cmd not in PERMITIDOS_RESTRINGIDA:
            print(f"Error: {MSG_RESTRINGIDA}", file=sys.stderr)
            self._auditar_rechazo(ctx, admin, cmd, "restringida", donde, ahora)
            return None
        # solo un comando permitido renueva la inactividad (una vez); si la renovacion falla, se niega
        renovada = sesiones.renovar_sesion(ctx.con, r.sesion.id, ahora)
        if renovada.estado != "valida":
            print(f"Error: {auth_cmd.MSG_SESION}", file=sys.stderr)
            self._auditar_rechazo(ctx, admin, cmd, "caducada" if renovada.estado == "caducada" else "sin sesion",
                                  donde, ahora)
            return None
        return Permiso(auth_cmd.ResultadoSesion("valida", r.modo, renovada.sesion, r.tty_ctime_ns, r.token))

    @staticmethod
    def _donde(ctx: auth_cmd.Contexto, r: auth_cmd.ResultadoSesion) -> str:
        if r.modo == "token":
            return "modo token"
        term = auth_cmd._terminal(ctx)
        return f"terminal {term[0]}" if term else "sin terminal"

    @staticmethod
    def _auditar_rechazo(ctx: auth_cmd.Contexto, admin: Admin, cmd: str, motivo: str, donde: str, ahora: float) -> None:
        """SESION-RECHAZADA (sospechoso), limitada a una entrada por uid cada 5 minutos. Si el limite no esta
        disponible se audita sin limitar. Mejor esfuerzo: nunca impide el rechazo."""
        try:
            if not store.rechazo_a_auditar(ctx.con, admin.uid, ahora):
                return
        except Exception:
            pass
        try:
            auth_cmd._emitir(ctx, auth_cmd.SESION_RECHAZADA, "sospechoso", admin.nombre, admin.uid,
                             f"comando={cmd} motivo={motivo} {donde}", ahora)
        except Exception:
            pass
