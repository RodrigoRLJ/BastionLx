"""Logica de la pestana Cuenta (Fase 5, bloque 5.6) SIN Tkinter: se prueba sin pantalla.

Cuatro cosas, todas por accion explicita del usuario (no hay llamadas periodicas ni al abrir la pestana: cada
llamada autenticada renueva la inactividad en el nucleo):
- Estado de la sesion: `sesion --json` y estado.actualizar_desde (los plazos son los reales del nucleo).
- Cambiar contrasena: reutiliza Controlador.cambiar_clave (el mismo flujo que la pantalla restringida de 5.2).
- Reiniciar TOTP: dialogo de dos pasos sobre cliente_totp.DialogoTotp (proceso interactivo). El secreto nuevo vive
  solo en un Secreto dentro de ModeloTotp mientras el dialogo esta abierto y se sobrescribe al cerrar, cancelar,
  vencer el plazo o terminar. Nunca se copia, se registra ni se guarda.
- Cerrar sesion y cerrar todas: son las funciones de la barra superior (las pasa la vista, no se duplican).

EXCLUSION: mientras el dialogo TOTP esta abierto la aplicacion esta RESERVADA (anfitrion.reservar()): ninguna otra
llamada al nucleo (de esta o de otra pestana) se acepta; solo los pasos del propio dialogo (totp_paso), que usan el
hilo de trabajo de uno en uno. Al cerrar el dialogo se libera la reserva.

El `anfitrion` es la Aplicacion (o un doble en los tests): ejecutar_accion, cambiar_clave, totp_paso, reservar,
liberar y controlador (con .estado, .reloj y .cliente).
"""

import re
from collections.abc import Callable

from bastionlx.gui.cliente import SalidaInvalida, sanear
from bastionlx.gui.cliente_totp import INTENTOS_TOTP, PLAZO_TOTP, RespuestaTotp, ResultadoAborto, Secreto
from bastionlx.gui.controlador import PRINCIPAL, formatear_cuenta

RE_CODIGO = re.compile(r"[0-9]{6}")
MAX_MENSAJE = 300

POLITICA = ("Politica de contrasena: de 12 a 128 caracteres, ASCII imprimible sin espacios, al menos 2 mayusculas, "
            "2 minusculas, 2 numeros y 2 especiales.")
AVISO_CUENTA_ATRAS = ("La cuenta atras de la barra superior es local y solo orientativa: la verdad la tiene el "
                      "nucleo. Actualizar estado consulta los plazos reales (y renueva la inactividad).")
AVISO_SECRETO = ("Se muestra una sola vez. Anotalo en tu aplicacion de codigos y escribe aqui el codigo que genera.")
MSG_OCUPADO = "Hay otra operacion en curso: espera un momento"
MSG_DATOS_TOTP = "Escribe la contrasena actual y un codigo de 6 digitos"
MSG_CODIGO = "Escribe un codigo de 6 digitos"
MSG_NADA_CAMBIADO = "No se ha cambiado nada: tu secreto TOTP sigue siendo el de antes y la sesion sigue abierta."
MSG_DUDOSO = ("No se pudo confirmar en el nucleo, pero tu sesion sigue abierta, asi que lo normal es que no se haya "
              "cambiado nada. Si algo falla al entrar de nuevo, usa admin-reset desde root directo.")
MSG_DUDOSO_SIN_COMPROBAR = ("No se pudo confirmar el estado en el nucleo (no se ha comprobado la sesion). "
                            "Si algo falla al entrar de nuevo, usa admin-reset desde root directo")


def _entero(datos: dict, clave: str) -> int:
    v = datos.get(clave)
    if type(v) is not int or v < 0:
        raise SalidaInvalida("El nucleo devolvio datos de sesion no validos")
    return v


def accion_estado(estado, reloj: Callable[[], float]) -> Callable:
    """`sesion --json` y ajuste de la cuenta atras con los plazos reales. Devuelve el texto para mostrar."""
    def accion(cliente, token: str) -> str:
        datos = cliente.sesion(token)
        inactividad, maximo = _entero(datos, "segundos_inactividad_restantes"), _entero(datos, "segundos_maximo_restantes")
        estado.actualizar_desde(datos, reloj())
        return (f"Usuario: {sanear(datos['usuario'], 64)} - Sesion restringida: "
                f"{'si' if datos['restringida'] else 'no'} - {formatear_cuenta(inactividad, maximo)} (valores del nucleo)")
    return accion


class ModeloCuenta:
    def __init__(self, anfitrion, al_cambiar: Callable[[], None]):
        self._a = anfitrion
        self._notificar = al_cambiar
        self.mensaje = ""        # linea de estado de la pestana
        self.texto_estado = ""   # ultimo resultado de Actualizar estado
        self.mensaje_clave = ""  # error del dialogo de cambio de contrasena
        self.ocupado = False     # una llamada de esta pestana en curso
        self.externo = False     # otra llamada de la aplicacion en curso (la pone la ventana principal)
        self.activo = True
        self.totp: ModeloTotp | None = None

    def __repr__(self) -> str:
        return f"ModeloCuenta(activo={self.activo})"

    __str__ = __repr__

    def _cambio(self) -> None:
        if self.activo:  # con la vista destruida no se repinta
            self._notificar()

    def botones_activos(self) -> bool:
        return self.activo and not (self.ocupado or self.externo or self.totp is not None)

    def _fin(self, t) -> bool:
        """Comun a las llamadas de la pestana: False si la pantalla cambio (la vista ya no existe)."""
        self.ocupado = False
        if t.pantalla != PRINCIPAL:
            self.activo = False
            return False
        return True

    def _lanzar(self, lanzador: Callable[[Callable], bool], fin: Callable, aviso: str = "") -> bool:
        if not self.botones_activos():
            return False
        self.ocupado = True  # antes de lanzar: un ejecutor sincrono (tests) llama al callback dentro
        if aviso:
            self.mensaje = aviso
            self._cambio()

        def al_terminar(t) -> None:
            if self._fin(t):
                try:
                    fin(t)
                finally:
                    self._cambio()

        try:
            aceptada = lanzador(al_terminar)
        except Exception:
            self.ocupado = False
            raise
        if not aceptada:
            self.ocupado = False
            self.mensaje = MSG_OCUPADO
            self._cambio()
        return bool(aceptada)

    # ------------------------------------------------------------------ estado de la sesion

    def actualizar_estado(self) -> bool:
        c = self._a.controlador
        accion = accion_estado(c.estado, c.reloj)
        return self._lanzar(lambda fin: self._a.ejecutar_accion(accion, fin), self._fin_estado,
                            "Consultando el estado de la sesion...")

    def _fin_estado(self, t) -> None:
        if t.exito and isinstance(t.valor, str):
            self.texto_estado, self.mensaje = t.valor, ""
        else:
            self.mensaje = f"ERROR: {sanear(t.mensaje, MAX_MENSAJE) or 'no se pudo consultar la sesion'}"

    # ------------------------------------------------------------------ cambiar contrasena

    def cambiar_clave(self, actual: str, nueva: str, repeticion: str) -> bool:
        """Las tres contrasenas solo viajan hasta el controlador; aqui no se guardan ni se repiten."""
        self.mensaje_clave = ""
        return self._lanzar(lambda fin: self._a.cambiar_clave(actual, nueva, repeticion, fin), self._fin_clave,
                            "Cambiando la contrasena...")

    def _fin_clave(self, t) -> None:
        self.mensaje_clave = sanear(t.mensaje, MAX_MENSAJE) or "No se pudo cambiar la contrasena"
        self.mensaje = ""

    # ------------------------------------------------------------------ reiniciar TOTP

    def abrir_totp(self) -> "ModeloTotp | None":
        """Crea el modelo del dialogo y reserva la aplicacion; None si no se puede ahora."""
        if not self.botones_activos():
            return None
        m = ModeloTotp(self._a, self._cambio_totp)
        if not m.abrir():
            self.mensaje = MSG_OCUPADO
            self._cambio()
            return None
        self.totp = m
        self._cambio()
        return m

    def _cambio_totp(self) -> None:
        m = self.totp
        if m is not None and m.terminado:  # el dialogo acabo: la pestana recoge el mensaje final y se libera
            self.totp = None
            if m.activo:
                self.mensaje = m.final
        self._cambio()

    def cerrar(self) -> None:
        """La vista desaparece (cambio de pantalla o ventana): se aborta el dialogo TOTP si lo hay."""
        self.activo = False
        if self.totp is not None:
            self.totp.forzar_cierre()
            self.totp = None


class ModeloTotp:
    """Dialogo de reinicio de TOTP. paso: 0 cerrado, 1 contrasena y codigo, 2 secreto y confirmacion."""

    def __init__(self, anfitrion, al_cambiar: Callable[[], None]):
        self._a = anfitrion
        self._cambio = al_cambiar
        self.paso = 0
        self.mensaje = ""
        self.final = ""          # mensaje para la pestana al cerrarse el dialogo
        self.ocupado = False     # un paso en el hilo de trabajo
        self.terminado = False   # el dialogo debe cerrarse
        self.activo = True       # False si la pantalla cambio (login)
        self._secreto: Secreto | None = None
        self._nucleo = None      # cliente_totp.DialogoTotp
        self._abortando = False
        self._motivo = ""

    def __repr__(self) -> str:
        return f"ModeloTotp(paso={self.paso}, terminado={self.terminado})"

    __str__ = __repr__

    # -------------------------------------------------------------- consultas

    def secreto_visible(self) -> str:
        """El secreto solo existe en el paso 2 y mientras el dialogo esta abierto; despues, cadena vacia."""
        s = self._secreto
        return s.valor if (s is not None and self.paso == 2 and not self._abortando and not self.terminado) else ""

    def restante(self) -> int:
        """Segundos que quedan del plazo total (para la cuenta atras visible)."""
        if self._nucleo is None or self.paso != 2:
            return 0
        return int(-(-self._nucleo.restante() // 1))

    def intentos_restantes(self) -> int:
        return INTENTOS_TOTP - self._nucleo.intentos_usados if self._nucleo is not None else INTENTOS_TOTP

    def botones_activos(self) -> bool:
        return self.paso in (1, 2) and not (self.ocupado or self._abortando or self.terminado)

    # -------------------------------------------------------------- flujo

    def abrir(self) -> bool:
        if self.paso != 0 or self.terminado or not self._a.reservar():
            return False
        self.paso = 1
        return True

    def _lanzar(self, paso: Callable, fin: Callable) -> bool:
        self.ocupado = True  # antes de lanzar: un ejecutor sincrono (tests) llama al callback dentro
        try:
            aceptada = self._a.totp_paso(paso, fin)
        except Exception:
            self.ocupado = False
            raise
        if not aceptada:
            self.ocupado = False
        return bool(aceptada)

    def continuar(self, clave: str, codigo: str) -> bool:
        """Paso 1 -> 2: contrasena actual y codigo actual. Solo valida el formato; el nucleo decide el resto."""
        if self.paso != 1 or not self.botones_activos():
            return False
        if not clave or not isinstance(codigo, str) or not RE_CODIGO.fullmatch(codigo):
            self.mensaje = MSG_DATOS_TOTP
            self._cambio()
            return False

        def paso(cliente, token):
            self._nucleo = cliente.totp_reiniciar()
            return self._nucleo.iniciar(token, clave, codigo)

        self.mensaje = "Comprobando contrasena y codigo..."
        if not self._lanzar(paso, self._fin_iniciar):
            self.mensaje = MSG_OCUPADO
        self._cambio()
        return True

    def _fin_iniciar(self, t) -> None:
        self.ocupado = False
        if t.pantalla != PRINCIPAL:
            if isinstance(t.valor, Secreto):
                t.valor.borrar()
            self._soltar()
            return
        if t.exito and isinstance(t.valor, Secreto):
            self._secreto = t.valor
            if self._abortando:  # se cancelo mientras se esperaba el secreto
                self._abortar_ahora()
                return
            self.paso, self.mensaje = 2, AVISO_SECRETO
        else:
            self._nucleo = None  # el cliente ya limpio el proceso
            self.mensaje = sanear(t.mensaje, MAX_MENSAJE) or "No se pudo iniciar el reinicio de TOTP"
            if self._abortando:
                self._cerrar_dialogo(MSG_NADA_CAMBIADO)
                return
        self._cambio()

    def confirmar(self, codigo: str) -> bool:
        """Paso 2: un codigo de confirmacion (hasta 3 en total y dentro del plazo)."""
        if self.paso != 2 or not self.botones_activos():
            return False
        if not isinstance(codigo, str) or not RE_CODIGO.fullmatch(codigo):
            self.mensaje = MSG_CODIGO
            self._cambio()
            return False
        nucleo = self._nucleo
        self.mensaje = "Comprobando el codigo..."
        if not self._lanzar(lambda cliente, token: nucleo.confirmar(codigo), self._fin_confirmar):
            self.mensaje = MSG_OCUPADO
        self._cambio()
        return True

    def _fin_confirmar(self, t) -> None:
        self.ocupado = False
        if t.pantalla != PRINCIPAL:  # ok o error posterior (login con mensaje) o SinSesion
            self._soltar()
            return
        r = t.valor if t.exito else None
        if self._abortando:
            self._abortar_ahora()
        elif isinstance(r, RespuestaTotp) and r.estado == "codigo_incorrecto":
            self.mensaje = f"Codigo incorrecto. Intentos restantes: {r.intentos_restantes}"
            self._cambio()
        elif isinstance(r, RespuestaTotp) and r.estado == "abortado":
            self._cerrar_dialogo("Se agotaron los intentos. " + MSG_NADA_CAMBIADO)
        else:  # error del cliente (plazo, salida invalida, proceso muerto...): se aborta SIEMPRE
            self._abortar(sanear(t.mensaje, MAX_MENSAJE) or "Error inesperado")

    # -------------------------------------------------------------- abortar

    def cancelar(self) -> None:
        """Cancelar, Escape y cerrar el dialogo."""
        self._abortar("Cancelado")

    def vencer(self) -> bool:
        """La vista llama cada segundo: con el plazo agotado se aborta. True si vencio."""
        if self.paso == 2 and not self._abortando and self.restante() <= 0:
            self._abortar("Se agoto el plazo de 5 minutos")
            return True
        return False

    def _abortar(self, motivo: str) -> None:
        if self.terminado or self._abortando:
            return
        if self._nucleo is None and not self.ocupado:  # no se llego a lanzar nada
            self._cerrar_dialogo(MSG_NADA_CAMBIADO)
            return
        self._abortando = True
        self._motivo = motivo
        if self._secreto is not None:  # el secreto desaparece ya, antes de cualquier espera
            self._secreto.borrar()
            self._secreto = None
        if self._nucleo is not None:
            self._nucleo.cortar()  # el nucleo aborta sin cambiar nada aunque el hilo de trabajo siga esperando
        self.mensaje = "Cancelando..."
        if self.ocupado:
            return  # al terminar el paso en curso se llama a _abortar_ahora
        self._abortar_ahora()

    def _abortar_ahora(self) -> None:
        if self._secreto is not None:
            self._secreto.borrar()
            self._secreto = None
        nucleo = self._nucleo
        if nucleo is None:
            self._cerrar_dialogo(MSG_NADA_CAMBIADO)
            return

        def paso(cliente, token):
            r = nucleo.abortar()
            if not r.sin_cambios:
                cliente.sesion(token)  # UNA llamada: SinSesion lleva al login (controlador)
            return r

        if not self._lanzar(paso, self._fin_abortar):
            self._soltar()  # la aplicacion no acepta mas llamadas (se cierra): limpieza en segundo plano
            return
        self._cambio()

    def _fin_abortar(self, t) -> None:
        self.ocupado = False
        if t.pantalla != PRINCIPAL:
            self._soltar()
            return
        r = t.valor if t.exito else None
        if isinstance(r, ResultadoAborto):
            texto = MSG_NADA_CAMBIADO if r.sin_cambios else MSG_DUDOSO
        else:
            texto = f"{MSG_DUDOSO_SIN_COMPROBAR}: {sanear(t.mensaje, 120)}"
        if self._motivo and self._motivo != "Cancelado":
            texto = f"{self._motivo}. {texto}"
        self._cerrar_dialogo(texto)

    # -------------------------------------------------------------- cierre

    def _cerrar_dialogo(self, final: str) -> None:
        """Fin normal: se borra todo, se libera la reserva y se avisa a la vista."""
        self._limpiar()
        self.final, self.terminado, self.paso = final, True, 0
        self._a.liberar()
        self._cambio()

    def _soltar(self) -> None:
        """Fin forzado (login, ventana cerrada): borra el secreto y deja el proceso cerrandose en segundo plano."""
        nucleo = self._nucleo
        self._limpiar()
        if nucleo is not None:
            nucleo.cerrar_en_segundo_plano()
        self.activo, self.terminado, self.paso = False, True, 0
        self._a.liberar()
        self._cambio()

    def forzar_cierre(self) -> None:
        if not self.terminado:
            self._soltar()

    def _limpiar(self) -> None:
        if self._secreto is not None:
            self._secreto.borrar()
        self._secreto = None
        self._nucleo = None
        self._abortando = False
        self.ocupado = False
        self.mensaje = ""
