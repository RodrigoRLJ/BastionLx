"""Aplicacion grafica Tkinter (Fase 5, bloque 5.2): cliente fino del CLI.

tkinter se importa de forma perezosa (comprobar_entorno / crear_interfaz): importar este modulo no necesita
tkinter ni pantalla. Las llamadas al nucleo van al hilo de trabajo, de una en una; el resultado vuelve al hilo de
Tk por la cola (se vacia con after()). La GUI no guarda nada en disco y no escribe secretos en stdout ni stderr.
"""

import getpass
import importlib
import os
import sys
import time

from bastionlx.gui import controlador as ctl
from bastionlx.gui import estilo
from bastionlx.gui.cliente import ClienteNucleo, sanear
from bastionlx.gui.trabajo import Fallo, Trabajador
from bastionlx.gui.vistas.login import VistaLogin
from bastionlx.gui.vistas.principal import VistaPrincipal
from bastionlx.gui.vistas.restringida import VistaRestringida

TITULO = "bastionlx"
WM_CLASS = "Bastionlx"  # debe coincidir con StartupWMClass de despliegue/bastionlx-gui.desktop
INTERVALO_COLA_MS = 50
ESPERA_CIERRE_MS = 7000  # tope para cerrar la ventana aunque el logout no responda (el logout tiene 5 s)


def _importar_tkinter():
    tk = importlib.import_module("tkinter")
    ttk = importlib.import_module("tkinter.ttk")
    return tk, ttk


def comprobar_entorno(euid=os.geteuid, importar=_importar_tkinter, entorno=None):
    """-> (tk, ttk, None) si se puede arrancar, o (None, None, mensaje) con el motivo."""
    entorno = os.environ if entorno is None else entorno
    if euid() == 0:
        return None, None, ("no se debe ejecutar como root: usa tu usuario administrador "
                            "(la GUI invoca sudo -n por dentro)")
    try:
        tk, ttk = importar()
    except ImportError:
        return None, None, "tkinter no esta disponible (instala el paquete python3-tk)"
    if not entorno.get("DISPLAY"):
        return None, None, "no hay pantalla: la variable DISPLAY esta vacia o no existe"
    return tk, ttk, None


def usuario_sistema() -> str:
    try:
        return sanear(getpass.getuser(), 64)
    except Exception:
        return "?"


class Aplicacion:
    def __init__(self, tk, ttk, root, controlador: ctl.Controlador, trabajador: Trabajador, usuario: str):
        self._tk, self._ttk, self.root = tk, ttk, root
        self.controlador, self._trabajador, self._usuario = controlador, trabajador, usuario
        self._vista = None
        self._pantalla = None
        self._ocupado = False
        self._reservado = False  # dialogo interactivo abierto (TOTP): solo valen las llamadas reservadas
        self._cerrando = False
        self._destruida = False
        root.title(TITULO)
        root.minsize(480, 300)
        estilo.aplicar(root, ttk)  # opcional y fail-safe: si algo falla queda el aspecto por defecto
        root.protocol("WM_DELETE_WINDOW", self._cerrar_ventana)
        root.report_callback_exception = self._excepcion_tk
        self._contenedor = ttk.Frame(root)
        self._contenedor.pack(fill="both", expand=True)
        self._estado_var = tk.StringVar(value="")
        ttk.Label(root, textvariable=self._estado_var).pack(side="bottom", anchor="w", padx=estilo.PAD_CHICO,
                                                              pady=(0, 4))
        self._mostrar(ctl.LOGIN, "")
        root.after(INTERVALO_COLA_MS, self._sondear)
        root.after(1000, self._tick)

    # ------------------------------------------------------------------ pantallas

    def _cerrar_vista(self) -> None:
        """Antes de destruir la vista (o la ventana): aborta lo que tenga abierto (dialogo TOTP) y libera la reserva."""
        self._reservado = False
        cerrar = getattr(self._vista, "cerrar", None)
        if cerrar is not None:
            try:
                cerrar()
            except Exception:
                pass

    def _mostrar(self, pantalla: str, mensaje: str) -> None:
        if self._vista is not None:
            self._cerrar_vista()
            self._vista.marco.destroy()
        c = self._contenedor
        if pantalla == ctl.PRINCIPAL:
            self._vista = VistaPrincipal(self._tk, self._ttk, c, self.controlador.estado.usuario,
                                         lambda: self._cerrar_sesion(False), lambda: self._cerrar_sesion(True),
                                         self.ejecutar_accion, anfitrion=self)
            self._vista.cuenta_atras(self.controlador.texto_cuenta())
        elif pantalla == ctl.RESTRINGIDA:
            self._vista = VistaRestringida(self._tk, self._ttk, c, self._cambiar_clave,
                                           lambda: self._cerrar_sesion(False))
        else:
            pantalla = ctl.LOGIN
            self._vista = VistaLogin(self._tk, self._ttk, c, self._usuario, self._entrar)
        self._pantalla = pantalla
        self._vista.marco.pack(fill="both", expand=True)
        self._vista.mensaje(mensaje)

    def _aplicar(self, t: ctl.Transicion) -> None:
        if t.pantalla != self._pantalla:
            self._mostrar(t.pantalla, t.mensaje)
        else:
            self._vista.ocupado(self._reservado)
            if t.mensaje or not t.exito:
                self._vista.mensaje(t.mensaje)

    # ------------------------------------------------------------------ hilo de trabajo

    def reservar(self) -> bool:
        """Exclusion para un dialogo interactivo y largo (TOTP): mientras dura, la ventana esta ocupada y solo se
        aceptan llamadas con reservada=True (los pasos del propio dialogo). False si hay otra llamada en curso."""
        if self._ocupado or self._cerrando or self._reservado or self._vista is None:
            return False
        self._reservado = True
        self._vista.ocupado(True)
        return True

    def liberar(self) -> None:
        if not self._reservado:
            return
        self._reservado = False
        if self._vista is not None and not self._ocupado:
            self._vista.ocupado(False)

    def _lanzar(self, tarea, al_terminar=None, reservada: bool = False) -> bool:
        """Una sola llamada a la vez: mientras hay una en curso se ignora otra peticion. Con un dialogo reservado
        solo se acepta la llamada reservada (y sin reserva no se acepta)."""
        if self._ocupado or self._cerrando or reservada != self._reservado:
            return False
        self._ocupado = True
        self._estado_var.set("Trabajando...")
        self._vista.ocupado(True)
        self._trabajador.enviar(tarea, lambda r: self._terminado(r, al_terminar))
        return True

    def _terminado(self, resultado, al_terminar) -> None:
        self._ocupado = False
        self._estado_var.set("")
        t = self.controlador.fallo_inesperado() if isinstance(resultado, Fallo) else resultado
        self._aplicar(t)
        if al_terminar is not None:
            al_terminar(t)

    def _sondear(self) -> None:
        if self._destruida:
            return
        self._trabajador.recoger()
        self.root.after(INTERVALO_COLA_MS, self._sondear)

    def ejecutar_accion(self, accion, al_terminar=None, refrescar: bool = False) -> bool:
        """Punto comun para las pestanas (5.3 a 5.6): accion(cliente, token) -> valor, en el hilo de trabajo.
        Al terminar llama a al_terminar(transicion) (valor, mensaje, exito); los errores comunes ya estan tratados."""
        return self._lanzar(lambda: self.controlador.ejecutar_accion(accion, refrescar), al_terminar)

    def cambiar_clave(self, actual: str, nueva: str, repeticion: str, al_terminar=None) -> bool:
        """Mismo flujo que la pantalla restringida (5.2): si sale bien, el nucleo cierra todas las sesiones y se vuelve
        al login con el mensaje; si no, la transicion lleva el motivo."""
        return self._lanzar(lambda: self.controlador.cambiar_clave(actual, nueva, repeticion), al_terminar)

    def totp_paso(self, paso, al_terminar=None) -> bool:
        """Un paso del dialogo TOTP en el hilo de trabajo. Solo vale con la reserva hecha (reservar())."""
        return self._lanzar(lambda: self.controlador.totp_paso(paso), al_terminar, reservada=True)

    # ------------------------------------------------------------------ eventos de las vistas

    def _entrar(self, clave: str, codigo: str) -> None:
        self._lanzar(lambda: self.controlador.iniciar_sesion(clave, codigo))

    def _cambiar_clave(self, actual: str, nueva: str, repeticion: str) -> None:
        self.cambiar_clave(actual, nueva, repeticion)

    def _cerrar_sesion(self, todas: bool) -> bool:
        return self._lanzar(lambda: self.controlador.cerrar_sesion(todas))

    def _tick(self) -> None:
        if self._destruida:
            return
        t = self.controlador.tick()
        if t is not None:
            self._aplicar(t)
        elif self._pantalla == ctl.PRINCIPAL:
            self._vista.cuenta_atras(self.controlador.texto_cuenta())
        self.root.after(1000, self._tick)

    def _excepcion_tk(self, *_args) -> None:
        """Sin traza ni texto de la excepcion (podria arrastrar secretos): descarta el token y vuelve al login."""
        try:
            self._aplicar(self.controlador.fallo_inesperado())
        except Exception:
            pass

    # ------------------------------------------------------------------ cierre

    def _destruir(self) -> None:
        if self._destruida:
            return
        self._destruida = True
        self.controlador.estado.cerrar()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _cerrar_ventana(self) -> None:
        if self._cerrando:
            return
        self._cerrando = True
        self._cerrar_vista()  # aborta el dialogo TOTP (si hay): borra el secreto y cierra el proceso
        if not self.controlador.estado.abierta:
            self._destruir()
            return
        self._estado_var.set("Cerrando sesion...")
        self._trabajador.enviar(self.controlador.cerrar_ventana, lambda _r: self._destruir())
        self.root.after(ESPERA_CIERRE_MS, self._destruir)  # nunca se espera indefinidamente


def crear_interfaz(tk, ttk, cliente: ClienteNucleo | None = None):
    root = tk.Tk(className=WM_CLASS)
    controlador = ctl.Controlador(cliente or ClienteNucleo(), reloj=time.monotonic)
    return Aplicacion(tk, ttk, root, controlador, Trabajador(), usuario_sistema())


def mostrar_aviso(mensaje: str, importar=_importar_tkinter, entorno=None) -> None:
    """Muestra el fallo de arranque en una ventana de aviso, ademas de stderr (al lanzar desde el menu no hay
    terminal). Mejor esfuerzo: sin pantalla, sin tkinter o ante cualquier error no hace nada y no lanza."""
    try:
        entorno = os.environ if entorno is None else entorno
        if not entorno.get("DISPLAY"):
            return
        tk, _ttk = importar()
        raiz = tk.Tk(className=WM_CLASS)
        try:
            raiz.withdraw()
            importlib.import_module("tkinter.messagebox").showerror(TITULO, mensaje, parent=raiz)
        finally:
            raiz.destroy()
    except Exception:
        pass


def main(euid=os.geteuid, importar=_importar_tkinter, entorno=None, avisar=mostrar_aviso) -> int:
    tk, ttk, error = comprobar_entorno(euid, importar, entorno)
    if error:
        print(f"bastionlx-gui: error: {error}", file=sys.stderr)
        avisar(f"bastionlx-gui: {error}", importar, entorno)
        return 1
    try:
        app = crear_interfaz(tk, ttk)
    except tk.TclError:
        mensaje = "no se pudo abrir la ventana (comprueba la pantalla)"
        print(f"bastionlx-gui: error: {mensaje}", file=sys.stderr)
        avisar(f"bastionlx-gui: {mensaje}", importar, entorno)
        return 1
    app.root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
