"""Ventana principal (sesion normal) (Fase 5, 5.2): barra de sesion y pestanas vacias. Vista delgada."""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.vistas.cuenta import VistaCuenta
from bastionlx.gui.vistas.historico import VistaHistorico
from bastionlx.gui.vistas.sistema import VistaSistema
from bastionlx.gui.vistas.solicitudes import VistaSolicitudes

PESTANAS = (("Solicitudes", "5.3"), ("Historico", "5.4"), ("Sistema", "5.5"), ("Cuenta", "5.6"))


class VistaPrincipal:
    def __init__(self, tk, ttk, padre, usuario: str, al_cerrar, al_cerrar_todas, ejecutar_accion=None, *,
                 anfitrion=None):
        self._botones = []
        self.solicitudes = None
        self.historico = None
        self.sistema = None
        self.cuenta = None
        self.marco = ttk.Frame(padre)
        barra = ttk.Frame(self.marco, style=estilo.BANDA_MARCO, padding=(estilo.PAD, 10))  # banda de acento
        barra.pack(fill="x")
        ttk.Label(barra, text="bastionlx", style=estilo.BANDA_TITULO).pack(side="left", padx=(0, estilo.PAD))
        ttk.Label(barra, text=f"Usuario: {sanear(usuario, 64)}", style=estilo.BANDA_ETIQUETA).pack(
            side="left", padx=(0, estilo.PAD))
        self._cuenta = ttk.Label(barra, text="", style=estilo.BANDA_ETIQUETA)
        self._cuenta.pack(side="left")
        for texto, cmd, tipo in (("Cerrar todas mis sesiones", al_cerrar_todas, estilo.PELIGRO),
                                 ("Cerrar sesion", al_cerrar, estilo.BANDA_BOTON_ESTILO)):
            b = ttk.Button(barra, text=texto, command=cmd, style=tipo)
            b.pack(side="right", padx=3)
            self._botones.append(b)
        ttk.Frame(self.marco, style=estilo.LINEA, height=3).pack(fill="x")  # linea de acento bajo la banda
        self._texto = ttk.Label(self.marco, text="", wraplength=600)
        self._texto.pack(fill="x", padx=estilo.PAD_CHICO)
        self.cuaderno = ttk.Notebook(self.marco)
        self.cuaderno.pack(fill="both", expand=True, padx=estilo.PAD_CHICO, pady=estilo.PAD_CHICO)
        self.pestanas = {}  # nombre -> ttk.Frame; los bloques 5.3 a 5.6 rellenan cada una
        for nombre, bloque in PESTANAS:
            marco = ttk.Frame(self.cuaderno, padding=estilo.PAD)
            if nombre == "Solicitudes":
                if ejecutar_accion is not None:
                    self.solicitudes = VistaSolicitudes(tk, ttk, marco, ejecutar_accion)
            elif nombre == "Historico":
                if ejecutar_accion is not None:
                    self.historico = VistaHistorico(tk, ttk, marco, ejecutar_accion)
            elif nombre == "Sistema":  # no ejecuta nada al abrirse: solo por accion del usuario
                if ejecutar_accion is not None:
                    self.sistema = VistaSistema(tk, ttk, marco, ejecutar_accion)
                else:
                    ttk.Label(marco, text="Sistema no disponible").pack(anchor="w")
            elif nombre == "Cuenta":  # sin llamadas al abrirse: solo por accion del usuario
                if anfitrion is not None:
                    self.cuenta = VistaCuenta(tk, ttk, marco, anfitrion, al_cerrar, al_cerrar_todas)
                else:
                    ttk.Label(marco, text="Cuenta no disponible").pack(anchor="w")
            else:
                ttk.Label(marco, text=f"Pendiente (bloque {bloque})").pack(anchor="w")
            self.cuaderno.add(marco, text=nombre)
            self.pestanas[nombre] = marco
        if self.solicitudes is not None:  # la lista se carga al abrir la pestana por primera vez (sin refresco)
            self.cuaderno.bind("<<NotebookTabChanged>>", lambda _e: self._pestana_cambiada())
            self.marco.after_idle(self._pestana_cambiada)

    def cuenta_atras(self, texto: str) -> None:
        self._cuenta.configure(text=texto)

    def mensaje(self, texto: str) -> None:
        self._texto.configure(text=sanear(texto))
        estilo.aplicar_nivel(self._texto, texto)

    def _pestana_cambiada(self) -> None:
        if not self.marco.winfo_exists():
            return
        actual = self.cuaderno.select()
        if actual == str(self.pestanas["Solicitudes"]):
            self.solicitudes.abrir()
        elif actual == str(self.pestanas["Historico"]) and self.historico is not None:
            self.historico.abrir()  # solo la primera vez; despues, el boton Consultar

    def ocupado(self, valor: bool) -> None:
        for b in self._botones:
            b.configure(state="disabled" if valor else "normal")
        if self.solicitudes is not None:
            self.solicitudes.ocupado(valor)
        if self.historico is not None:
            self.historico.ocupado(valor)
        if self.sistema is not None:
            self.sistema.ocupado(valor)
        if self.cuenta is not None:
            self.cuenta.ocupado(valor)

    def cerrar(self) -> None:
        """La vista va a destruirse: aborta lo que la pestana Cuenta tenga abierto (dialogo TOTP)."""
        if self.cuenta is not None:
            self.cuenta.cerrar()
