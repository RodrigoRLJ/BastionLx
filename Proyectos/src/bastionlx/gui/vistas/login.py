"""Pantalla de login (Fase 5, 5.2). Vista delgada: valida el formato, vacia los campos y delega en `al_entrar`."""

import re

from bastionlx.gui import controlador as ctl
from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear

RE_CODIGO = re.compile(r"[0-9]{6}")
# Mensajes informativos del controlador: se pintan en neutro; cualquier otro mensaje de login es un fallo.
INFORMATIVOS = frozenset({ctl.MSG_CADUCADA, ctl.MSG_CERRADA, ctl.MSG_CLAVE_CAMBIADA, ctl.MSG_TOTP_REINICIADO})


def estilo_mensaje(texto: str) -> str:
    """Estilo de la etiqueta de mensaje del login y de la pantalla restringida (el texto ya dice lo que pasa)."""
    return estilo.ESTILO_NEUTRO if (not texto or texto in INFORMATIVOS) else estilo.estilo_de_nivel("ERROR")


def codigo_parcial_valido(texto: str) -> bool:
    """Para validatecommand: solo digitos ASCII, como mucho 6."""
    return len(texto) <= 6 and (texto == "" or (texto.isascii() and texto.isdigit()))


class VistaLogin:
    def __init__(self, tk, ttk, padre, usuario_sistema: str, al_entrar):
        self._al_entrar = al_entrar
        self._ocupado = False
        self.marco = ttk.Frame(padre)
        estilo.crear_banda(ttk, self.marco, "Acceso de administradores: contrasena y codigo de 6 digitos")
        forma = ttk.Frame(self.marco, padding=estilo.PAD)
        forma.pack(expand=True)  # sin fill: el formulario queda centrado
        ttk.Label(forma, text=f"Usuario del sistema: {sanear(usuario_sistema, 64)}").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        self._clave = tk.StringVar()
        self._codigo = tk.StringVar()
        ttk.Label(forma, text="Contrasena").grid(row=1, column=0, sticky="w", padx=(0, 8))
        self._e_clave = ttk.Entry(forma, textvariable=self._clave, show="*", width=30)
        self._e_clave.grid(row=1, column=1, pady=2)
        ttk.Label(forma, text="Codigo").grid(row=2, column=0, sticky="w", padx=(0, 8))
        vcmd = (self.marco.register(codigo_parcial_valido), "%P")
        self._e_codigo = ttk.Entry(forma, textvariable=self._codigo, width=10, validate="key",
                                   validatecommand=vcmd)
        self._e_codigo.grid(row=2, column=1, sticky="w", pady=2)
        self._boton = ttk.Button(forma, text="Entrar", command=self._enviar, style=estilo.PRIMARIO)
        self._boton.grid(row=3, column=0, columnspan=2, pady=10)
        self._texto = ttk.Label(forma, text="", wraplength=360)
        self._texto.grid(row=4, column=0, columnspan=2, sticky="w")
        for w in (self._e_clave, self._e_codigo):
            w.bind("<Return>", lambda _e: self._enviar())
        self._e_clave.focus_set()

    def _enviar(self) -> None:
        if self._ocupado:
            return
        clave, codigo = self._clave.get(), self._codigo.get()
        if not clave or not RE_CODIGO.fullmatch(codigo):
            self._codigo.set("")
            self.mensaje("Escribe la contrasena y un codigo de 6 digitos")
            return
        self.vaciar()  # tras CADA intento los campos quedan vacios
        self._al_entrar(clave, codigo)

    def vaciar(self) -> None:
        self._clave.set("")
        self._codigo.set("")

    def mensaje(self, texto: str) -> None:
        self._texto.configure(text=sanear(texto))
        estilo.aplicar_estilo(self._texto, estilo_mensaje(texto))

    def ocupado(self, valor: bool) -> None:
        self._ocupado = valor
        self._boton.configure(state="disabled" if valor else "normal")
