"""Pantalla de sesion restringida (debe cambiar la contrasena) (Fase 5, 5.2). Vista delgada."""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.vistas.login import estilo_mensaje


class VistaRestringida:
    def __init__(self, tk, ttk, padre, al_cambiar, al_cerrar):
        self._al_cambiar = al_cambiar
        self._ocupado = False
        self.marco = ttk.Frame(padre)
        estilo.crear_banda(ttk, self.marco, "Sesion restringida: cambia la contrasena para continuar")
        forma = ttk.Frame(self.marco, padding=estilo.PAD)
        forma.pack(expand=True)  # sin fill: el formulario queda centrado
        ttk.Label(forma, text="Debes cambiar la contrasena antes de continuar").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        self._vars = []
        entradas = []
        for fila, texto in enumerate(("Contrasena actual", "Contrasena nueva", "Repite la nueva"), start=1):
            var = tk.StringVar()
            self._vars.append(var)
            ttk.Label(forma, text=texto).grid(row=fila, column=0, sticky="w", padx=(0, 8))
            e = ttk.Entry(forma, textvariable=var, show="*", width=30)
            e.grid(row=fila, column=1, pady=2)
            e.bind("<Return>", lambda _e: self._enviar())
            entradas.append(e)
        self._b_cambiar = ttk.Button(forma, text="Cambiar contrasena", command=self._enviar, style=estilo.PRIMARIO)
        self._b_cambiar.grid(row=4, column=0, pady=10)
        self._b_cerrar = ttk.Button(forma, text="Cerrar sesion", command=al_cerrar, style=estilo.NEUTRO_BOTON)
        self._b_cerrar.grid(row=4, column=1, pady=10, sticky="e")
        self._texto = ttk.Label(forma, text="", wraplength=380)
        self._texto.grid(row=5, column=0, columnspan=2, sticky="w")
        entradas[0].focus_set()

    def _enviar(self) -> None:
        if self._ocupado:
            return
        actual, nueva, repeticion = (v.get() for v in self._vars)
        self.vaciar()  # tras CADA intento los tres campos quedan vacios
        self._al_cambiar(actual, nueva, repeticion)

    def vaciar(self) -> None:
        for v in self._vars:
            v.set("")

    def mensaje(self, texto: str) -> None:
        self._texto.configure(text=sanear(texto))
        estilo.aplicar_estilo(self._texto, estilo_mensaje(texto))

    def ocupado(self, valor: bool) -> None:
        self._ocupado = valor
        for b in (self._b_cambiar, self._b_cerrar):
            b.configure(state="disabled" if valor else "normal")
