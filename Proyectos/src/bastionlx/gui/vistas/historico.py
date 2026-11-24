"""Pestana Historico (Fase 5, 5.4). Vista delgada: tk y ttk llegan por parametro (no se importa tkinter).

La logica (filtros, saneado, interpretacion de verificar-auditoria) esta en gui/historico.py. Aqui solo se pinta: el
contenido del log se inserta siempre como texto plano (Treeview, Text de solo lectura, Label).
No hay refresco periodico: se consulta al abrir la pestana por primera vez y despues solo con Consultar (cada llamada
autenticada renueva la inactividad en el nucleo).
"""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.historico import COLUMNAS, FORMATO_FECHA, LIMITE_DEFECTO, ModeloHistorico


class VistaHistorico:
    def __init__(self, tk, ttk, padre, ejecutar_accion):
        self._pintadas = None
        self._detalle_pintado = None
        self._guardia = False
        self.modelo = ModeloHistorico(ejecutar_accion, self._repintar)

        filtros = ttk.Frame(padre)
        filtros.pack(fill="x")
        self._desde = tk.StringVar(value="")
        self._regla = tk.StringVar(value="")
        self._limite = tk.StringVar(value=str(LIMITE_DEFECTO))
        ttk.Label(filtros, text="Desde").grid(row=0, column=0, sticky="w")
        e_desde = ttk.Entry(filtros, textvariable=self._desde, width=22)
        e_desde.grid(row=0, column=1, padx=4)
        ttk.Label(filtros, text=FORMATO_FECHA).grid(row=1, column=1, columnspan=3, sticky="w", padx=4)
        ttk.Label(filtros, text="Regla").grid(row=0, column=2, sticky="w", padx=(10, 0))
        e_regla = ttk.Entry(filtros, textvariable=self._regla, width=26)
        e_regla.grid(row=0, column=3, padx=4)
        ttk.Label(filtros, text="Limite").grid(row=0, column=4, sticky="w", padx=(10, 0))
        e_limite = ttk.Entry(filtros, textvariable=self._limite, width=6)
        e_limite.grid(row=0, column=5, padx=4)
        self._b_consultar = ttk.Button(filtros, text="Consultar", command=self._consultar, style=estilo.PRIMARIO)
        self._b_consultar.grid(row=0, column=6, padx=(10, 3))
        self._b_verificar = ttk.Button(filtros, text="Verificar cadena", command=self.modelo.verificar,
                                       style=estilo.PRIMARIO)
        self._b_verificar.grid(row=0, column=7, padx=3)
        for e in (e_desde, e_regla, e_limite):
            e.bind("<Return>", lambda _e: self._consultar())

        cuerpo = ttk.Frame(padre)
        cuerpo.pack(fill="both", expand=True, pady=6)
        self._tabla = ttk.Treeview(cuerpo, columns=[c[0] for c in COLUMNAS], show="headings", height=8,
                                   selectmode="browse")
        for clave, titulo, ancho in COLUMNAS:
            self._tabla.heading(clave, text=titulo)
            self._tabla.column(clave, width=ancho, minwidth=60, anchor="w", stretch=(clave == "detalle"))
        barra_v = ttk.Scrollbar(cuerpo, orient="vertical", command=self._tabla.yview)
        barra_h = ttk.Scrollbar(cuerpo, orient="horizontal", command=self._tabla.xview)
        self._tabla.configure(yscrollcommand=barra_v.set, xscrollcommand=barra_h.set)
        self._tabla.grid(row=0, column=0, sticky="nsew")
        barra_v.grid(row=0, column=1, sticky="ns")
        barra_h.grid(row=1, column=0, sticky="ew")
        cuerpo.rowconfigure(0, weight=1)
        cuerpo.columnconfigure(0, weight=1)
        self._tabla.bind("<<TreeviewSelect>>", self._al_seleccionar)
        estilo.preparar_tabla(self._tabla)

        self._detalle = tk.Text(padre, height=9, wrap="word", state="disabled", **estilo.OPCIONES_TEXTO)
        self._detalle.pack(fill="both", expand=False)
        self._estado = tk.StringVar(value="")
        self._l_estado = ttk.Label(padre, textvariable=self._estado, wraplength=700, justify="left")
        self._l_estado.pack(fill="x", anchor="w")
        self._repintar()

    # ------------------------------------------------------------------ eventos

    def abrir(self) -> None:
        self.modelo.abrir()

    def ocupado(self, valor: bool) -> None:
        self.modelo.externo = bool(valor)
        self._repintar()

    def _consultar(self) -> None:
        self.modelo.consultar(self._desde.get(), self._regla.get(), self._limite.get())

    def _al_seleccionar(self, _evento=None) -> None:
        if self._guardia:
            return
        sel = self._tabla.selection()
        try:
            indice = int(sel[0]) if sel else None
        except ValueError:
            indice = None
        self.modelo.seleccionar(indice)

    # ------------------------------------------------------------------ pintado

    def _repintar(self) -> None:
        m = self.modelo
        self._guardia = True
        try:
            if m.filas is not self._pintadas:
                self._pintadas = m.filas
                self._tabla.delete(*self._tabla.get_children())
                for i, f in enumerate(m.filas):
                    self._tabla.insert("", "end", iid=str(i), values=f.valores(), tags=(estilo.etiqueta_fila(i),))
            if m.seleccion is None:
                if self._tabla.selection():
                    self._tabla.selection_remove(*self._tabla.selection())
            elif self._tabla.exists(str(m.seleccion)) and self._tabla.selection() != (str(m.seleccion),):
                self._tabla.selection_set(str(m.seleccion))
        finally:
            self._guardia = False
        contenido = m.texto_detalle()
        if contenido != self._detalle_pintado:
            self._detalle_pintado = contenido
            self._detalle.configure(state="normal")
            self._detalle.delete("1.0", "end")
            self._detalle.insert("end", contenido)  # texto plano
            self._detalle.configure(state="disabled")
        estado = "normal" if m.botones_activos() else "disabled"
        self._b_consultar.configure(state=estado)
        self._b_verificar.configure(state=estado)
        self._estado.set(sanear(m.mensaje, 300))
        estilo.aplicar_nivel(self._l_estado, m.mensaje)
