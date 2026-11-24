"""Pestana Sistema (Fase 5, 5.5). Vista delgada: tk y ttk llegan por parametro (no se importa tkinter).

La logica (interpretacion de codigos de salida, saneado, doble confirmacion de init-baseline) esta en gui/sistema.py.
Aqui solo se pinta: lo que viene del nucleo se inserta siempre como texto plano (Treeview, Text de solo lectura,
Label). NO hay ejecucion automatica ni refresco periodico: la pestana no ejecuta nada al abrirse y cada orden es una
accion explicita del usuario (cada llamada autenticada renueva la inactividad en el nucleo y el scan es costoso).
"""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.sistema import LIMITE_DEFECTO, PALABRA_BASELINE, ModeloSistema, palabra_correcta
from bastionlx.gui.vistas.solicitudes import DialogoConfirmacion

ANCHOS = {"scan": (100, 190, 480, 100), "hallazgos": (60, 100, 190, 480), "baseline": (90, 220, 560),
          "revisar": (80, 700)}
NUM_COLUMNAS = 4
AVISO = "Nada se ejecuta solo: cada boton es una orden. El scan puede tardar varios minutos."


class _DialogoBase:
    """Toplevel modal propio. Cancelar es el boton por defecto (foco, Return y Escape cancelan)."""

    def __init__(self, tk, ttk, padre, titulo: str, lineas):
        self._resuelto = False
        self.ventana = v = tk.Toplevel(padre)
        v.title(sanear(titulo, 60))
        v.transient(padre.winfo_toplevel())
        v.resizable(False, False)
        self._padre = padre
        self.marco = ttk.Frame(v, padding=estilo.PAD)
        self.marco.pack(fill="both", expand=True)
        for texto in lineas:
            ttk.Label(self.marco, text=sanear(texto, 1200), wraplength=520, justify="left").pack(anchor="w", pady=2)

    def _botones(self, ttk, texto_ok: str, estilo_ok: str = estilo.PRIMARIO):
        botones = ttk.Frame(self.marco)
        botones.pack(anchor="e", pady=(10, 0))
        self.b_ok = ttk.Button(botones, text=texto_ok, command=self.aceptar, style=estilo_ok)
        self.b_ok.pack(side="left", padx=4)
        self.b_cancelar = ttk.Button(botones, text="Cancelar", command=self.cancelar, default="active",
                                     style=estilo.NEUTRO_BOTON)
        self.b_cancelar.pack(side="left", padx=4)
        v = self.ventana
        v.bind("<Escape>", lambda _e: self.cancelar())
        v.bind("<Return>", lambda _e: self.cancelar())
        v.protocol("WM_DELETE_WINDOW", self.cancelar)
        estilo.centrar_dialogo(v, self._padre)
        v.grab_set()
        self.b_cancelar.focus_set()

    def _datos(self):
        raise NotImplementedError

    def _terminar(self, aceptado: bool) -> None:
        if self._resuelto:
            return
        self._resuelto = True
        datos = self._datos() if aceptado else None
        try:
            self.ventana.grab_release()
            self.ventana.destroy()
        except Exception:
            pass
        self._al_resolver(datos)

    def aceptar(self) -> None:
        raise NotImplementedError

    def cancelar(self) -> None:
        self._terminar(False)


class DialogoPalabra(_DialogoBase):
    """Segundo dialogo de init-baseline: el boton Ejecutar solo se habilita al escribir EXACTAMENTE la palabra.
    `al_resolver(palabra)` con la palabra, o con None si se cancela; se llama una sola vez."""

    def __init__(self, tk, ttk, padre, titulo: str, lineas, al_resolver):
        super().__init__(tk, ttk, padre, titulo, lineas)
        self._al_resolver = al_resolver
        self._palabra = tk.StringVar(value="")
        ttk.Label(self.marco, text=f"Escribe {PALABRA_BASELINE} (en mayusculas) para habilitar Ejecutar").pack(
            anchor="w", pady=(8, 0))
        self.entrada = ttk.Entry(self.marco, textvariable=self._palabra, width=30)
        self.entrada.pack(anchor="w")
        self._botones(ttk, "Ejecutar", estilo.PELIGRO)  # ejecuta init-baseline: irreversible
        self._actualizar()
        self._palabra.trace_add("write", lambda *_a: self._actualizar())
        self.entrada.focus_set()

    def _actualizar(self) -> None:
        self.b_ok.configure(state="normal" if palabra_correcta(self._palabra.get()) else "disabled")

    def _datos(self):
        return self._palabra.get()

    def aceptar(self) -> None:
        if palabra_correcta(self._palabra.get()):  # se vuelve a comprobar aunque el boton este deshabilitado
            self._terminar(True)


class DialogoResolver(_DialogoBase):
    """Dialogo de resolver: hay que elegir el resultado real (sin eleccion previa). `al_resolver(ejecutada)` con
    True/False, o con None si se cancela; se llama una sola vez."""

    def __init__(self, tk, ttk, padre, titulo: str, lineas, al_resolver):
        super().__init__(tk, ttk, padre, titulo, lineas)
        self._al_resolver = al_resolver
        self._eleccion = tk.StringVar(value="")
        for valor, texto in (("ejecutada", "SI se ejecuto (se registra como ejecutada)"),
                             ("fallida", "NO se ejecuto (se registra como no ejecutada)")):
            ttk.Radiobutton(self.marco, text=texto, value=valor, variable=self._eleccion,
                            command=self._actualizar).pack(anchor="w")
        self._botones(ttk, "Resolver")
        self._actualizar()

    def _actualizar(self) -> None:
        self.b_ok.configure(state="normal" if self._eleccion.get() in ("ejecutada", "fallida") else "disabled")

    def _datos(self):
        return self._eleccion.get() == "ejecutada"

    def aceptar(self) -> None:
        if self._eleccion.get() in ("ejecutada", "fallida"):
            self._terminar(True)


class VistaSistema:
    def __init__(self, tk, ttk, padre, ejecutar_accion):
        self._tk, self._ttk, self._padre = tk, ttk, padre
        self._dialogo = None
        self._guardia = False
        self._pintadas = None
        self._detalle_pintado = None
        self.modelo = ModeloSistema(ejecutar_accion, self._repintar, self._abrir_resolver)

        barra = ttk.Frame(padre)
        barra.pack(fill="x")
        self._botones = []
        self._b_scan = self._boton(barra, "Ejecutar scan", self.modelo.scan, 0)
        self._b_baseline = self._boton(barra, "Ver baseline", self.modelo.ver_baseline, 1)
        self._b_hallazgos = self._boton(barra, "Ver hallazgos", self._ver_hallazgos, 2)
        self._limite = tk.StringVar(value=str(LIMITE_DEFECTO))
        ttk.Label(barra, text="Limite").grid(row=0, column=3, padx=(6, 0))
        ttk.Entry(barra, textvariable=self._limite, width=6).grid(row=0, column=4, padx=2)
        self._b_init = self._boton(barra, "Inicializar baseline...", self._pedir_init_baseline, 5, tipo=estilo.PELIGRO)
        self._b_revisar = self._boton(barra, "Revisar...", self._pedir_revisar, 6)
        self._id = tk.StringVar(value="")
        ttk.Label(barra, text="ID").grid(row=1, column=0, sticky="e", pady=(4, 0))
        ttk.Entry(barra, textvariable=self._id, width=10).grid(row=1, column=1, sticky="w", padx=2, pady=(4, 0))
        self._b_resolver = self._boton(barra, "Resolver...", self._pedir_resolver, 2, fila=1)
        ttk.Label(padre, text=AVISO).pack(anchor="w", pady=(4, 0))

        cuerpo = ttk.Frame(padre)
        cuerpo.pack(fill="both", expand=True, pady=6)
        self._ids = [f"c{i}" for i in range(NUM_COLUMNAS)]
        self._tabla = ttk.Treeview(cuerpo, columns=self._ids, show="headings", height=8, selectmode="browse")
        for i in self._ids:
            self._tabla.heading(i, text="")
            self._tabla.column(i, width=100, minwidth=60, anchor="w", stretch=False)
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

        marco_detalle = ttk.Frame(padre)
        marco_detalle.pack(fill="both", expand=False)
        self._detalle = tk.Text(marco_detalle, height=9, wrap="word", state="disabled", **estilo.OPCIONES_TEXTO)
        barra_d = ttk.Scrollbar(marco_detalle, orient="vertical", command=self._detalle.yview)
        self._detalle.configure(yscrollcommand=barra_d.set)
        self._detalle.pack(side="left", fill="both", expand=True)
        barra_d.pack(side="left", fill="y")
        self._estado = tk.StringVar(value="")
        self._l_estado = ttk.Label(padre, textvariable=self._estado, wraplength=700, justify="left")
        self._l_estado.pack(fill="x", anchor="w")
        self._repintar()

    def _boton(self, barra, texto: str, comando, columna: int, fila: int = 0, tipo: str = estilo.PRIMARIO):
        b = self._ttk.Button(barra, text=texto, command=comando, style=tipo)
        b.grid(row=fila, column=columna, padx=3)
        self._botones.append(b)
        return b

    # ------------------------------------------------------------------ eventos

    def ocupado(self, valor: bool) -> None:
        self.modelo.externo = bool(valor)
        self._repintar()

    def _ver_hallazgos(self) -> None:
        self.modelo.ver_hallazgos(self._limite.get())

    def _al_seleccionar(self, _evento=None) -> None:
        if self._guardia:
            return
        sel = self._tabla.selection()
        try:
            indice = int(sel[0]) if sel else None
        except ValueError:
            indice = None
        self.modelo.seleccionar(indice)
        id_ = self.modelo.id_seleccionado()
        if id_ is not None:
            self._id.set(str(id_))

    def _libre(self) -> bool:
        return self._dialogo is None and self.modelo.botones_activos()

    def _pedir_revisar(self) -> None:
        if not self._libre():
            return
        lineas = self.modelo.lineas_revisar()
        if not lineas:
            return

        def resuelto(confirmado, _motivo):
            self._dialogo = None
            self.modelo.revisar(confirmado)

        self._dialogo = DialogoConfirmacion(self._tk, self._ttk, self._padre, "Confirmar: revisar", list(lineas),
                                            False, resuelto)

    def _pedir_init_baseline(self) -> None:
        if not self._libre():
            return
        lineas = self.modelo.iniciar_init_baseline()
        if not lineas:
            return

        def primero(confirmado, _motivo):
            self._dialogo = None
            if self.modelo.primera_confirmacion(confirmado):
                self._segundo_dialogo()

        self._dialogo = DialogoConfirmacion(self._tk, self._ttk, self._padre,
                                            "Confirmar: inicializar baseline (1 de 2)", list(lineas), False, primero)

    def _segundo_dialogo(self) -> None:
        def segundo(palabra):
            self._dialogo = None
            if palabra is None:
                self.modelo.cancelar_init_baseline()
            else:
                self.modelo.init_baseline(palabra)

        self._dialogo = DialogoPalabra(
            self._tk, self._ttk, self._padre, "Confirmar: inicializar baseline (2 de 2)",
            ["Ultima confirmacion: se creara una baseline nueva con el estado actual del sistema."], segundo)

    def _pedir_resolver(self) -> None:
        if self._libre():
            self.modelo.preparar_resolver(self._id.get())

    def _abrir_resolver(self, peticion) -> None:
        """Llamado por el modelo cuando la solicitud esta consultada y es incierta."""
        if self._dialogo is not None:
            self.modelo.cancelar_resolver()
            return

        def resuelto(ejecutada):
            self._dialogo = None
            if ejecutada is None:
                self.modelo.cancelar_resolver()
            else:
                self.modelo.resolver(True, ejecutada)

        self._dialogo = DialogoResolver(self._tk, self._ttk, self._padre, "Confirmar: resolver",
                                        list(peticion.lineas), resuelto)

    # ------------------------------------------------------------------ pintado

    def _repintar(self) -> None:
        m = self.modelo
        self._guardia = True
        try:
            if m.resultado is not self._pintadas:
                self._pintadas = m.resultado
                self._tabla.delete(*self._tabla.get_children())
                titulos = m.titulos()
                anchos = ANCHOS.get(m.resultado.accion if m.resultado else "", ())
                activas = self._ids[:len(titulos)]
                for i, clave in enumerate(self._ids):
                    self._tabla.heading(clave, text=titulos[i] if i < len(titulos) else "")
                    ancho = anchos[i] if i < len(anchos) else 100
                    self._tabla.column(clave, width=ancho, stretch=(i == len(activas) - 1))
                self._tabla.configure(displaycolumns=activas or self._ids)
                for i, f in enumerate(m.filas()):
                    self._tabla.insert("", "end", iid=str(i), values=f.celdas, tags=(estilo.etiqueta_fila(i),))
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
        for b in self._botones:
            b.configure(state=estado)
        self._estado.set(sanear(m.mensaje, 300))
        estilo.aplicar_nivel(self._l_estado, m.mensaje)
