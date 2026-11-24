"""Pestana Solicitudes (Fase 5, 5.3). Vista delgada: tk y ttk llegan por parametro (no se importa tkinter).

La logica (que botones valen, que se ejecuta, saneado) esta en gui/solicitudes.py. Aqui solo se pinta: el contenido
de las solicitudes se inserta siempre como texto plano (Treeview, Text de solo lectura, Label).
No hay refresco periodico: la lista se carga al abrir la pestana por primera vez y despues solo con Actualizar o
tras una accion (cada llamada autenticada renueva la inactividad en el nucleo).
"""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.solicitudes import COLUMNAS, MAX_MOTIVO, VERBOS, ModeloSolicitudes

PELIGROSOS = frozenset({"rechazar", "terminar"})  # acciones destructivas o irreversibles: estilo de peligro


class DialogoConfirmacion:
    """Toplevel modal propio. Cancelar es el boton por defecto (foco, Return y Escape cancelan).
    `al_resolver(confirmado, motivo)` se llama una sola vez."""

    def __init__(self, tk, ttk, padre, titulo: str, lineas: list[str], con_motivo: bool, al_resolver):
        self._al_resolver = al_resolver
        self._resuelto = False
        self._motivo = tk.StringVar(value="")
        self.ventana = v = tk.Toplevel(padre)
        v.title(sanear(titulo, 60))
        v.transient(padre.winfo_toplevel())
        v.resizable(False, False)
        marco = ttk.Frame(v, padding=estilo.PAD)
        marco.pack(fill="both", expand=True)
        for texto in lineas:
            ttk.Label(marco, text=sanear(texto, 1200), wraplength=520, justify="left").pack(anchor="w", pady=2)
        if con_motivo:
            ttk.Label(marco, text=f"Motivo (opcional, maximo {MAX_MOTIVO} caracteres)").pack(anchor="w", pady=(8, 0))
            e = ttk.Entry(marco, textvariable=self._motivo, width=60)
            e.pack(anchor="w", fill="x")
        botones = ttk.Frame(marco)
        botones.pack(anchor="e", pady=(10, 0))
        self.b_confirmar = ttk.Button(botones, text="Confirmar", command=self.confirmar, style=estilo.PRIMARIO)
        self.b_confirmar.pack(side="left", padx=4)
        self.b_cancelar = ttk.Button(botones, text="Cancelar", command=self.cancelar, default="active",
                                     style=estilo.NEUTRO_BOTON)
        self.b_cancelar.pack(side="left", padx=4)
        v.bind("<Escape>", lambda _e: self.cancelar())
        v.bind("<Return>", lambda _e: self.cancelar())
        v.protocol("WM_DELETE_WINDOW", self.cancelar)
        estilo.centrar_dialogo(v, padre)
        v.grab_set()
        self.b_cancelar.focus_set()

    def _cerrar(self, confirmado: bool) -> None:
        if self._resuelto:
            return
        self._resuelto = True
        motivo = self._motivo.get()
        try:
            self.ventana.grab_release()
            self.ventana.destroy()
        except Exception:
            pass
        self._al_resolver(confirmado, sanear(motivo, MAX_MOTIVO) if confirmado else None)

    def confirmar(self) -> None:
        self._cerrar(True)

    def cancelar(self) -> None:
        self._cerrar(False)


class VistaSolicitudes:
    def __init__(self, tk, ttk, padre, ejecutar_accion):
        self._tk, self._ttk, self._padre = tk, ttk, padre
        self._dialogo = None
        self._guardia = False
        self._pintadas = None
        self._detalle_pintado = ()
        self.modelo = ModeloSolicitudes(ejecutar_accion, self._repintar)

        barra = ttk.Frame(padre)
        barra.pack(fill="x")
        self._b_actualizar = ttk.Button(barra, text="Actualizar", command=self.modelo.actualizar,
                                        style=estilo.PRIMARIO)
        self._b_actualizar.pack(side="left")

        cuerpo = ttk.Frame(padre)
        cuerpo.pack(fill="both", expand=True, pady=6)
        self._tabla = ttk.Treeview(cuerpo, columns=[c[0] for c in COLUMNAS], show="headings", height=8,
                                   selectmode="browse")
        for clave, titulo, ancho in COLUMNAS:
            self._tabla.heading(clave, text=titulo)
            self._tabla.column(clave, width=ancho, anchor="w", stretch=(clave == "descripcion"))
        barra_v = ttk.Scrollbar(cuerpo, orient="vertical", command=self._tabla.yview)
        self._tabla.configure(yscrollcommand=barra_v.set)
        self._tabla.pack(side="left", fill="both", expand=True)
        barra_v.pack(side="left", fill="y")
        self._tabla.bind("<<TreeviewSelect>>", self._al_seleccionar)
        estilo.preparar_tabla(self._tabla)

        self._detalle = tk.Text(padre, height=9, wrap="word", state="disabled", **estilo.OPCIONES_TEXTO)
        self._detalle.pack(fill="both", expand=False)

        acciones = ttk.Frame(padre)
        acciones.pack(fill="x", pady=6)
        self._botones = {}
        for columna, verbo in enumerate(VERBOS):
            b = ttk.Button(acciones, text=VERBOS[verbo][0], command=lambda v=verbo: self._pedir(v),
                           style=estilo.PELIGRO if verbo in PELIGROSOS else estilo.PRIMARIO)
            b.grid(row=0, column=columna, padx=3)
            self._botones[verbo] = b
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

    def _al_seleccionar(self, _evento=None) -> None:
        if self._guardia:
            return
        sel = self._tabla.selection()
        try:
            id_ = int(sel[0]) if sel else None
        except ValueError:
            id_ = None
        self.modelo.seleccionar(id_)

    def _pedir(self, verbo: str) -> None:
        """Toda accion pasa por el dialogo: sin Confirmar no se llama al modelo con confirmado=True."""
        if self._dialogo is not None or not self.modelo.botones()[verbo][1]:
            return
        lineas = self.modelo.lineas_confirmacion(verbo)
        if not lineas:
            return

        def resuelto(confirmado, motivo):
            self._dialogo = None
            self.modelo.decidir(verbo, confirmado, motivo)

        self._dialogo = DialogoConfirmacion(self._tk, self._ttk, self._padre, f"Confirmar: {VERBOS[verbo][0]}",
                                            lineas, verbo == "rechazar", resuelto)

    # ------------------------------------------------------------------ pintado

    def _repintar(self) -> None:
        m = self.modelo
        if m.filas is not self._pintadas:
            self._pintadas = m.filas
            self._guardia = True
            try:
                self._tabla.delete(*self._tabla.get_children())
                for i, f in enumerate(m.filas):
                    self._tabla.insert("", "end", iid=str(f.id), values=f.valores(), tags=(estilo.etiqueta_fila(i),))
                if m.seleccion is not None and self._tabla.exists(str(m.seleccion)):
                    self._tabla.selection_set(str(m.seleccion))
            finally:
                self._guardia = False
        d = m.detalle_actual()
        if d is not None:
            contenido = d.texto
        elif m.seleccion is not None:
            contenido = "Cargando detalle..."
        else:
            contenido = ""
        if contenido != self._detalle_pintado:
            self._detalle_pintado = contenido
            self._detalle.configure(state="normal")
            self._detalle.delete("1.0", "end")
            self._detalle.insert("end", contenido)  # texto plano
            self._detalle.configure(state="disabled")
        for verbo, (visible, activo) in m.botones().items():
            b = self._botones[verbo]
            if visible:
                b.grid()
            else:
                b.grid_remove()
            b.configure(state="normal" if activo else "disabled")
        self._b_actualizar.configure(state="disabled" if (m.ocupado or m.externo) else "normal")
        self._estado.set(sanear(m.mensaje, 300))
        estilo.aplicar_nivel(self._l_estado, m.mensaje)
