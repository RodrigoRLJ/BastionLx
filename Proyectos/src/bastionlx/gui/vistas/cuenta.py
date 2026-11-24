"""Pestana Cuenta (Fase 5, 5.6). Vista delgada: tk y ttk llegan por parametro (no se importa tkinter).

La logica (llamadas al nucleo, exclusion, dialogo TOTP en dos pasos, borrado del secreto) esta en gui/cuenta.py.
Aqui solo se pinta. El secreto TOTP nuevo se muestra en un ttk.Label (texto NO seleccionable): no hay Entry ni Text
para el, ni boton de copiar, ni QR, ni menu de copia, y nunca pasa por el portapapeles. Al cerrar el dialogo se
vacia el Label y se destruye la ventana.
"""

from bastionlx.gui import estilo
from bastionlx.gui.cliente import sanear
from bastionlx.gui.cuenta import AVISO_CUENTA_ATRAS, POLITICA, ModeloCuenta
from bastionlx.gui.vistas.login import codigo_parcial_valido


class _Dialogo:
    """Toplevel modal propio: Cancelar es el boton por defecto y Escape cancela."""

    def __init__(self, tk, ttk, padre, titulo: str):
        self._tk, self._ttk, self._padre = tk, ttk, padre
        self.cerrado = False
        self.ventana = v = tk.Toplevel(padre)
        v.title(sanear(titulo, 60))
        v.transient(padre.winfo_toplevel())
        v.resizable(False, False)
        self.marco = ttk.Frame(v, padding=estilo.PAD)
        self.marco.pack(fill="both", expand=True)
        v.bind("<Escape>", lambda _e: self.cancelar())
        v.protocol("WM_DELETE_WINDOW", self.cancelar)

    def _entrada(self, padre, texto: str, var, fila: int, codigo: bool = False, accion=None):
        self._ttk.Label(padre, text=texto).grid(row=fila, column=0, sticky="w", pady=2)
        if codigo:
            vcmd = (padre.register(codigo_parcial_valido), "%P")
            e = self._ttk.Entry(padre, textvariable=var, width=10, validate="key", validatecommand=vcmd)
            e.grid(row=fila, column=1, sticky="w", pady=2)
        else:
            e = self._ttk.Entry(padre, textvariable=var, show="*", width=30)
            e.grid(row=fila, column=1, pady=2)
        if accion is not None:
            e.bind("<Return>", lambda _e: (accion(), "break")[1])
        return e

    def _final(self) -> None:
        v = self.ventana
        v.bind("<Return>", lambda _e: self.cancelar())
        estilo.centrar_dialogo(v, self._padre)
        v.grab_set()

    def _destruir(self) -> None:
        if self.cerrado:
            return
        self.cerrado = True
        try:
            self.ventana.grab_release()
            self.ventana.destroy()
        except Exception:
            pass

    def forzar(self) -> None:
        """La vista que lo contiene desaparece: se destruye sin esperar al modelo."""
        self._destruir()

    def cancelar(self) -> None:
        raise NotImplementedError


class DialogoClave(_Dialogo):
    """Cambiar contrasena: tres campos con show="*" que se vacian tras CADA intento. El motivo de error del nucleo
    sale en `mensaje_clave` del modelo (nunca repite una contrasena)."""

    def __init__(self, tk, ttk, padre, modelo: ModeloCuenta, al_cerrar):
        super().__init__(tk, ttk, padre, "Cambiar contrasena")
        self._modelo, self._al_cerrar = modelo, al_cerrar
        ttk.Label(self.marco, text=POLITICA, wraplength=420, justify="left").pack(anchor="w", pady=(0, 8))
        campos = ttk.Frame(self.marco)
        campos.pack(anchor="w")
        self._vars = [tk.StringVar() for _ in range(3)]
        entradas = [self._entrada(campos, texto, var, fila, accion=self._enviar)
                    for fila, (texto, var) in enumerate(zip(("Contrasena actual", "Contrasena nueva", "Repite la nueva"),
                                                           self._vars))]
        botones = ttk.Frame(self.marco)
        botones.pack(anchor="e", pady=(10, 0))
        self.b_cambiar = ttk.Button(botones, text="Cambiar contrasena", command=self._enviar, style=estilo.PRIMARIO)
        self.b_cambiar.pack(side="left", padx=4)
        self.b_cancelar = ttk.Button(botones, text="Cancelar", command=self.cancelar, default="active",
                                     style=estilo.NEUTRO_BOTON)
        self.b_cancelar.pack(side="left", padx=4)
        self._texto = ttk.Label(self.marco, text="", wraplength=420, justify="left")
        self._texto.pack(anchor="w", pady=(6, 0))
        self._final()
        entradas[0].focus_set()
        self.repintar()

    def vaciar(self) -> None:
        for v in self._vars:
            v.set("")

    def _enviar(self) -> None:
        if not self._modelo.botones_activos():
            return
        actual, nueva, repeticion = (v.get() for v in self._vars)
        self.vaciar()  # tras CADA intento los tres campos quedan vacios
        self._modelo.cambiar_clave(actual, nueva, repeticion)

    def repintar(self) -> None:
        if self.cerrado:
            return
        self.b_cambiar.configure(state="normal" if self._modelo.botones_activos() else "disabled")
        self._texto.configure(text=sanear(self._modelo.mensaje_clave, 300))

    def cancelar(self) -> None:
        if self._modelo.ocupado:  # no se cierra con una llamada en curso
            return
        self.vaciar()
        self._destruir()
        self._al_cerrar()


class DialogoReinicioTotp(_Dialogo):
    """Reiniciar TOTP en dos pasos. Paso 1: contrasena actual y codigo actual. Paso 2: el secreto nuevo (Label, en
    grupos de 4, una sola vez), cuenta atras del plazo de 300 s, campo de codigo y Confirmar/Cancelar."""

    def __init__(self, tk, ttk, padre, modelo, al_cerrar):
        super().__init__(tk, ttk, padre, "Reiniciar TOTP")
        self._modelo, self._al_cerrar = modelo, al_cerrar
        self._p2 = False
        self._lbl_secreto = self._lbl_cuenta = None
        self._after = None
        self._clave, self._codigo, self._codigo2 = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self._paso1 = ttk.Frame(self.marco)
        self._paso1.pack(anchor="w")
        ttk.Label(self._paso1, text="Escribe tu contrasena actual y un codigo actual de tu aplicacion de codigos.",
                  wraplength=420, justify="left").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        e = self._entrada(self._paso1, "Contrasena actual", self._clave, 1, accion=self._continuar)
        self._entrada(self._paso1, "Codigo actual (6 digitos)", self._codigo, 2, codigo=True, accion=self._continuar)
        self._botones1 = ttk.Frame(self._paso1)
        self._botones1.grid(row=3, column=0, columnspan=2, sticky="e", pady=(10, 0))
        self.b_continuar = ttk.Button(self._botones1, text="Continuar", command=self._continuar,
                                      style=estilo.PRIMARIO)
        self.b_continuar.pack(side="left", padx=4)
        self.b_cancelar = ttk.Button(self._botones1, text="Cancelar", command=self.cancelar, default="active",
                                     style=estilo.NEUTRO_BOTON)
        self.b_cancelar.pack(side="left", padx=4)
        self._paso2 = ttk.Frame(self.marco)
        self._texto = ttk.Label(self.marco, text="", wraplength=420, justify="left")
        self._texto.pack(anchor="w", pady=(6, 0))
        self._final()
        e.focus_set()
        self._after = self.ventana.after(1000, self._tick)
        self.repintar()

    # ------------------------------------------------------------------ paso 2

    def _mostrar_paso2(self) -> None:
        ttk = self._ttk
        self._p2 = True
        self._paso1.pack_forget()
        p = self._paso2
        p.pack(anchor="w")
        ttk.Label(p, text="Se muestra una sola vez. Anotalo en tu aplicacion de codigos y escribe aqui el codigo "
                          "que genera.", wraplength=420, justify="left").grid(row=0, column=0, columnspan=2, sticky="w")
        secreto = self._modelo.secreto_visible()
        # Label (no seleccionable), sin Entry ni Text, sin boton de copiar y sin menu contextual.
        self._lbl_secreto = ttk.Label(p, text=secreto, font="TkFixedFont", takefocus=False)
        self._lbl_secreto.grid(row=1, column=0, columnspan=2, pady=10)
        secreto = ""
        self._lbl_cuenta = ttk.Label(p, text="")
        self._lbl_cuenta.grid(row=2, column=0, columnspan=2, sticky="w")
        e = self._entrada(p, "Codigo (6 digitos)", self._codigo2, 3, codigo=True, accion=self._confirmar)
        botones = ttk.Frame(p)
        botones.grid(row=4, column=0, columnspan=2, sticky="e", pady=(10, 0))
        self.b_confirmar = ttk.Button(botones, text="Confirmar", command=self._confirmar, style=estilo.PRIMARIO)
        self.b_confirmar.pack(side="left", padx=4)
        self.b_cancelar2 = ttk.Button(botones, text="Cancelar", command=self.cancelar, default="active",
                                      style=estilo.NEUTRO_BOTON)
        self.b_cancelar2.pack(side="left", padx=4)
        e.focus_set()

    def _continuar(self) -> None:
        if not self._modelo.botones_activos() or self._modelo.paso != 1:
            return
        clave, codigo = self._clave.get(), self._codigo.get()
        self._clave.set("")  # tras CADA intento los campos quedan vacios
        self._codigo.set("")
        self._modelo.continuar(clave, codigo)

    def _confirmar(self) -> None:
        if not self._modelo.botones_activos() or self._modelo.paso != 2:
            return
        codigo = self._codigo2.get()
        self._codigo2.set("")  # tras un codigo erroneo (y tras cualquiera) el campo queda limpio
        self._modelo.confirmar(codigo)

    # ------------------------------------------------------------------ pintado y cierre

    def _tick(self) -> None:
        self._after = None
        if self.cerrado:
            return
        self._modelo.vencer()  # con el plazo agotado aborta (el modelo avisa por su callback)
        if not self.cerrado:
            self.repintar()
            if not self.cerrado:
                self._after = self.ventana.after(1000, self._tick)

    def repintar(self) -> None:
        if self.cerrado:
            return
        m = self._modelo
        if m.terminado:
            self._destruir()
            self._al_cerrar()
            return
        if m.paso == 2 and not self._p2:
            self._mostrar_paso2()
        activo = "normal" if m.botones_activos() else "disabled"
        self.b_continuar.configure(state=activo)
        if self._p2:
            self.b_confirmar.configure(state=activo)
            s = max(0, m.restante())
            self._lbl_cuenta.configure(text=f"Tiempo restante: {s // 60:02d}:{s % 60:02d} - intentos restantes: "
                                            f"{m.intentos_restantes()}")
        self._texto.configure(text=sanear(m.mensaje, 300))

    def cancelar(self) -> None:
        """Cancelar, Escape y cerrar la ventana: aborta sin confirmar. La ventana se cierra cuando el modelo termina."""
        if self.cerrado:
            return
        self._modelo.cancelar()
        self.repintar()

    def _destruir(self) -> None:
        if self.cerrado:
            return
        if self._lbl_secreto is not None:
            try:
                self._lbl_secreto.configure(text="")  # el secreto sale del widget antes de destruirlo
            except Exception:
                pass
            self._lbl_secreto = None
        if self._after is not None:
            try:
                self.ventana.after_cancel(self._after)
            except Exception:
                pass
            self._after = None
        for v in (self._clave, self._codigo, self._codigo2):
            v.set("")
        super()._destruir()


class VistaCuenta:
    def __init__(self, tk, ttk, padre, anfitrion, al_cerrar, al_cerrar_todas):
        self._tk, self._ttk, self._padre = tk, ttk, padre
        self._dlg_clave = self._dlg_totp = None
        self.modelo = ModeloCuenta(anfitrion, self._repintar)

        marco = ttk.LabelFrame(padre, text="Estado de la sesion", padding=estilo.PAD_CHICO + 2)
        marco.pack(fill="x")
        self._b_estado = ttk.Button(marco, text="Actualizar estado", command=self.modelo.actualizar_estado,
                                    style=estilo.PRIMARIO)
        self._b_estado.pack(anchor="w")
        self._estado = tk.StringVar(value="")
        ttk.Label(marco, textvariable=self._estado, wraplength=680, justify="left").pack(anchor="w", pady=(4, 0))
        ttk.Label(marco, text=AVISO_CUENTA_ATRAS, wraplength=680, justify="left").pack(anchor="w", pady=(4, 0))

        marco2 = ttk.LabelFrame(padre, text="Credenciales", padding=estilo.PAD_CHICO + 2)
        marco2.pack(fill="x", pady=(8, 0))
        self._b_clave = ttk.Button(marco2, text="Cambiar contrasena...", command=self._abrir_clave,
                                   style=estilo.PRIMARIO)
        self._b_clave.pack(side="left", padx=3)
        self._b_totp = ttk.Button(marco2, text="Reiniciar TOTP...", command=self._abrir_totp, style=estilo.PRIMARIO)
        self._b_totp.pack(side="left", padx=3)
        ttk.Label(marco2, text="Cambiar la contrasena o reiniciar el TOTP cierra todas tus sesiones.").pack(
            side="left", padx=8)

        marco3 = ttk.LabelFrame(padre, text="Sesiones", padding=estilo.PAD_CHICO + 2)
        marco3.pack(fill="x", pady=(8, 0))
        self._b_sesion = ttk.Button(marco3, text="Cerrar sesion", command=al_cerrar, style=estilo.NEUTRO_BOTON)
        self._b_sesion.pack(side="left", padx=3)
        self._b_todas = ttk.Button(marco3, text="Cerrar todas mis sesiones", command=al_cerrar_todas,
                                   style=estilo.PELIGRO)
        self._b_todas.pack(side="left", padx=3)

        self._linea = tk.StringVar(value="")
        self._l_linea = ttk.Label(padre, textvariable=self._linea, wraplength=680, justify="left")
        self._l_linea.pack(anchor="w", pady=(8, 0))
        self._repintar()

    # ------------------------------------------------------------------ eventos

    def ocupado(self, valor: bool) -> None:
        self.modelo.externo = bool(valor)
        self._repintar()

    def _abrir_clave(self) -> None:
        if self._dlg_clave is not None or not self.modelo.botones_activos():
            return
        self.modelo.mensaje_clave = ""
        self._dlg_clave = DialogoClave(self._tk, self._ttk, self._padre, self.modelo, self._clave_cerrada)

    def _clave_cerrada(self) -> None:
        self._dlg_clave = None
        self._repintar()

    def _abrir_totp(self) -> None:
        if self._dlg_totp is not None:
            return
        m = self.modelo.abrir_totp()
        if m is not None:
            self._dlg_totp = DialogoReinicioTotp(self._tk, self._ttk, self._padre, m, self._totp_cerrado)
            self._dlg_totp.repintar()

    def _totp_cerrado(self) -> None:
        self._dlg_totp = None
        self._repintar()

    def cerrar(self) -> None:
        """La vista desaparece (cambio de pantalla o ventana): destruye los dialogos y aborta el reinicio de TOTP."""
        for d in (self._dlg_totp, self._dlg_clave):
            if d is not None:
                try:
                    d.forzar()
                except Exception:
                    pass
        self._dlg_totp = self._dlg_clave = None
        self.modelo.cerrar()

    # ------------------------------------------------------------------ pintado

    def _repintar(self) -> None:
        m = self.modelo
        estado = "normal" if m.botones_activos() else "disabled"
        for b in (self._b_estado, self._b_clave, self._b_totp, self._b_sesion, self._b_todas):
            b.configure(state=estado)
        self._estado.set(sanear(m.texto_estado, 300))
        self._linea.set(sanear(m.mensaje, 300))
        estilo.aplicar_nivel(self._l_linea, m.mensaje)
        if self._dlg_clave is not None:
            self._dlg_clave.repintar()
        if self._dlg_totp is not None:
            self._dlg_totp.repintar()
