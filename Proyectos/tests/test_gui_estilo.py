"""Aspecto de la GUI (Fase 5, 5.7): paleta, contrastes y aplicacion defensiva de estilos con tk/ttk FALSOS.

Nada abre ventanas. La prueba de humo con Tk real solo corre si hay tkinter y pantalla.
"""
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from bastionlx.gui import estilo
from bastionlx.gui.vistas.login import VistaLogin, estilo_mensaje
from bastionlx.gui.vistas.principal import VistaPrincipal
from bastionlx.gui.vistas.restringida import VistaRestringida
from bastionlx.gui.vistas.solicitudes import DialogoConfirmacion, VistaSolicitudes
from bastionlx.gui.vistas.sistema import DialogoPalabra, DialogoResolver

SRC = Path(__file__).resolve().parent.parent / "src"
HEX = re.compile(r"#[0-9a-f]{6}")


# ------------------------------------------------------------------ paleta

def test_paleta_completa_y_bien_formada():
    nombres = {"FONDO", "TEXTO", "BLANCO", "ACENTO", "ACENTO_HOVER", "ACENTO_SUAVE", "ACENTO_CLARO", "BANDA_BOTON",
               "SUBTITULO", "PELIGRO_FONDO", "PELIGRO_HOVER", "PELIGRO_TEXTO", "PELIGRO_BORDE", "NEUTRO_FONDO",
               "NEUTRO_HOVER", "NEUTRO_BORDE", "DESHAB_FONDO", "DESHAB_TEXTO", "OK", "ATENCION", "ERROR", "FILA_IMPAR"}
    assert set(estilo.PALETA) == nombres
    for nombre, valor in estilo.PALETA.items():
        assert HEX.fullmatch(valor), (nombre, valor)
        assert getattr(estilo, nombre) == valor  # la tabla y las constantes no se separan


def test_paleta_sin_valores_duplicados():
    valores = list(estilo.PALETA.values())
    assert len(valores) == len(set(valores))


def test_el_fondo_sigue_siendo_el_gris_de_tk():
    assert estilo.FONDO == "#d9d9d9"


# ------------------------------------------------------------------ contraste

def test_contraste_valores_conocidos():
    assert estilo.razon_contraste("#000000", "#ffffff") == pytest.approx(21.0)
    assert estilo.razon_contraste("#ffffff", "#ffffff") == pytest.approx(1.0)
    assert estilo.razon_contraste("#ffffff", "#000000") == pytest.approx(21.0)  # simetrica
    assert estilo.razon_contraste("#767676", "#ffffff") == pytest.approx(4.54, abs=0.01)  # gris AA clasico


@pytest.mark.parametrize("malo", ["", "000000", "#fff", "#gggggg", None, 5])
def test_contraste_rechaza_colores_invalidos(malo):
    with pytest.raises(ValueError):
        estilo.luminancia(malo)


def test_todas_las_parejas_cumplen_el_minimo():
    assert estilo.PAREJAS
    nombres = [p[0] for p in estilo.PAREJAS]
    assert len(nombres) == len(set(nombres))
    for nombre, texto, fondo, minimo in estilo.PAREJAS:
        assert minimo in (estilo.MIN_TEXTO, estilo.MIN_INTERFAZ)
        assert texto in estilo.PALETA.values() and fondo in estilo.PALETA.values(), nombre
        assert estilo.razon_contraste(texto, fondo) >= minimo, (nombre, estilo.razon_contraste(texto, fondo))


def test_parejas_cubren_lo_esencial():
    nombres = " | ".join(p[0] for p in estilo.PAREJAS)
    for clave in ("boton primario", "boton de peligro", "boton neutro", "boton deshabilitado", "pestana seleccionada",
                  "pestana no seleccionada", "cabecera de tabla", "fila seleccionada", "nivel OK", "nivel ATENCION",
                  "nivel ERROR", "titulo de la banda", "boton de la banda"):
        assert clave in nombres, clave


def test_los_pares_texto_fondo_de_los_estilos_estan_en_parejas():
    """Cada estilo con foreground y background de la tabla definir_estilos() esta cubierto por PAREJAS."""
    cubiertas = {(t, f) for _, t, f, _ in estilo.PAREJAS}
    for nombre, config, _ in estilo.definir_estilos({}):
        if nombre == "." or "foreground" not in config or "background" not in config:
            continue
        par = (config["foreground"], config["background"])
        assert par in cubiertas, (nombre, par)


# ------------------------------------------------------------------ niveles

NIVELES = ("OK", "ATENCION", "ERROR", "INTEGRA", "ROTA")


def test_mapa_de_niveles_es_total():
    assert set(estilo.COLOR_NIVEL) == set(NIVELES) == set(estilo.ESTILO_NIVEL)
    for n in NIVELES:
        assert HEX.fullmatch(estilo.color_nivel(n))
        assert estilo.estilo_de_nivel(n).endswith(".TLabel")
    assert estilo.color_nivel("OK") == estilo.OK == estilo.color_nivel("INTEGRA")
    assert estilo.color_nivel("ERROR") == estilo.ERROR == estilo.color_nivel("ROTA")
    assert estilo.color_nivel("ATENCION") == estilo.ATENCION


@pytest.mark.parametrize("raro", ["", "ok", "otro", None, 3, "OK ", ("OK",)])
def test_nivel_desconocido_cae_al_neutro(raro):
    assert estilo.color_nivel(raro) == estilo.TEXTO
    assert estilo.estilo_de_nivel(raro) == estilo.ESTILO_NEUTRO == "TLabel"


@pytest.mark.parametrize("texto,nivel", [
    ("OK - scan: codigo de salida 0 = sin hallazgos", "OK"),
    ("ATENCION - scan: codigo de salida 2 = hay hallazgos SOSPECHOSOS", "ATENCION"),
    ("ERROR - scan: codigo de salida 1 = fallo", "ERROR"),
    ("ERROR: no se pudo consultar la sesion", "ERROR"),
    ("ERROR del nucleo al verificar (codigo 9): x", "ERROR"),
    ("Cadena de auditoria INTEGRA", "INTEGRA"),
    ("Cadena de auditoria ROTA (codigo 5) en la linea 3", "ROTA"),
    ("  OK", "OK"),
])
def test_nivel_de_texto_reconoce_lo_que_ya_dice_el_texto(texto, nivel):
    assert estilo.nivel_de_texto(texto) == nivel
    assert estilo.estilo_de_texto(texto) == estilo.ESTILO_NIVEL[nivel]


@pytest.mark.parametrize("texto", ["", "Hecho", "OKAPI", "ERRORES varios", "la cadena esta INTEGRA", "Cargando...", None,
                                   7])
def test_texto_sin_nivel_es_neutro(texto):
    assert estilo.nivel_de_texto(texto) is None
    assert estilo.estilo_de_texto(texto) == "TLabel"


def test_el_color_nunca_es_la_unica_senal():
    """El nivel se deduce del texto que ya trae su palabra: no se inventa ni se quita texto."""
    for texto in ("OK - x", "ATENCION - x", "ERROR - x", "Cadena de auditoria INTEGRA", "Cadena de auditoria ROTA"):
        assert estilo.nivel_de_texto(texto) in NIVELES and texto.split()[0] in ("OK", "ATENCION", "ERROR", "Cadena")


def test_estilo_de_mensajes_de_login():
    assert estilo_mensaje("") == "TLabel"
    assert estilo_mensaje("Sesion cerrada") == "TLabel"
    assert estilo_mensaje("Contrasena cambiada. Entra de nuevo.") == "TLabel"
    assert estilo_mensaje("credenciales incorrectas") == "Error.TLabel"
    assert estilo_mensaje("cuenta bloqueada hasta 10:35 UTC") == "Error.TLabel"


# ------------------------------------------------------------------ tabla de estilos

NOMBRES_ESPERADOS = {".", "TFrame", "TLabel", "TLabelframe", "TLabelframe.Label", "TEntry", "TNotebook",
                     "TNotebook.Tab", "Treeview", "Treeview.Heading", "Primario.TButton", "Peligro.TButton",
                     "Neutro.TButton", "Banda.TButton", "Banda.TFrame", "Banda.TLabel", "BandaTitulo.TLabel",
                     "BandaSub.TLabel", "Linea.TFrame", "Titulo.TLabel", "Ok.TLabel", "Atencion.TLabel",
                     "Error.TLabel", "Integra.TLabel", "Rota.TLabel"}


def _colores(valor):
    if isinstance(valor, str):
        if valor.startswith("#"):
            yield valor
    elif isinstance(valor, dict):
        for v in valor.values():
            yield from _colores(v)
    elif isinstance(valor, (list, tuple)):
        for v in valor:
            yield from _colores(v)


def test_definir_estilos_tiene_los_nombres_y_solo_colores_de_la_paleta():
    est = estilo.definir_estilos({"negrita": "N", "titulo": "T", "grande": "G"})
    nombres = [n for n, _, _ in est]
    assert len(nombres) == len(set(nombres))
    assert NOMBRES_ESPERADOS <= set(nombres)
    for nombre, config, mapa in est:
        for color in _colores(config) or ():
            assert color in estilo.PALETA.values(), (nombre, color)
        for color in _colores(mapa) or ():
            assert color in estilo.PALETA.values(), (nombre, color)


def test_estilos_sin_fuentes_no_ponen_font():
    for _, config, _ in estilo.definir_estilos(None):
        assert "font" not in config
    assert any("font" in c for _, c, _ in estilo.definir_estilos({"negrita": "N", "titulo": "T", "grande": "G"}))


def test_pestanas_y_botones_cubren_los_estados():
    est = {n: (c, m) for n, c, m in estilo.definir_estilos({})}
    _, mapa = est["TNotebook.Tab"]
    for opcion in ("background", "foreground"):
        assert {"selected", "active", "disabled"} <= {e for e, _ in mapa[opcion]}
    assert dict(mapa["background"])["selected"] == estilo.ACENTO
    assert dict(mapa["foreground"])["selected"] == estilo.BLANCO
    for boton in ("Primario.TButton", "Peligro.TButton", "Neutro.TButton", "Banda.TButton"):
        _, mapa = est[boton]
        assert dict(mapa["background"])["disabled"] == estilo.DESHAB_FONDO  # deshabilitado claramente distinto
        assert dict(mapa["foreground"])["disabled"] == estilo.DESHAB_TEXTO
    _, mapa = est["Treeview"]
    assert dict(mapa["background"])["selected"] == estilo.ACENTO and dict(mapa["foreground"])["selected"] == estilo.BLANCO
    assert est["Treeview"][0]["rowheight"] > 20


# ------------------------------------------------------------------ aplicar() con ttk y raiz falsos

class EstiloFalso:
    def __init__(self, registro):
        self.registro = registro

    def theme_use(self, nombre=None):
        self.registro.append(("theme", nombre))

    def configure(self, nombre, **kw):
        self.registro.append(("configure", nombre, kw))

    def map(self, nombre, **kw):
        self.registro.append(("map", nombre, kw))


class TtkFalso:
    def __init__(self):
        self.registro = []
        self.Style = lambda master=None: EstiloFalso(self.registro)


class EstiloQueFalla:
    def __init__(self, *a, **k):
        raise RuntimeError("no hay estilo")


class TtkQueFalla:
    Style = EstiloQueFalla


class EstiloQueFallaAlUsarse:
    def __init__(self, *a, **k):
        self.llamadas = 0

    def __getattr__(self, nombre):
        def fallar(*a, **k):
            raise RuntimeError(nombre)
        return fallar


class TtkFallaAlUsarse:
    Style = EstiloQueFallaAlUsarse


class RaizFalsa:
    def __init__(self, ancho=1920, alto=1080):
        self.llamadas = []
        self._p = (ancho, alto)

    def configure(self, **kw):
        self.llamadas.append(("configure", kw))

    def minsize(self, w, h):
        self.llamadas.append(("minsize", w, h))

    def geometry(self, g):
        self.llamadas.append(("geometry", g))

    def winfo_screenwidth(self):
        return self._p[0]

    def winfo_screenheight(self):
        return self._p[1]


class RaizQueFalla:
    def __getattr__(self, nombre):
        def fallar(*a, **k):
            raise RuntimeError(nombre)
        return fallar


@pytest.mark.parametrize("ttk", [TtkQueFalla(), TtkFallaAlUsarse(), object(), None])
@pytest.mark.parametrize("raiz", [RaizQueFalla(), object(), None])
def test_aplicar_no_propaga_nada_aunque_todo_falle(ttk, raiz, capsys):
    assert estilo.aplicar(raiz, ttk) is False
    salida = capsys.readouterr()
    assert salida.out == "" and salida.err == ""  # ni pantalla ni logs


def test_aplicar_con_ttk_que_falla_en_cada_llamada_sigue_con_el_resto():
    raiz = RaizFalsa()
    assert estilo.aplicar(raiz, TtkFallaAlUsarse()) is False
    assert ("geometry", "1000x640+460+220") in raiz.llamadas  # la ventana se configura aunque fallen los estilos


def test_aplicar_registra_los_estilos_esperados():
    ttk, raiz = TtkFalso(), RaizFalsa()
    estilo.aplicar(raiz, ttk)  # el icono y las fuentes necesitan Tk real: fallan en silencio con la raiz falsa
    assert ttk.registro[0] == ("theme", "clam")
    configurados = {r[1] for r in ttk.registro if r[0] == "configure"}
    assert NOMBRES_ESPERADOS <= configurados
    mapas = {r[1]: r[2] for r in ttk.registro if r[0] == "map"}
    assert {"TNotebook.Tab", "Treeview", "Primario.TButton", "Peligro.TButton"} <= set(mapas)
    assert all("font" not in r[2] for r in ttk.registro if r[0] == "configure")  # sin fuentes reales, sin font
    primario = next(r[2] for r in ttk.registro if r[0] == "configure" and r[1] == "Primario.TButton")
    assert primario["background"] == estilo.ACENTO_SUAVE and primario["foreground"] == estilo.TEXTO
    peligro = next(r[2] for r in ttk.registro if r[0] == "configure" and r[1] == "Peligro.TButton")
    assert peligro["background"] == estilo.PELIGRO_FONDO and peligro["foreground"] == estilo.PELIGRO_TEXTO
    punto = next(r[2] for r in ttk.registro if r[0] == "configure" and r[1] == ".")
    assert punto["background"] == estilo.FONDO  # clam trae su propio gris: se vuelve al de siempre


def test_aplicar_configura_la_ventana():
    raiz = RaizFalsa(1920, 1080)
    estilo.aplicar(raiz, TtkFalso())
    assert ("configure", {"background": estilo.FONDO}) in raiz.llamadas
    assert ("minsize", 800, 520) in raiz.llamadas
    assert ("geometry", "1000x640+460+220") in raiz.llamadas


def test_geometria_inicial_se_recorta_en_pantallas_pequenas():
    assert estilo.geometria_inicial(1920, 1080) == (1000, 640, 460, 220, 800, 520)
    ancho, alto, x, y, min_ancho, min_alto = estilo.geometria_inicial(640, 480)
    assert (ancho, alto, x, y) == (640, 480, 0, 0) and min_ancho <= 640 and min_alto <= 480


def test_posicion_centrada():
    assert estilo.posicion_centrada((100, 100, 1000, 600), (400, 200), (1920, 1080)) == (400, 300)
    assert estilo.posicion_centrada((0, 0, 100, 100), (400, 200), (1920, 1080)) == (0, 0)  # nunca fuera
    assert estilo.posicion_centrada((1800, 1000, 100, 100), (400, 200), (1920, 1080)) == (1520, 880)


class VentanaFalsa:
    def __init__(self, fallar=False):
        self.fallar, self.geo = fallar, None

    def update_idletasks(self):
        if self.fallar:
            raise RuntimeError("x")

    def winfo_toplevel(self):
        return self

    winfo_rootx = winfo_rooty = lambda self: 100
    winfo_width = lambda self: 1000
    winfo_height = lambda self: 600
    winfo_reqwidth = lambda self: 400
    winfo_reqheight = lambda self: 200
    winfo_screenwidth = lambda self: 1920
    winfo_screenheight = lambda self: 1080

    def geometry(self, g):
        self.geo = g


def test_centrar_dialogo_y_su_fail_safe():
    v = VentanaFalsa()
    estilo.centrar_dialogo(v, v)
    assert v.geo == "+400+300"
    estilo.centrar_dialogo(VentanaFalsa(fallar=True), VentanaFalsa())  # no lanza
    estilo.centrar_dialogo(object(), object())  # no lanza


def test_icono_dibujado_por_codigo():
    filas = estilo.pixeles_icono()
    assert len(filas) == 32 and all(len(f) == 32 for f in filas)
    usados = {c for f in filas for c in f}
    assert None in usados and estilo.ACENTO in usados and estilo.BLANCO in usados
    assert usados - {None} <= set(estilo.PALETA.values())
    assert filas[0][0] is None  # las esquinas son transparentes


def test_etiquetas_de_filas_alternan_y_preparar_tabla_no_lanza():
    assert [estilo.etiqueta_fila(i) for i in range(4)] == ["fila_par", "fila_impar", "fila_par", "fila_impar"]

    class Tabla:
        def __init__(self):
            self.tags = {}

        def tag_configure(self, tag, **kw):
            self.tags[tag] = kw

    t = Tabla()
    estilo.preparar_tabla(t)
    assert t.tags == {"fila_par": {"background": estilo.BLANCO}, "fila_impar": {"background": estilo.FILA_IMPAR}}
    estilo.preparar_tabla(object())  # sin tag_configure: no lanza
    estilo.aplicar_nivel(object(), "OK")  # sin configure: no lanza


def test_estilo_no_importa_tkinter_a_nivel_de_modulo():
    codigo = ("import sys; sys.path.insert(0, sys.argv[1]);"
              "import bastionlx.gui.estilo, bastionlx.gui.app, bastionlx.gui.vistas.login,"
              "bastionlx.gui.vistas.restringida, bastionlx.gui.vistas.principal;"
              "sys.exit(1 if any(m == 'tkinter' or m.startswith('tkinter.') for m in sys.modules) else 0)")
    r = subprocess.run([sys.executable, "-c", codigo, str(SRC)], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin"}, check=False)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------ las vistas usan estilos que existen

class W:
    def __init__(self, fab, clase, padre=None, **kw):
        self.fab, self.clase, self.padre, self.kw = fab, clase, padre, dict(kw)
        fab.todos.append(self)

    def configure(self, **kw):
        self.kw.update(kw)

    def cget(self, k):
        return self.kw.get(k)

    def winfo_toplevel(self):
        return self

    def register(self, fn):
        return "cmd"

    def after_idle(self, fn=None):
        return "after"

    def __getattr__(self, nombre):
        return lambda *a, **k: None


class Var:
    def __init__(self, value=""):
        self.v = value

    def get(self):
        return self.v

    def set(self, v):
        self.v = v

    def trace_add(self, *a):
        pass


class TablaFalsa(W):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.tags = {}

    def tag_configure(self, tag, **kw):
        self.tags[tag] = kw

    def get_children(self):
        return ()

    def selection(self):
        return ()

    def exists(self, iid):
        return False


class Fab:
    def __init__(self):
        self.todos = []

        class Mod:
            pass

        self.tk, self.ttk = Mod(), Mod()
        self.tk.StringVar = Var
        self.tk.Toplevel = lambda padre=None, **kw: W(self, "Toplevel", padre, **kw)
        self.tk.Text = lambda padre=None, **kw: W(self, "Text", padre, **kw)
        for nombre in ("Frame", "Label", "Button", "Entry", "LabelFrame", "Notebook", "Radiobutton", "Scrollbar"):
            setattr(self.ttk, nombre, (lambda n: lambda padre=None, **kw: W(self, n, padre, **kw))(nombre))
        self.ttk.Treeview = lambda padre=None, **kw: TablaFalsa(self, "Treeview", padre, **kw)

    def botones(self):
        return {str(w.kw.get("text")): w.kw.get("style") for w in self.todos if w.clase == "Button"}

    def estilos_usados(self):
        return {w.kw["style"] for w in self.todos if "style" in w.kw}


def _nombres_definidos():
    return {n for n, _, _ in estilo.definir_estilos({})} | {"TLabel"}


def test_login_estilos_y_mensajes():
    fab = Fab()
    v = VistaLogin(fab.tk, fab.ttk, W(fab, "Frame"), "admin1", lambda c, k: None)
    assert fab.botones() == {"Entrar": "Primario.TButton"}
    assert "bastionlx" in [str(w.kw.get("text")) for w in fab.todos]  # titulo de la banda
    v.mensaje("credenciales incorrectas")
    assert v._texto.kw["style"] == "Error.TLabel" and v._texto.kw["text"] == "credenciales incorrectas"
    v.mensaje("Sesion cerrada")
    assert v._texto.kw["style"] == "TLabel"
    assert fab.estilos_usados() <= _nombres_definidos()


def test_restringida_estilos():
    fab = Fab()
    v = VistaRestringida(fab.tk, fab.ttk, W(fab, "Frame"), lambda a, n, r: None, lambda: None)
    assert fab.botones() == {"Cambiar contrasena": "Primario.TButton", "Cerrar sesion": "Neutro.TButton"}
    v.mensaje("las contrasenas no coinciden")
    assert v._texto.kw["style"] == "Error.TLabel"
    assert fab.estilos_usados() <= _nombres_definidos()


def test_principal_banda_y_botones_de_sesion():
    fab = Fab()
    v = VistaPrincipal(fab.tk, fab.ttk, W(fab, "Frame"), "admin1", lambda: None, lambda: None)
    assert fab.botones() == {"Cerrar todas mis sesiones": "Peligro.TButton", "Cerrar sesion": "Banda.TButton"}
    assert "Banda.TFrame" in fab.estilos_usados() and "Linea.TFrame" in fab.estilos_usados()
    v.mensaje("ATENCION - scan: hay hallazgos")
    assert v._texto.kw["style"] == "Atencion.TLabel"
    v.mensaje("Cadena de auditoria ROTA (codigo 5)")
    assert v._texto.kw["style"] == "Rota.TLabel"
    v.mensaje("")
    assert v._texto.kw["style"] == "TLabel"
    assert fab.estilos_usados() <= _nombres_definidos()


def test_solicitudes_botones_tabla_y_texto():
    fab = Fab()
    VistaSolicitudes(fab.tk, fab.ttk, W(fab, "Frame"), lambda *a, **k: True)
    assert fab.botones() == {"Actualizar": "Primario.TButton", "Aprobar": "Primario.TButton",
                             "Rechazar": "Peligro.TButton", "Liberar": "Primario.TButton",
                             "Terminar": "Peligro.TButton"}
    tabla = next(w for w in fab.todos if w.clase == "Treeview")
    assert set(tabla.tags) == {"fila_par", "fila_impar"}
    texto = next(w for w in fab.todos if w.clase == "Text")
    assert texto.kw["font"] == "TkFixedFont" and texto.kw["state"] == "disabled"
    assert fab.estilos_usados() <= _nombres_definidos()


def test_dialogos_confirmar_primario_cancelar_neutro_y_peligro_en_init_baseline():
    fab = Fab()
    padre = W(fab, "Frame")
    d = DialogoConfirmacion(fab.tk, fab.ttk, padre, "t", ["x"], False, lambda c, m: None)
    assert d.b_confirmar.kw["style"] == "Primario.TButton" and d.b_cancelar.kw["style"] == "Neutro.TButton"
    assert d.b_cancelar.kw["default"] == "active"  # Cancelar sigue siendo el boton por defecto
    p = DialogoPalabra(fab.tk, fab.ttk, padre, "t", ["x"], lambda x: None)
    assert p.b_ok.kw["style"] == "Peligro.TButton" and p.b_cancelar.kw["style"] == "Neutro.TButton"
    r = DialogoResolver(fab.tk, fab.ttk, padre, "t", ["x"], lambda x: None)
    assert r.b_ok.kw["style"] == "Primario.TButton" and r.b_cancelar.kw["default"] == "active"
    assert fab.estilos_usados() <= _nombres_definidos()


# ------------------------------------------------------------------ humo con Tk real (solo con pantalla)

_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_estilo_con_tk_real():
    import tkinter as tk
    from tkinter import ttk
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no se pudo abrir la pantalla")
    try:
        root.withdraw()
        assert estilo.aplicar(root, ttk) is True
        st = ttk.Style(root)
        assert st.theme_use() == "clam"
        assert st.lookup("Primario.TButton", "background") == estilo.ACENTO_SUAVE
        assert st.lookup("Peligro.TButton", "foreground") == estilo.PELIGRO_TEXTO
        assert st.lookup("TFrame", "background") == estilo.FONDO
        marco = ttk.Frame(root)
        ttk.Button(marco, text="x", style=estilo.PRIMARIO).pack()
        ttk.Button(marco, text="y", style="Inexistente.TButton").pack()  # un estilo sin definir no rompe el arranque
    finally:
        root.destroy()
