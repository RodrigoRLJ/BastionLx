"""Aspecto de la GUI (Fase 5, bloque 5.7). SOLO presentacion: no cambia ninguna logica ni regla de seguridad.

Este modulo no importa tkinter a nivel de modulo: aplicar() recibe la raiz y el modulo ttk por parametro, y solo
importa tkinter.font / tkinter dentro de funciones protegidas. Es opcional y fail-safe: cualquier error al aplicar
el estilo se captura y la aplicacion sigue con el aspecto por defecto (sin escribir nada en pantalla ni en logs).

Contiene la paleta, la tabla PAREJAS (texto/fondo con su contraste minimo, comprobada en los tests), la tabla de
estilos ttk, el mapa de niveles a colores y las pequenas ayudas de las vistas (filas alternas, centrado).
"""

import importlib
import re

# ------------------------------------------------------------------ paleta (el fondo es el gris por defecto de Tk)

FONDO = "#d9d9d9"          # fondo de ventanas y pestanas (el gris de siempre)
TEXTO = "#1a1a1a"          # texto normal sobre FONDO, blanco y tonos claros
BLANCO = "#ffffff"         # tablas (filas pares), campos de texto y texto sobre el acento
ACENTO = "#14395b"         # azul marino: banda superior, pestana seleccionada, borde del boton primario, seleccion
ACENTO_HOVER = "#1f5080"   # linea bajo la banda
ACENTO_SUAVE = "#b9c9dc"   # pestana no seleccionada y boton primario; cabecera de tabla con el raton encima
ACENTO_CLARO = "#c4d3e5"   # cabecera de tabla; pestana y boton primario con el raton encima; borde claro del icono
BANDA_BOTON = "#dce6f1"    # boton legible sobre la banda
SUBTITULO = "#c9d8e8"      # linea descriptiva sobre la banda
PELIGRO_FONDO = "#f3c9c9"  # boton de peligro (rojo suave)
PELIGRO_HOVER = "#ebb0b0"
PELIGRO_TEXTO = "#6b1010"
PELIGRO_BORDE = "#9b2226"
NEUTRO_FONDO = "#eeeeee"   # boton neutro (Cancelar, Cerrar sesion en Cuenta)
NEUTRO_HOVER = "#e0e0e0"
NEUTRO_BORDE = "#595959"
DESHAB_FONDO = "#c6c6c6"   # cualquier boton deshabilitado: gris liso y texto apagado
DESHAB_TEXTO = "#4d4d4d"
OK = "#14602b"             # verde oscuro
ATENCION = "#7a4a00"       # ambar oscuro
ERROR = "#8b1a1a"          # rojo oscuro
FILA_IMPAR = "#eef2f7"     # fila alterna muy sutil (las pares son BLANCO)

PALETA = {
    "FONDO": FONDO, "TEXTO": TEXTO, "BLANCO": BLANCO, "ACENTO": ACENTO, "ACENTO_HOVER": ACENTO_HOVER,
    "ACENTO_SUAVE": ACENTO_SUAVE, "ACENTO_CLARO": ACENTO_CLARO, "BANDA_BOTON": BANDA_BOTON,
    "SUBTITULO": SUBTITULO, "PELIGRO_FONDO": PELIGRO_FONDO, "PELIGRO_HOVER": PELIGRO_HOVER,
    "PELIGRO_TEXTO": PELIGRO_TEXTO, "PELIGRO_BORDE": PELIGRO_BORDE, "NEUTRO_FONDO": NEUTRO_FONDO,
    "NEUTRO_HOVER": NEUTRO_HOVER, "NEUTRO_BORDE": NEUTRO_BORDE, "DESHAB_FONDO": DESHAB_FONDO,
    "DESHAB_TEXTO": DESHAB_TEXTO, "OK": OK, "ATENCION": ATENCION, "ERROR": ERROR, "FILA_IMPAR": FILA_IMPAR,
}

# ------------------------------------------------------------------ contraste (WCAG 2.x)

MIN_TEXTO = 4.5   # texto normal
MIN_INTERFAZ = 3.0  # elementos de interfaz grandes (bordes, botones sobre la banda)

_RE_HEX = re.compile(r"#[0-9a-fA-F]{6}")


def luminancia(color: str) -> float:
    """Luminancia relativa de un color "#rrggbb" (0 negro, 1 blanco)."""
    if not isinstance(color, str) or not _RE_HEX.fullmatch(color):
        raise ValueError(f"color no valido: {color!r}")
    canales = []
    for i in (1, 3, 5):
        c = int(color[i:i + 2], 16) / 255
        canales.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * canales[0] + 0.7152 * canales[1] + 0.0722 * canales[2]


def razon_contraste(a: str, b: str) -> float:
    """Razon de contraste entre dos colores (de 1 a 21); es simetrica."""
    mayor, menor = sorted((luminancia(a), luminancia(b)), reverse=True)
    return (mayor + 0.05) / (menor + 0.05)


# (nombre, color de texto o de elemento, color de fondo, razon minima)
PAREJAS = (
    ("texto general sobre el fondo", TEXTO, FONDO, MIN_TEXTO),
    ("texto sobre blanco (campos, texto de detalle, filas pares)", TEXTO, BLANCO, MIN_TEXTO),
    ("texto sobre fila impar", TEXTO, FILA_IMPAR, MIN_TEXTO),
    ("titulo de la banda", BLANCO, ACENTO, MIN_TEXTO),
    ("linea descriptiva de la banda", SUBTITULO, ACENTO, MIN_TEXTO),
    ("boton primario", TEXTO, ACENTO_SUAVE, MIN_TEXTO),
    ("boton primario con el raton encima", TEXTO, ACENTO_CLARO, MIN_TEXTO),
    ("boton de la banda", ACENTO, BANDA_BOTON, MIN_TEXTO),
    ("boton de la banda con el raton encima", ACENTO, ACENTO_CLARO, MIN_TEXTO),
    ("boton de peligro", PELIGRO_TEXTO, PELIGRO_FONDO, MIN_TEXTO),
    ("boton de peligro con el raton encima", PELIGRO_TEXTO, PELIGRO_HOVER, MIN_TEXTO),
    ("boton neutro", TEXTO, NEUTRO_FONDO, MIN_TEXTO),
    ("boton neutro con el raton encima", TEXTO, NEUTRO_HOVER, MIN_TEXTO),
    ("boton deshabilitado", DESHAB_TEXTO, DESHAB_FONDO, MIN_TEXTO),
    ("pestana seleccionada", BLANCO, ACENTO, MIN_TEXTO),
    ("pestana no seleccionada", TEXTO, ACENTO_SUAVE, MIN_TEXTO),
    ("pestana con el raton encima", TEXTO, ACENTO_CLARO, MIN_TEXTO),
    ("cabecera de tabla", TEXTO, ACENTO_CLARO, MIN_TEXTO),
    ("cabecera de tabla con el raton encima", TEXTO, ACENTO_SUAVE, MIN_TEXTO),
    ("fila seleccionada", BLANCO, ACENTO, MIN_TEXTO),
    ("titulo de seccion", ACENTO, FONDO, MIN_TEXTO),
    ("nivel OK", OK, FONDO, MIN_TEXTO),
    ("nivel ATENCION", ATENCION, FONDO, MIN_TEXTO),
    ("nivel ERROR", ERROR, FONDO, MIN_TEXTO),
    ("borde del acento sobre el fondo", ACENTO, FONDO, MIN_INTERFAZ),
    ("borde neutro sobre el fondo", NEUTRO_BORDE, FONDO, MIN_INTERFAZ),
    ("borde de peligro sobre el fondo", PELIGRO_BORDE, FONDO, MIN_INTERFAZ),
    ("boton de la banda sobre la banda", BANDA_BOTON, ACENTO, MIN_INTERFAZ),
    ("boton de peligro sobre la banda", PELIGRO_FONDO, ACENTO, MIN_INTERFAZ),
)

# ------------------------------------------------------------------ niveles (el texto siempre dice el nivel)

NEUTRO = "neutro"
COLOR_NIVEL = {"OK": OK, "ATENCION": ATENCION, "ERROR": ERROR, "INTEGRA": OK, "ROTA": ERROR}
ESTILO_NIVEL = {"OK": "Ok.TLabel", "ATENCION": "Atencion.TLabel", "ERROR": "Error.TLabel",
                "INTEGRA": "Integra.TLabel", "ROTA": "Rota.TLabel"}
ESTILO_NEUTRO = "TLabel"
_RE_PALABRA = re.compile(r"[A-Z]+")


def color_nivel(nivel) -> str:
    """Color del nivel; cualquier cosa desconocida cae al color de texto neutro."""
    return COLOR_NIVEL.get(nivel, TEXTO) if isinstance(nivel, str) else TEXTO


def estilo_de_nivel(nivel) -> str:
    return ESTILO_NIVEL.get(nivel, ESTILO_NEUTRO) if isinstance(nivel, str) else ESTILO_NEUTRO


def nivel_de_texto(texto):
    """Nivel que ya dice el propio texto de la linea de estado (OK, ATENCION, ERROR, INTEGRA, ROTA) o None.
    Solo lee el principio del texto; no cambia lo que se muestra."""
    if not isinstance(texto, str):
        return None
    t = texto.lstrip()
    if t.startswith("Cadena de auditoria INTEGRA"):
        return "INTEGRA"
    if t.startswith("Cadena de auditoria ROTA"):
        return "ROTA"
    m = _RE_PALABRA.match(t)
    if m and m.group(0) in ("OK", "ATENCION", "ERROR") and not t[m.end():m.end() + 1].isalnum():
        return m.group(0)
    return None


def estilo_de_texto(texto) -> str:
    return estilo_de_nivel(nivel_de_texto(texto))


# ------------------------------------------------------------------ estilos de botones, etiquetas y filas

PRIMARIO = "Primario.TButton"
PELIGRO = "Peligro.TButton"
NEUTRO_BOTON = "Neutro.TButton"
BANDA_BOTON_ESTILO = "Banda.TButton"
BANDA_MARCO = "Banda.TFrame"
BANDA_ETIQUETA = "Banda.TLabel"
BANDA_TITULO = "BandaTitulo.TLabel"
BANDA_SUBTITULO = "BandaSub.TLabel"
LINEA = "Linea.TFrame"
TITULO = "Titulo.TLabel"

PAD = 12        # padding de pestanas, dialogos y formularios
PAD_CHICO = 6   # padding de barras y bandas

TAG_PAR, TAG_IMPAR = "fila_par", "fila_impar"

OPCIONES_TEXTO = {  # tk.Text de solo lectura (detalles): monoespaciado, margen y borde de acento suave
    "font": "TkFixedFont", "padx": 8, "pady": 6, "background": BLANCO, "foreground": TEXTO,
    "selectbackground": ACENTO, "selectforeground": BLANCO, "relief": "flat", "borderwidth": 0,
    "highlightthickness": 1, "highlightbackground": ACENTO_SUAVE, "highlightcolor": ACENTO,
}


def etiqueta_fila(indice: int) -> str:
    return TAG_IMPAR if indice % 2 else TAG_PAR


def preparar_tabla(tabla) -> None:
    """Colores de las filas alternas (tags) de un Treeview. Nunca lanza."""
    try:
        tabla.tag_configure(TAG_PAR, background=BLANCO)
        tabla.tag_configure(TAG_IMPAR, background=FILA_IMPAR)
    except Exception:
        pass


def aplicar_estilo(widget, nombre: str) -> None:
    """Cambia el estilo de un widget ttk. Nunca lanza."""
    try:
        widget.configure(style=nombre)
    except Exception:
        pass


def aplicar_nivel(etiqueta, texto) -> None:
    """Colorea una etiqueta segun el nivel que ya dice su texto. Nunca lanza."""
    aplicar_estilo(etiqueta, estilo_de_texto(texto))


def crear_banda(ttk, padre, subtitulo: str):
    """Banda de acento con el titulo "bastionlx" y una linea descriptiva, y la linea de acento debajo.
    Se empaqueta arriba, a todo lo ancho. Devuelve la banda."""
    banda = ttk.Frame(padre, style=BANDA_MARCO, padding=(PAD, 10))
    ttk.Label(banda, text="bastionlx", style=BANDA_TITULO).pack(anchor="w")
    ttk.Label(banda, text=subtitulo, style=BANDA_SUBTITULO).pack(anchor="w")
    banda.pack(fill="x")
    ttk.Frame(padre, style=LINEA, height=3).pack(fill="x")
    return banda


def _fuente(fuentes: dict, clave: str) -> dict:
    nombre = fuentes.get(clave)
    return {"font": nombre} if nombre else {}


def _boton(fondo, texto, hover, borde, fuentes) -> tuple[dict, dict]:
    config = {"background": fondo, "foreground": texto, "bordercolor": borde, "lightcolor": fondo,
              "darkcolor": fondo, "focuscolor": texto, "relief": "flat", "padding": [14, 6],
              **_fuente(fuentes, "negrita")}
    mapa = {"background": [("disabled", DESHAB_FONDO), ("pressed", hover), ("active", hover)],
            "foreground": [("disabled", DESHAB_TEXTO)],
            "lightcolor": [("disabled", DESHAB_FONDO), ("pressed", hover), ("active", hover)],
            "darkcolor": [("disabled", DESHAB_FONDO), ("pressed", hover), ("active", hover)],
            "bordercolor": [("disabled", NEUTRO_BORDE)]}
    return config, mapa


def definir_estilos(fuentes: dict | None = None) -> list[tuple[str, dict, dict]]:
    """Tabla pura de estilos ttk: [(nombre, configure, map)]. `fuentes` da nombres de fuente por rol
    (negrita, titulo, grande); sin ellos no se pone ninguna fuente."""
    f = fuentes or {}
    est = [
        (".", {"background": FONDO, "foreground": TEXTO, "fieldbackground": BLANCO, "troughcolor": FONDO,
               "selectbackground": ACENTO, "selectforeground": BLANCO},
         {"foreground": [("disabled", DESHAB_TEXTO)]}),
        ("TFrame", {"background": FONDO}, {}),
        ("TLabel", {"background": FONDO, "foreground": TEXTO}, {}),
        ("TLabelframe", {"background": FONDO, "bordercolor": ACENTO}, {}),
        ("TLabelframe.Label", {"background": FONDO, "foreground": ACENTO, **_fuente(f, "titulo")}, {}),
        ("TRadiobutton", {"background": FONDO, "foreground": TEXTO}, {"background": [("active", FONDO)]}),
        ("TEntry", {"fieldbackground": BLANCO, "foreground": TEXTO, "bordercolor": NEUTRO_BORDE, "padding": 4},
         {"bordercolor": [("focus", ACENTO)], "fieldbackground": [("disabled", DESHAB_FONDO)]}),
        ("TScrollbar", {"background": ACENTO_SUAVE, "troughcolor": FONDO, "bordercolor": NEUTRO_BORDE,
                        "arrowcolor": TEXTO}, {"background": [("active", ACENTO_CLARO)]}),
        ("TNotebook", {"background": FONDO, "bordercolor": ACENTO, "tabmargins": [2, 5, 2, 0]}, {}),
        ("TNotebook.Tab", {"background": ACENTO_SUAVE, "foreground": TEXTO, "padding": [16, 6],
                           "bordercolor": ACENTO, **_fuente(f, "negrita")},
         {"background": [("disabled", DESHAB_FONDO), ("selected", ACENTO), ("active", ACENTO_CLARO)],
          "foreground": [("disabled", DESHAB_TEXTO), ("selected", BLANCO), ("active", TEXTO)],
          "expand": [("selected", [1, 1, 1, 0])]}),
        ("Treeview", {"background": BLANCO, "fieldbackground": BLANCO, "foreground": TEXTO, "rowheight": 26,
                      "bordercolor": NEUTRO_BORDE},
         {"background": [("selected", ACENTO)], "foreground": [("selected", BLANCO)]}),
        ("Treeview.Heading", {"background": ACENTO_CLARO, "foreground": TEXTO, "relief": "flat", "padding": [6, 5],
                              "bordercolor": ACENTO_SUAVE, **_fuente(f, "negrita")},
         {"background": [("active", ACENTO_SUAVE)]}),
        (BANDA_MARCO, {"background": ACENTO}, {}),
        (BANDA_ETIQUETA, {"background": ACENTO, "foreground": BLANCO}, {}),
        (BANDA_TITULO, {"background": ACENTO, "foreground": BLANCO, **_fuente(f, "grande")}, {}),
        (BANDA_SUBTITULO, {"background": ACENTO, "foreground": SUBTITULO}, {}),
        (LINEA, {"background": ACENTO_HOVER}, {}),
        (TITULO, {"background": FONDO, "foreground": ACENTO, **_fuente(f, "titulo")}, {}),
    ]
    for nombre, colores in ((PRIMARIO, (ACENTO_SUAVE, TEXTO, ACENTO_CLARO, ACENTO)),
                            (PELIGRO, (PELIGRO_FONDO, PELIGRO_TEXTO, PELIGRO_HOVER, PELIGRO_BORDE)),
                            (NEUTRO_BOTON, (NEUTRO_FONDO, TEXTO, NEUTRO_HOVER, NEUTRO_BORDE)),
                            (BANDA_BOTON_ESTILO, (BANDA_BOTON, ACENTO, ACENTO_CLARO, BANDA_BOTON))):
        fondo, texto, hover, borde = colores
        config, mapa = _boton(fondo, texto, hover, borde, f)
        est.append((nombre, config, mapa))
    for nivel, estilo in ESTILO_NIVEL.items():
        est.append((estilo, {"background": FONDO, "foreground": COLOR_NIVEL[nivel], **_fuente(f, "negrita")}, {}))
    return est


# ------------------------------------------------------------------ ventana, centrado e icono

ANCHO, ALTO = 1000, 640
MIN_ANCHO, MIN_ALTO = 800, 520
NOMBRE_ICONO = "bastionlx"


def geometria_inicial(pant_ancho: int, pant_alto: int) -> tuple[int, int, int, int, int, int]:
    """(ancho, alto, x, y, min_ancho, min_alto): 1000x640 centrada, sin pasarse de la pantalla."""
    ancho, alto = min(ANCHO, pant_ancho), min(ALTO, pant_alto)
    x, y = max(0, (pant_ancho - ancho) // 2), max(0, (pant_alto - alto) // 2)
    return ancho, alto, x, y, min(MIN_ANCHO, ancho), min(MIN_ALTO, alto)


def posicion_centrada(padre: tuple[int, int, int, int], tam: tuple[int, int],
                      pantalla: tuple[int, int]) -> tuple[int, int]:
    """Esquina (x, y) de una ventana `tam` centrada sobre `padre` = (x, y, ancho, alto), dentro de la pantalla."""
    px, py, pw, ph = padre
    w, h = tam
    x = min(max(0, px + (pw - w) // 2), max(0, pantalla[0] - w))
    y = min(max(0, py + (ph - h) // 2), max(0, pantalla[1] - h))
    return x, y


def centrar_dialogo(ventana, padre) -> None:
    """Centra un dialogo sobre la ventana principal. Nunca lanza (sin pantalla o con objetos falsos no hace nada)."""
    try:
        ventana.update_idletasks()
        p = padre.winfo_toplevel()
        x, y = posicion_centrada((p.winfo_rootx(), p.winfo_rooty(), p.winfo_width(), p.winfo_height()),
                                 (ventana.winfo_reqwidth(), ventana.winfo_reqheight()),
                                 (ventana.winfo_screenwidth(), ventana.winfo_screenheight()))
        ventana.geometry(f"+{x}+{y}")
    except Exception:
        pass


def configurar_ventana(raiz) -> None:
    raiz.configure(background=FONDO)
    ancho, alto, x, y, min_ancho, min_alto = geometria_inicial(raiz.winfo_screenwidth(), raiz.winfo_screenheight())
    raiz.minsize(min_ancho, min_alto)
    raiz.geometry(f"{ancho}x{alto}+{x}+{y}")


def pixeles_icono(n: int = 32) -> list[list[str | None]]:
    """Escudo con candado de n x n pixeles (None = transparente), dibujado por codigo: sin ficheros externos."""
    mitad = n // 2

    def dentro(x: int, y: int) -> bool:
        if y < 2 or y > n - 3:
            return False
        ancho = 0.44 * n if y < mitad else 0.44 * n * (1 - (y - mitad) / (n - 3 - mitad))
        return abs(x + 0.5 - mitad) <= ancho

    filas = []
    for y in range(n):
        fila = []
        for x in range(n):
            if not dentro(x, y):
                fila.append(None)
            elif not all(dentro(x + dx, y + dy) for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1))):
                fila.append(ACENTO_CLARO)  # borde claro del escudo
            else:
                fila.append(ACENTO)
        filas.append(fila)
    for y in range(9, 15):  # arco del candado
        for x in (mitad - 3, mitad - 2, mitad + 1, mitad + 2):
            filas[y][x] = BLANCO
    for x in range(mitad - 3, mitad + 3):
        filas[9][x] = BLANCO
    for y in range(15, 23):  # cuerpo del candado
        for x in range(mitad - 5, mitad + 5):
            filas[y][x] = BLANCO
    for y in range(17, 21):  # ojo de la cerradura
        for x in (mitad - 1, mitad):
            filas[y][x] = ACENTO
    return filas


def poner_icono(raiz) -> None:
    tk = importlib.import_module("tkinter")
    filas = pixeles_icono()
    imagen = tk.PhotoImage(master=raiz, width=len(filas), height=len(filas))  # nace transparente
    for y, fila in enumerate(filas):  # tramos de un mismo color: lo transparente (None) no se pinta
        x = 0
        while x < len(fila):
            fin = x
            while fin < len(fila) and fila[fin] == fila[x]:
                fin += 1
            if fila[x] is not None:
                imagen.put(fila[x], to=(x, y, fin, y + 1))
            x = fin
    raiz.iconphoto(True, imagen)
    raiz._bastionlx_icono = imagen  # sin referencia, Tk borra la imagen


# ------------------------------------------------------------------ punto de entrada

def _crear_fuentes(raiz) -> dict:
    """Fuentes derivadas de TkDefaultFont (familia generica): negrita, titulo (+1) y grande (+4)."""
    tkfont = importlib.import_module("tkinter.font")
    base = tkfont.nametofont("TkDefaultFont", root=raiz)
    familia, tam = base.actual("family"), int(base.actual("size"))

    def mas(n: int) -> int:
        return tam + n if tam > 0 else tam - n  # tamano negativo = pixeles

    fuentes = {"negrita": tkfont.Font(root=raiz, family=familia, size=tam, weight="bold"),
               "titulo": tkfont.Font(root=raiz, family=familia, size=mas(1), weight="bold"),
               "grande": tkfont.Font(root=raiz, family=familia, size=mas(4), weight="bold")}
    raiz._bastionlx_fuentes = fuentes  # sin referencia, Tk borra las fuentes
    return {k: v.name for k, v in fuentes.items()}


def _intentar(paso, *args):
    try:
        return True, paso(*args)
    except Exception:
        return False, None


def aplicar(raiz, ttk) -> bool:
    """Aplica tema, estilos, fuentes, tamano e icono. Fail-safe: cada paso se aisla y cualquier error se traga,
    sin escribir nada; la aplicacion sigue con el aspecto por defecto. Devuelve True si todo se aplico."""
    try:
        todo = True
        ok, fuentes = _intentar(_crear_fuentes, raiz)
        todo &= ok
        ok, estilo = _intentar(lambda: ttk.Style(raiz))
        todo &= ok
        if estilo is not None:
            todo &= _intentar(estilo.theme_use, "clam")[0]  # clam respeta los colores de fondo y de texto
            for nombre, config, mapa in definir_estilos(fuentes):
                todo &= _intentar(lambda n=nombre, c=config: estilo.configure(n, **c))[0]
                if mapa:
                    todo &= _intentar(lambda n=nombre, m=mapa: estilo.map(n, **m))[0]
        todo &= _intentar(configurar_ventana, raiz)[0]
        todo &= _intentar(poner_icono, raiz)[0]
        return bool(todo)
    except Exception:
        return False
