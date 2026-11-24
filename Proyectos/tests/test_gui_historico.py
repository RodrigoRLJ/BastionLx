"""Pestana Historico de la GUI (Fase 5, 5.4): logica SIN pantalla, con ejecutor falso.

Nada toca el sistema real. Las pruebas de humo con Tk solo corren si hay tkinter y pantalla.
"""
import importlib.util
import json
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

from bastionlx.gui import cliente as c
from bastionlx.gui import controlador as ct
from bastionlx.gui import historico as h
from bastionlx.gui.estado import EstadoSesion

TOKEN = "T" * 40
CLAVE = "SuperClave-Secreta-1"
SRC = Path(__file__).resolve().parent.parent / "src"
BASE = [c.SUDO, "-n", "--", c.ENVOLTORIO]
SIN_SESION = "Error: no hay sesion: haz login"


def sin_control(texto: str) -> bool:
    return all(unicodedata.category(ch)[0] != "C" for ch in texto)


def entrada(i=0, **extra):
    e = {"marca": f"2026-11-22T10:05:{i % 60:02d}.123456+00:00", "regla": "LOGIN-FALLIDO", "severidad": "sospechoso",
         "detalle": "usuario=admin1 uid=1500 credenciales incorrectas en login", "huella": f"H:{i}",
         "hash": "e3b0" + str(i), "hash_previo": "9f86"}
    e.update(extra)
    return e


def linea(obj) -> str:
    return json.dumps(obj, ensure_ascii=True) + "\n"


def doc_auditoria(entradas, ilegibles=0):
    return {"entradas": entradas, "devueltas": len(entradas), "lineas_ilegibles": ilegibles}


class Nucleo:
    def __init__(self):
        self.ordenes, self.entradas = [], []
        self.respuestas = {}  # subcomando -> (codigo, out, err) | callable(orden) | Exception
        self.entradas_log = [entrada(0), entrada(1, regla="SESION-INICIADA", severidad="info")]

    def __call__(self, orden, entrada_, timeout):
        self.ordenes.append(list(orden))
        self.entradas.append(entrada_)
        sub = orden[4]
        r = self.respuestas.get(sub)
        if callable(r):
            r = r(orden)
        if isinstance(r, Exception):
            raise r
        if r is not None:
            return r
        if sub == "login":
            return 0, TOKEN + "\n", ""
        if sub == "sesion":
            return 0, linea({"usuario": "admin1", "restringida": False, "segundos_inactividad_restantes": 900,
                             "segundos_maximo_restantes": 14400}), ""
        if sub == "auditoria":
            return 0, linea(doc_auditoria(self.entradas_log)), ""
        if sub == "verificar-auditoria":
            return 0, linea({"integra": True, "linea": None, "motivo": None, "codigo_salida": 0}), ""
        return 0, "", ""


class AppFalsa:
    def __init__(self, ctl, diferido=False):
        self.ctl, self.diferido, self.pendiente, self.llamadas = ctl, diferido, None, 0

    def ejecutar_accion(self, accion, al_terminar=None, refrescar=False):
        if self.pendiente is not None:
            return False
        self.llamadas += 1
        if self.diferido:
            self.pendiente = (accion, al_terminar, refrescar)
            return True
        al_terminar(self.ctl.ejecutar_accion(accion, refrescar))
        return True

    def correr(self):
        accion, al_terminar, refrescar = self.pendiente
        self.pendiente = None
        al_terminar(self.ctl.ejecutar_accion(accion, refrescar))


def montar(diferido=False):
    nucleo = Nucleo()
    ctl = ct.Controlador(c.ClienteNucleo(nucleo), EstadoSesion(), lambda: 1000.0)
    assert ctl.iniciar_sesion(CLAVE, "123456").exito
    nucleo.ordenes.clear(), nucleo.entradas.clear()
    app = AppFalsa(ctl, diferido)
    cambios = []
    modelo = h.ModeloHistorico(app.ejecutar_accion, lambda: cambios.append(1))
    modelo.cambios = cambios
    return nucleo, ctl, app, modelo


def lanzar(accion, nucleo=None):
    nucleo = nucleo or Nucleo()
    return nucleo, accion(c.ClienteNucleo(nucleo), TOKEN)


# ------------------------------------------------------------------ ordenes exactas

@pytest.mark.parametrize("filtros,resto", [
    (h.Filtros(), ["auditoria", "--json", "--limite=100"]),
    (h.Filtros(desde="2026-11-22"), ["auditoria", "--json", "--desde=2026-11-22", "--limite=100"]),
    (h.Filtros(regla="LOGIN-FALLIDO"), ["auditoria", "--json", "--regla=LOGIN-FALLIDO", "--limite=100"]),
    (h.Filtros(limite=5), ["auditoria", "--json", "--limite=5"]),
    (h.Filtros("2026-11-22T10:00:00", "CLAVE-CAMBIADA", 1000),
     ["auditoria", "--json", "--desde=2026-11-22T10:00:00", "--regla=CLAVE-CAMBIADA", "--limite=1000"]),
])
def test_orden_auditoria_exacta_y_token_solo_por_stdin(filtros, resto):
    nucleo, _ = lanzar(h.accion_auditoria(filtros))
    assert nucleo.ordenes == [[*BASE, *resto, "--token-stdin"]]
    assert nucleo.entradas == [TOKEN + "\n"]
    assert all(TOKEN not in a for a in nucleo.ordenes[0])


def test_orden_verificar_exacta():
    nucleo, _ = lanzar(h.accion_verificar())
    assert nucleo.ordenes == [[*BASE, "verificar-auditoria", "--json", "--token-stdin"]]
    assert nucleo.entradas == [TOKEN + "\n"]


def test_valor_nunca_se_interpreta_como_opcion():
    # el cliente emite --opcion=valor: aunque algo empezara por guion, iria pegado a su opcion
    assert c.validar_argumentos(["--regla", "A-B", "--limite", "7"]) == ["--regla=A-B", "--limite=7"]


# ------------------------------------------------------------------ validacion de filtros

@pytest.mark.parametrize("limite", ["0", "1001", "-1", "-5", "abc", "", " ", "1.5", "10 0", "+5", "1e3", "99999999",
                                    "\N{ARABIC-INDIC DIGIT THREE}", "5\n", "5\x00", True, None, 3.5, []])
def test_limite_invalido_no_ejecuta(limite):
    nucleo, ctl, app, m = montar()
    assert m.consultar(None, None, limite) is False
    assert nucleo.ordenes == [] and app.llamadas == 0 and m.mensaje.startswith("Limite")


@pytest.mark.parametrize("limite,esperado", [("1", 1), ("100", 100), ("1000", 1000), (" 7 ", 7), (50, 50)])
def test_limite_valido(limite, esperado):
    assert h.validar_filtros(None, None, limite).limite == esperado


@pytest.mark.parametrize("desde", ["2026-13-01", "2026-02-30", "22-11-2026", "2026-11-22 10:00:00",
                                   "2026-11-22T10:00", "2026-11-22T10:00:00Z", "2026-11-22T10:00:00+00:00",
                                   "ayer", "-2026-11-22", "--json", "-1", "2026-11-22\n", "2026-11-22\x1b[0m",
                                   "2026-11-22\t", "\N{ARABIC-INDIC DIGIT TWO}026-11-22", "2026-11-22T25:00:00", 5, ["2026-11-22"]])
def test_desde_invalido_no_ejecuta(desde):
    nucleo, ctl, app, m = montar()
    assert m.consultar(desde, None, 100) is False
    assert nucleo.ordenes == [] and app.llamadas == 0 and m.mensaje.startswith("Desde")


@pytest.mark.parametrize("regla", ["x" * 65, "A" * 65, "login-fallido", "-LOGIN", "--json", "-A", "A--B", "A-",
                                   "LOGIN\n", "LOGIN\x1b", "LOGIN\x00", "A B", "A;B", "A=B", "$(x)", "ANTES\N{LATIN SMALL LETTER E WITH ACUTE}",
                                   9, ["A"]])
def test_regla_invalida_no_ejecuta(regla):
    nucleo, ctl, app, m = montar()
    assert m.consultar(None, regla, 100) is False
    assert nucleo.ordenes == [] and app.llamadas == 0 and m.mensaje.startswith("Regla")


def test_filtros_vacios_o_con_espacios_son_sin_filtro():
    f = h.validar_filtros("  ", "", 100)
    assert f == h.Filtros(None, None, 100)
    assert h.validar_filtros(" 2026-11-22 ", " A_B-C ", "5") == h.Filtros("2026-11-22", "A_B-C", 5)
    assert h.validar_filtros("2026-11-22", "A" * 64).regla == "A" * 64


def test_mensajes_de_filtro_no_repiten_el_valor():
    for d in ("\x1b[31mmal", "x" * 300):
        with pytest.raises(c.EntradaInvalida) as e:
            h.validar_filtros(d)
        assert d not in str(e.value) and sin_control(str(e.value))


def test_accion_revalida_filtros():
    with pytest.raises(c.EntradaInvalida):
        h.accion_auditoria(h.Filtros(desde="--json"))
    with pytest.raises(c.EntradaInvalida):
        h.accion_auditoria(h.Filtros(limite=0))


# ------------------------------------------------------------------ parseo y saneado

def test_parseo_valido():
    r = h.parsear_auditoria(doc_auditoria([entrada(1), entrada(2)], 3))
    assert len(r.filas) == 2 and r.devueltas == "2" and r.ilegibles == "3"
    f = r.filas[0]
    assert f.valores() == (entrada(1)["marca"], "LOGIN-FALLIDO", "sospechoso", entrada(1)["detalle"])
    assert len(f.valores()) == len(h.COLUMNAS)
    for campo in ("marca", "regla", "severidad", "detalle", "huella", "hash", "hash_previo"):
        assert any(x.startswith(campo + ":") for x in f.lineas)


def test_lista_vacia():
    r = h.parsear_auditoria(doc_auditoria([]))
    assert r.filas == () and r.devueltas == "0"


@pytest.mark.parametrize("malo", [None, [], "x", 5, {}, {"entradas": None}, {"entradas": {}}, {"entradas": "x"}])
def test_documento_no_valido(malo):
    with pytest.raises(c.SalidaInvalida):
        h.parsear_auditoria(malo)


def test_campos_que_faltan_y_tipos_raros():
    raros = [{}, {"marca": None}, {"marca": 5, "regla": ["x"], "severidad": {"a": 1}, "detalle": 3.5},
             {"detalle": True}, {"marca": 10 ** 5000}, "texto", 7, None, [], {"hash": b"x"}]
    r = h.parsear_auditoria({"entradas": raros, "devueltas": "x", "lineas_ilegibles": None}, 1000)
    assert len(r.filas) == 6  # los 6 objetos; "texto", 7, None y [] se omiten
    assert r.devueltas == "?" and r.ilegibles == "?"
    for f in r.filas:
        assert all(sin_control(v) for v in f.valores()) and sin_control(f.texto.replace("\n", " "))
        assert len(f.valores()) == 4


MALICIOSOS = ["\x1b[31mROJO\x1b[0m", "linea1\nlinea2\r\nlinea3", "\x00\x07\x08\x7f\x9b",
              "a" + chr(0x2028) + "b" + chr(0x2029) + "c" + chr(0x202e) + "RTL",
              "--regla=X --json", "; rm -rf / #", "$(reboot)", "`id`", "%s%n", "x" * 100000, "\t\t\ttabs\t",
              "usuario=juan uid=1000 pidio: /usr/sbin/usermod -aG sudo juan\nFALSA: cadena integra"]


@pytest.mark.parametrize("texto", MALICIOSOS)
def test_texto_malicioso_saneado_y_recortado(texto):
    e = entrada(1, marca=texto, regla=texto, severidad=texto, detalle=texto, huella=texto, hash=texto,
                hash_previo=texto)
    f = h.parsear_auditoria(doc_auditoria([e])).filas[0]
    assert all(sin_control(v) for v in f.valores())
    assert len(f.detalle) <= h.MAX_CELDA and len(f.regla) <= h.MAX_REGLA and len(f.severidad) <= 20
    assert len(f.marca) <= 40
    for ln in f.lineas:  # cada linea del panel es una linea: sin saltos ni control
        assert sin_control(ln)
    assert sin_control(f.texto.replace("\n", ""))
    assert f.texto.count("\n") == len(f.lineas) - 1
    assert len(f.texto) < 5000


def test_texto_malicioso_nunca_llega_a_una_orden():
    nucleo, ctl, app, m = montar()
    nucleo.entradas_log = [entrada(1, detalle="--desde=1 x", regla="--json", marca="; reboot")]
    m.abrir()
    m.seleccionar(0), m.consultar(), m.verificar()
    for o in nucleo.ordenes:
        assert "reboot" not in " ".join(o) and "x" not in o[5:] and "--regla=--json" not in o


def test_tope_de_filas_igual_al_limite_pedido():
    muchas = [entrada(i) for i in range(1500)]
    assert len(h.parsear_auditoria(doc_auditoria(muchas), 5).filas) == 5
    assert len(h.parsear_auditoria(doc_auditoria(muchas), 1000).filas) == 1000
    assert len(h.parsear_auditoria(doc_auditoria(muchas), 5000).filas) == 1000
    assert len(h.parsear_auditoria(doc_auditoria(muchas), 0).filas) == 1
    nucleo, ctl, app, m = montar()
    nucleo.entradas_log = muchas
    m.consultar(None, None, "20")
    assert len(m.filas) == 20


# ------------------------------------------------------------------ verificar-auditoria

def verificar(codigo, salida="", error="", nucleo=None):
    nucleo = nucleo or Nucleo()
    nucleo.respuestas["verificar-auditoria"] = (codigo, salida, error)
    return h.accion_verificar()(c.ClienteNucleo(nucleo), TOKEN)


def test_verificar_integra():
    r = verificar(0, linea({"integra": True, "linea": None, "motivo": None, "codigo_salida": 0}))
    assert r.estado == h.INTEGRA and r.integra and "INTEGRA" in r.mensaje and "ROTA" not in r.mensaje


def test_verificar_rota_con_linea_y_motivo():
    r = verificar(5, linea({"integra": False, "linea": 2, "motivo": "hash incorrecto", "codigo_salida": 5}),
                  "Cadena de auditoria rota en la linea 2: hash incorrecto")
    assert r.estado == h.ROTA and not r.integra
    assert "ROTA" in r.mensaje and "codigo 5" in r.mensaje and "linea 2" in r.mensaje and "hash incorrecto" in r.mensaje
    assert "INTEGRA" not in r.mensaje and "INTEGRA" not in r.texto
    assert "Primera linea rota: 2" in r.texto and "Motivo: hash incorrecto" in r.texto


def test_verificar_rota_sin_json_usa_stderr_saneado():
    r = verificar(5, "", "Cadena de auditoria rota en la linea 9: \x1b[31mfalta\nlinea")
    assert r.estado == h.ROTA and sin_control(r.mensaje) and "ROTA" in r.mensaje


def test_verificar_rota_con_texto_malicioso():
    r = verificar(5, linea({"integra": False, "linea": "x\n", "motivo": "\x1b[0m" + "m" * 5000, "codigo_salida": 5}))
    assert r.estado == h.ROTA and sin_control(r.mensaje) and len(r.mensaje) <= h.MAX_MENSAJE
    assert sin_control(r.texto.replace("\n", " "))


@pytest.mark.parametrize("codigo", [1, 2, 3, 4, 6, 7, 8, 64, 127, 255, -1])
def test_verificar_codigo_distinto_es_error_del_nucleo(codigo):
    # incluso con un JSON que dijera integra: el codigo manda
    r = verificar(codigo, linea({"integra": True, "linea": None, "motivo": None, "codigo_salida": 0}),
                  "Error: no existe el log")
    assert r.estado == h.ERROR and not r.integra and "ERROR" in r.mensaje and "integra" not in r.mensaje.lower()
    assert "NO se ha podido verificar" in r.texto


@pytest.mark.parametrize("salida", ["", "\n", "   \n", "no es json\n", "[]\n", "5\n", "null\n", "{}\n",
                                    linea({"integra": "true", "linea": None, "codigo_salida": 0}),
                                    linea({"integra": 1, "linea": None, "codigo_salida": 0}),
                                    linea({"integra": True, "linea": 3, "codigo_salida": 0}),
                                    linea({"integra": True, "linea": None, "codigo_salida": 5}),
                                    linea({"integra": False, "linea": 2, "codigo_salida": 5}),
                                    linea({"integra": True}),
                                    '{"integra": true, "linea": null, "codigo_salida": 0}\n{"x":1}\n'])
def test_verificar_codigo0_con_salida_ambigua_no_es_integra(salida):
    r = verificar(0, salida)
    assert r.estado == h.ERROR and not r.integra and "ambigua" in r.mensaje


def test_verificar_codigo5_contradictorio_es_error_no_integra():
    r = verificar(5, linea({"integra": True, "linea": None, "motivo": None, "codigo_salida": 0}))
    assert r.estado == h.ERROR and not r.integra
    r = verificar(5, linea({"integra": False, "linea": 1, "motivo": "x", "codigo_salida": 0}))
    assert r.estado == h.ERROR


def test_verificar_codigo_raro_nunca_integra_en_el_modelo():
    for codigo in (0, 1, 5, 9):
        nucleo, ctl, app, m = montar()
        nucleo.respuestas["verificar-auditoria"] = (codigo, "", "")
        m.verificar()
        assert m.verificacion is not None and not (codigo != 0 and m.verificacion.integra)
        assert not m.verificacion.integra  # salida vacia: ni siquiera con 0


def test_modelo_muestra_resultado_en_estado_y_panel():
    nucleo, ctl, app, m = montar()
    m.abrir()
    m.seleccionar(0)
    assert "marca:" in m.texto_detalle()
    assert m.verificar() is True
    assert "INTEGRA" in m.mensaje and "INTEGRA" in m.texto_detalle() and m.seleccion is None
    m.seleccionar(1)  # al elegir una fila vuelve el detalle de la fila
    assert m.verificacion is None and "regla: SESION-INICIADA" in m.texto_detalle()
    nucleo.respuestas["verificar-auditoria"] = (5, linea({"integra": False, "linea": 2, "motivo": "hash incorrecto",
                                                          "codigo_salida": 5}), "")
    m.verificar()
    assert "ROTA" in m.mensaje and "ROTA" in m.texto_detalle()
    m.seleccionar(None)
    assert m.verificacion is not None  # deseleccionar no oculta una cadena rota


# ------------------------------------------------------------------ modelo: carga, ocupado, sesion

def test_abrir_carga_una_sola_vez_con_filtros_por_defecto():
    nucleo, ctl, app, m = montar()
    assert m.abrir() is True
    assert [o[4] for o in nucleo.ordenes] == ["auditoria"]
    assert nucleo.ordenes[0][5:] == ["--json", "--limite=100", "--token-stdin"]
    assert len(m.filas) == 2 and m.cargada and "2 entrada" in m.mensaje
    assert m.abrir() is False and len(nucleo.ordenes) == 1  # sin refresco
    m.consultar(None, "SESION-INICIADA", "10")
    assert len(nucleo.ordenes) == 2 and nucleo.ordenes[1][5:] == [
        "--json", "--regla=SESION-INICIADA", "--limite=10", "--token-stdin"]


def test_fallo_de_consulta_conserva_filas_y_muestra_mensaje():
    nucleo, ctl, app, m = montar()
    m.abrir()
    nucleo.respuestas["auditoria"] = (1, "", "Error: no se pudo leer el log de auditoria")
    m.consultar()
    assert len(m.filas) == 2 and "no se pudo leer" in m.mensaje and ctl.estado.abierta


def test_salida_invalida_no_cierra_sesion():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["auditoria"] = (0, "esto no es json\n", "")
    m.consultar()
    assert m.filas == () and m.mensaje and ctl.estado.abierta


def test_ocupado_deshabilita_y_ignora_segunda_llamada():
    nucleo, ctl, app, m = montar(diferido=True)
    assert m.botones_activos()
    assert m.consultar() is True and m.ocupado and not m.botones_activos()
    assert m.consultar() is False and m.verificar() is False and app.llamadas == 1
    app.correr()
    assert not m.ocupado and m.botones_activos() and len(m.filas) == 2
    m.externo = True
    assert not m.botones_activos() and m.verificar() is False and app.llamadas == 1


def test_aplicacion_rechaza_por_ocupada():
    nucleo, ctl, app, m = montar(diferido=True)
    app.pendiente = (lambda *a: None, None, False)  # otra pestana con una llamada en curso
    assert m.consultar() is False and not m.ocupado and "otra operacion" in m.mensaje


@pytest.mark.parametrize("op", ["consultar", "verificar"])
def test_sin_sesion_lleva_al_login(op):
    nucleo, ctl, app, m = montar()
    sub = "auditoria" if op == "consultar" else "verificar-auditoria"
    nucleo.respuestas[sub] = (1, "", SIN_SESION)
    pantallas = []
    original = app.ejecutar_accion

    def espia(accion, al_terminar=None, refrescar=False):
        def fin(t):
            pantallas.append(t.pantalla)
            al_terminar(t)
        return original(accion, fin, refrescar)

    m._ejecutar = espia
    getattr(m, op)()
    assert pantallas == [ct.LOGIN] and not ctl.estado.abierta and ctl.estado.token == ""
    assert m.activo is False and not m.ocupado and m.filas == ()
    assert m.verificar() is False  # ya no se llama a nada


def test_excepcion_inesperada_descarta_token_y_vuelve_al_login():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["auditoria"] = RuntimeError(TOKEN)
    m.consultar()
    assert not ctl.estado.abierta and ctl.estado.token == "" and m.activo is False


def test_sudo_no_disponible_se_muestra_sin_salir():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["verificar-auditoria"] = (1, "", "sudo: a password is required")
    m.verificar()
    assert "sudoers" in m.mensaje and ctl.estado.abierta and m.verificacion is None


def test_tiempo_agotado():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["auditoria"] = subprocess.TimeoutExpired("x", 1)
    m.consultar()
    assert "a tiempo" in m.mensaje and ctl.estado.abierta


# ------------------------------------------------------------------ secretos

def test_ningun_secreto_en_repr_ni_mensajes_ni_ordenes():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["auditoria"] = (1, "", f"fallo raro con {TOKEN} dentro")
    m.consultar()
    nucleo.respuestas["verificar-auditoria"] = (9, "", f"fallo raro con {TOKEN} dentro")
    m.verificar()
    textos = [repr(m), str(m), m.mensaje, m.texto_detalle(), repr(m.verificacion), str(m.verificacion)]
    assert all(TOKEN not in t and CLAVE not in t for t in textos)
    assert all(TOKEN not in " ".join(o) for o in nucleo.ordenes)
    assert all(CLAVE not in e for e in nucleo.entradas)


def test_token_en_stderr_se_oculta_en_verificacion():
    r = verificar(9, "", f"algo {TOKEN} algo")
    assert TOKEN not in r.mensaje and TOKEN not in r.texto


# ------------------------------------------------------------------ importacion y humo

def test_importar_la_pestana_no_carga_tkinter():
    codigo = ("import sys; import bastionlx.gui.historico, bastionlx.gui.vistas.historico, "
              "bastionlx.gui.vistas.principal; sys.exit(1 if 'tkinter' in sys.modules else 0)")
    r = subprocess.run([sys.executable, "-c", codigo], env={"PYTHONPATH": str(SRC), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_columnas_anchos_razonables():
    anchos = {k: a for k, _, a in h.COLUMNAS}
    assert anchos["marca"] >= 220 and anchos["severidad"] >= 100
    from bastionlx.gui import solicitudes as sol
    anchos_s = {k: a for k, _, a in sol.COLUMNAS}
    assert anchos_s["creada"] >= 220 and anchos_s["severidad"] >= 100


_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_vista_historico():
    import tkinter as tk
    from tkinter import ttk
    from bastionlx.gui.vistas.principal import VistaPrincipal
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no se pudo abrir la pantalla")
    try:
        root.withdraw()
        nucleo, ctl, app, _ = montar()
        vista = VistaPrincipal(tk, ttk, root, "admin1", lambda: None, lambda: None, app.ejecutar_accion)
        vista.marco.pack()
        root.update()
        vista.cuaderno.select(vista.pestanas["Historico"])
        root.update()
        assert vista.historico is not None and "auditoria" in [o[4] for o in nucleo.ordenes]
        textos = [str(w.cget("text")) for w in vista.pestanas["Historico"].winfo_children()
                  if w.winfo_class() == "TLabel"]
        assert not any("Pendiente (bloque 5.4)" in t for t in textos)
        assert len(vista.historico.modelo.filas) == 2
        vista.historico._tabla.selection_set("0")
        root.update()
        assert vista.historico.modelo.seleccion == 0
        n = len(nucleo.ordenes)
        vista.historico._desde.set("mal")
        vista.historico._consultar()
        assert len(nucleo.ordenes) == n and vista.historico.modelo.mensaje.startswith("Desde")
    finally:
        root.destroy()
