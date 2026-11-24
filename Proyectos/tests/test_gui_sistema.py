"""Pestana Sistema de la GUI (Fase 5, 5.5): logica SIN pantalla, con ejecutor falso.

Nada toca el sistema real (ni sudo, ni scan, ni init-baseline de verdad). Las pruebas de humo con Tk solo corren si
hay tkinter y pantalla.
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
from bastionlx.gui import sistema as s
from bastionlx.gui.estado import EstadoSesion

TOKEN = "T" * 40
CLAVE = "SuperClave-Secreta-1"
SRC = Path(__file__).resolve().parent.parent / "src"
BASE = [c.SUDO, "-n", "--", c.ENVOLTORIO]
SIN_SESION = "Error: no hay sesion: haz login"
MALOS = ["\x1b[31mROJO\x1b[0m", "linea1\nlinea2\r\nlinea3", "A" * 100000, chr(0x202e) + "evil" + chr(0x202c), "--token-stdin",
         "; rm -rf / #", "x\x00y", "$(reboot) `id`", "\t\v\f tabs"]


def sin_control(texto: str) -> bool:
    return all(unicodedata.category(ch)[0] != "C" for ch in texto)


def linea(obj) -> str:
    return json.dumps(obj, ensure_ascii=True) + "\n"


def hall(sev="critico", **extra):
    h = {"regla": "USR-UID0-NUEVO", "severidad": sev, "detalle": "usuario 'mallory' nuevo con UID 0",
         "huella": "9c1d4e7a0b2f3a55", "autorizado": None}
    h.update(extra)
    return h


def doc_scan(codigo=0, hallazgos=(), errores=(), auditado=True, **extra):
    d = {"hallazgos": list(hallazgos), "errores": list(errores), "reconciliada": None, "cuarentena": None,
         "auditado": auditado, "codigo_salida": codigo}
    d.update(extra)
    return d


# un documento coherente por cada codigo documentado de scan
DOC_POR_CODIGO = {
    0: doc_scan(0),
    2: doc_scan(2, [hall("sospechoso", regla="USR-NUEVO")]),
    3: doc_scan(3, [hall("critico")]),
    4: doc_scan(4, errores=["no se pudo leer /etc/shadow"]),
    6: doc_scan(6, auditado=False),
}


def doc_baseline(**extra):
    d = {"que": "baseline", "usuarios": 1, "grupos": 1, "reglas_sudoers": 1, "procesos": 1, "permisos_shadow": "0640",
         "tope_lista": 500, "truncado": False,
         "lista_usuarios": [{"nombre": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash"}],
         "lista_grupos": [{"nombre": "root", "gid": 0, "miembros": []}],
         "lista_reglas_sudoers": [{"fichero": "/etc/sudoers", "regla": "root ALL=(ALL) ALL", "nopasswd": False,
                                   "all": True}],
         "lista_procesos": [{"pid": 1, "nombre": "systemd", "usuario": "root", "exe": "/usr/lib/systemd/systemd"}]}
    d.update(extra)
    return d


def doc_hallazgos(n=2):
    return {"que": "hallazgos", "hallazgos": [{"id": i + 1, "severidad": "sospechoso", "regla": "USR-NUEVO",
                                              "detalle": f"usuario 'u{i}'", "huella": f"h{i}"} for i in range(n)]}


def doc_ver(id_=7, estado="incierta", **extra):
    d = {"id": id_, "tipo": "operacion", "solicitante": "juan", "uid": 1000, "severidad": "sospechoso",
         "estado": estado, "creada": "2026-11-22T10:00:00+00:00", "operacion": "cambio_grupos", "objetivo": "juan",
         "grupos": ["devs"], "argv": ["/usr/sbin/usermod", "-aG", "devs", "juan"], "hash_argv": "3f2a",
         "proceso": None, "hash_proceso": None, "resultado": "timeout"}
    d.update(extra)
    return d


TEXTO_INIT = "Baseline 3 guardada en /var/lib/bastionlx/bastionlx.db\n"
TEXTO_REVISAR_VACIO = "Pasadas a incierta: 0\n\nSin solicitudes inciertas.\n"
TEXTO_REVISAR = ("Pasadas a incierta: 1\n\nInciertas pendientes de resolver (resolver ID --ejecutada|"
                 "--no-ejecutada):\n#7  juan  [sospechoso]  cambio_grupos  juan  /usr/sbin/usermod -aG devs juan\n"
                 "#9  ana  [normal]  cambio_grupos  ana  /usr/sbin/usermod -aG devs ana\n")


class Nucleo:
    def __init__(self):
        self.ordenes, self.entradas, self.timeouts = [], [], []
        self.respuestas = {}  # subcomando -> (codigo, out, err) | callable(orden) | Exception

    def __call__(self, orden, entrada_, timeout):
        self.ordenes.append(list(orden))
        self.entradas.append(entrada_)
        self.timeouts.append(timeout)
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
        if sub == "scan":
            return 0, linea(DOC_POR_CODIGO[0]), ""
        if sub == "show":
            return 0, linea(doc_baseline() if orden[5] == "baseline" else doc_hallazgos()), ""
        if sub == "init-baseline":
            return 0, TEXTO_INIT, ""
        if sub == "ver":
            return 0, linea(doc_ver(int(orden[5]))), ""
        if sub == "resolver":
            return 0, f"Solicitud #{orden[5]} resuelta como {'ejecutada' if orden[6] == '--ejecutada' else 'fallida'}.\n", ""
        if sub == "revisar":
            return 0, TEXTO_REVISAR_VACIO, ""
        return 0, "", ""

    def subs(self):
        return [o[4] for o in self.ordenes]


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
    nucleo.ordenes.clear(), nucleo.entradas.clear(), nucleo.timeouts.clear()
    app = AppFalsa(ctl, diferido)
    cambios, peticiones = [], []
    modelo = s.ModeloSistema(app.ejecutar_accion, lambda: cambios.append(1), peticiones.append)
    modelo.cambios, modelo.peticiones = cambios, peticiones
    return nucleo, ctl, app, modelo


def lanzar(accion, nucleo=None):
    nucleo = nucleo or Nucleo()
    return nucleo, accion(c.ClienteNucleo(nucleo), TOKEN)


def todas_las_lineas(r):
    """Todo el texto que puede llegar a la pantalla desde un Resultado."""
    textos = [r.mensaje, *r.texto.splitlines(), *r.titulos]
    for f in r.filas:
        textos += [*f.celdas, *f.lineas]
    return textos


# ------------------------------------------------------------------ ordenes exactas y timeouts

@pytest.mark.parametrize("accion,resto,timeout", [
    (s.accion_scan(), ["scan", "--json"], 600.0),
    (s.accion_show_baseline(), ["show", "baseline", "--json"], 60.0),
    (s.accion_show_hallazgos(), ["show", "hallazgos", "--json", "--limite=20"], 60.0),
    (s.accion_show_hallazgos("5"), ["show", "hallazgos", "--json", "--limite=5"], 60.0),
    (s.accion_show_hallazgos(1000), ["show", "hallazgos", "--json", "--limite=1000"], 60.0),
    (s.accion_init_baseline(), ["init-baseline"], 300.0),
    (s.accion_resolver(7, True), ["resolver", "7", "--ejecutada"], 30.0),
    (s.accion_resolver("12", False), ["resolver", "12", "--no-ejecutada"], 30.0),
    (s.accion_revisar(), ["revisar"], 60.0),
])
def test_orden_exacta_token_solo_por_stdin_y_timeout(accion, resto, timeout):
    nucleo, _ = lanzar(accion)
    assert nucleo.ordenes == [[*BASE, *resto, "--token-stdin"]]
    assert nucleo.entradas == [TOKEN + "\n"]
    assert nucleo.timeouts == [timeout]
    assert all(TOKEN not in a for a in nucleo.ordenes[0])


def test_timeout_del_scan_es_el_maximo_del_cliente():
    assert s.TIMEOUT_SCAN == c.TIMEOUT_MAXIMO == 600.0
    assert s.TIMEOUT_INIT_BASELINE <= c.TIMEOUT_MAXIMO


def test_ver_para_resolver_es_solo_lectura_y_con_id():
    nucleo, _ = lanzar(s.accion_ver(7))
    assert nucleo.ordenes == [[*BASE, "ver", "7", "--json", "--token-stdin"]]


# ------------------------------------------------------------------ validacion antes de ejecutar

@pytest.mark.parametrize("limite", ["0", "1001", "-1", "abc", "", "1.5", "1 2", "20; ls", "--json", None, True, 1.5,
                                    chr(0xff12) + chr(0xff10), "1\n", "9999999"])
def test_limite_invalido_no_ejecuta(limite):
    with pytest.raises(c.EntradaInvalida):
        s.accion_show_hallazgos(limite)
    nucleo, ctl, app, m = montar()
    assert m.ver_hallazgos(limite) is False and nucleo.ordenes == [] and m.mensaje.startswith("Limite")


def test_limite_con_espacios_se_recorta():
    assert s.validar_limite(" 15 ") == 15


@pytest.mark.parametrize("id_", ["abc", "0", "-1", "", " ", "1; rm", "1 2", None, True, 1.5, chr(0xff17), "7\n", "--json",
                                 "9999999999", [7]])
def test_id_invalido_no_ejecuta(id_):
    with pytest.raises(c.EntradaInvalida):
        s.accion_resolver(id_, True)
    nucleo, ctl, app, m = montar()
    assert m.preparar_resolver(id_) is False and nucleo.ordenes == []


@pytest.mark.parametrize("ejecutada", [None, "si", 1, 0, "ejecutada"])
def test_resolver_exige_eleccion_booleana(ejecutada):
    with pytest.raises(c.EntradaInvalida):
        s.accion_resolver(7, ejecutada)


def test_lista_blanca_de_show_es_estricta():
    f = Nucleo()
    k = c.ClienteNucleo(f)
    k.ejecutar("show", ["baseline", "--json"], TOKEN)
    k.ejecutar("show", ["hallazgos", "--json", "--limite", "5"], TOKEN)
    assert [o[4:] for o in f.ordenes] == [["show", "baseline", "--json", "--token-stdin"],
                                         ["show", "hallazgos", "--json", "--limite=5", "--token-stdin"]]
    f.ordenes.clear()
    for malo in (["Baseline"], ["baseline;"], ["todo"], ["-baseline"], ["baseline "], ["--que=baseline"], [""]):
        with pytest.raises(c.EntradaInvalida):
            k.ejecutar("show", malo, TOKEN)
    assert f.ordenes == []


# ------------------------------------------------------------------ scan: codigos de salida

@pytest.mark.parametrize("codigo,nivel,palabra", [(0, s.NIVEL_OK, "sin hallazgos"), (2, s.NIVEL_ATENCION, "SOSPECHOSOS"),
                                                  (3, s.NIVEL_ATENCION, "CRITICOS"), (4, s.NIVEL_ATENCION, "INCOMPLETA"),
                                                  (6, s.NIVEL_ATENCION, "auditoria")])
def test_scan_codigos_documentados_son_resultados_no_errores(codigo, nivel, palabra):
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (codigo, linea(DOC_POR_CODIGO[codigo]), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == nivel and r.codigo == codigo and palabra in r.significado
    assert f"codigo de salida {codigo}" in r.mensaje and f"Codigo de salida: {codigo}" in r.texto
    assert r.mensaje.startswith("OK" if nivel == s.NIVEL_OK else "ATENCION")


def test_scan_con_hallazgos_lista_filas():
    nucleo = Nucleo()
    doc = doc_scan(3, [hall("critico", autorizado=4), hall("sospechoso", regla="USR-NUEVO")])
    nucleo.respuestas["scan"] = (3, linea(doc), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert len(r.filas) == 2 and r.titulos == s.TITULOS_SCAN
    assert r.filas[0].celdas[0] == "critico" and r.filas[0].celdas[3] == "#4" and r.filas[1].celdas[3] == "-"
    assert "Hallazgos: 2 (criticos 1, sospechosos 1" in r.texto
    assert "huella: 9c1d4e7a0b2f3a55" in r.filas[0].texto and "autorizado: solicitud #4" in r.filas[0].texto


@pytest.mark.parametrize("codigo", [1, 5, 7, 8, 9, 126, 127, 255, -9, 100])
def test_scan_codigo_de_error_o_desconocido_es_error_del_nucleo(codigo):
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (codigo, linea(DOC_POR_CODIGO[0]), "No hay baseline: ejecuta 'init-baseline' primero.")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo and r.filas == ()
    assert r.mensaje.startswith("ERROR") and "init-baseline" in r.mensaje


@pytest.mark.parametrize("codigo", [0, 2, 3, 4, 6])
@pytest.mark.parametrize("salida", ["", "\n", "no es json\n", "[]\n", "{}\n", '{"hallazgos": []}\n', "null\n",
                                    "{\"a\":1}\n{\"b\":2}\n", "{\"hallazgos\": [", "[1,2,3]\n"])
def test_scan_salida_vacia_o_invalida_nunca_es_todo_bien(codigo, salida):
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (codigo, salida, "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo and r.filas == ()
    assert "respuesta no valida" in r.significado and "OK" not in r.mensaje.split(" - ")[0]


@pytest.mark.parametrize("codigo,doc", [
    (0, doc_scan(0, [hall("critico")])),
    (0, doc_scan(0, [hall("sospechoso")])),
    (0, doc_scan(0, errores=["x"])),
    (0, doc_scan(0, auditado=False)),
    (2, doc_scan(2, [hall("critico")])),
    (2, doc_scan(2, [hall("sospechoso")], errores=["x"])),
    (2, doc_scan(2, [hall("sospechoso")], auditado=False)),
    (3, doc_scan(3, [hall("sospechoso")])),
    (3, doc_scan(3)),
    (4, doc_scan(4)),
    (4, doc_scan(4, [hall("critico")], errores=["x"])),
    (6, doc_scan(6)),
    (6, doc_scan(6, [hall("critico")], auditado=False)),
    (0, doc_scan(2)),       # el codigo del documento no coincide
    (2, doc_scan(0)),
    (3, doc_scan(3.0, [hall("critico")])),
    (0, doc_scan(False)),
    (0, doc_scan("0")),
])
def test_scan_documento_contradictorio_es_error(codigo, doc):
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (codigo, linea(doc), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.filas == () and "respuesta no valida" in r.significado


@pytest.mark.parametrize("quitar", ["hallazgos", "errores", "auditado", "codigo_salida"])
def test_scan_faltan_campos_obligatorios(quitar):
    doc = dict(DOC_POR_CODIGO[0])
    del doc[quitar]
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("doc", [
    doc_scan(0, hallazgos=[]),
    doc_scan(0, hallazgos=[{}]),                                   # entrada sin campos
    doc_scan(0, hallazgos=[None, 7, "x", [1]]),                    # entradas que no son objetos
    doc_scan(0, hallazgos=[{"regla": 5, "severidad": ["x"], "detalle": {"a": 1}, "huella": 1.5, "autorizado": "x"}]),
    doc_scan(0, reconciliada="raro", cuarentena=[1]),
    doc_scan(0, reconciliada={"solicitudes": "x", "claves": 5}, cuarentena={"suspendidos": "x"}),
    doc_scan(0, reconciliada={"solicitudes": [1, "a", None, 2], "claves": "usuarios"},
             cuarentena={"suspendidos": 1, "fallidos": 0, "sin_auditar": 0, "sobre_el_tope": 2}),
    doc_scan(0, errores=[None, 5, {"a": 1}]),
])
def test_scan_campos_raros_no_rompen_y_se_sanean(doc):
    # solo los de severidad normal o desconocida pueden convivir con el codigo 0
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel in (s.NIVEL_OK, s.NIVEL_ERROR)
    assert all(sin_control(t) for t in todas_las_lineas(r))


def test_scan_sin_hallazgos_ok_vacio():
    _, r = lanzar(s.accion_scan())
    assert r.nivel == s.NIVEL_OK and r.filas == () and "Hallazgos: 0" in r.texto and "Cuarentena: desactivada" in r.texto


@pytest.mark.parametrize("malo", MALOS)
def test_scan_texto_malicioso_saneado_y_recortado(malo):
    doc = doc_scan(3, [hall("critico", regla=malo, detalle=malo, huella=malo, autorizado=malo)],
                   errores=[malo], reconciliada={"solicitudes": [1], "claves": malo})
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (3, linea(doc), f"Aviso: {malo}")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ATENCION
    textos = todas_las_lineas(r)
    assert all(sin_control(t) for t in textos)
    assert all(len(f.celdas[2]) <= s.MAX_CELDA for f in r.filas)
    assert all(len(t) <= s.MAX_DETALLE + 20 for t in textos)


def test_scan_tope_de_filas():
    doc = doc_scan(2, [hall("sospechoso", huella=f"h{i}") for i in range(5000)])
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (2, linea(doc), "")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert len(r.filas) == s.MAX_FILAS == 1000 and "Hallazgos: 5000" in r.texto and "primeros 1000" in r.texto


def test_scan_stderr_con_token_se_oculta():
    nucleo = Nucleo()
    nucleo.respuestas["scan"] = (6, linea(DOC_POR_CODIGO[6]), f"Aviso: no se pudo escribir {TOKEN}")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ATENCION and all(TOKEN not in t for t in todas_las_lineas(r))
    nucleo.respuestas["scan"] = (1, "", f"fallo {TOKEN}")
    _, r = lanzar(s.accion_scan(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and all(TOKEN not in t for t in todas_las_lineas(r))


# ------------------------------------------------------------------ show

def test_show_baseline_valido():
    _, r = lanzar(s.accion_show_baseline())
    assert r.nivel == s.NIVEL_OK and r.codigo == 0 and r.titulos == s.TITULOS_BASELINE
    assert [f.celdas[0] for f in r.filas] == ["usuario", "grupo", "sudoers", "proceso"]
    assert "Usuarios: 1" in r.texto and "Permisos /etc/shadow: 0640" in r.texto
    assert "nombre: root" in r.filas[0].texto


def test_show_baseline_listas_vacias():
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc_baseline(usuarios=0, grupos=0, reglas_sudoers=0, procesos=0,
                                                        lista_usuarios=[], lista_grupos=[], lista_reglas_sudoers=[],
                                                        lista_procesos=[])), "")
    _, r = lanzar(s.accion_show_baseline(), nucleo)
    assert r.nivel == s.NIVEL_OK and r.filas == () and "Procesos: 0" in r.texto


@pytest.mark.parametrize("doc", [{}, [], {"que": "hallazgos"}, doc_baseline(usuarios="x"), doc_baseline(procesos=None),
                                 doc_baseline(grupos=True)])
def test_show_baseline_no_valido_es_error(doc):
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_show_baseline(), nucleo)
    assert r.nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("codigo", [1, 2, 5, 255, -1])
def test_show_codigo_distinto_de_0_es_error(codigo):
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (codigo, linea(doc_baseline()), "No hay baseline: ejecuta 'init-baseline' primero.")
    _, r = lanzar(s.accion_show_baseline(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo and r.filas == ()
    _, r = lanzar(s.accion_show_hallazgos(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo


@pytest.mark.parametrize("salida", ["", "texto\n", "{}\n", "[]\n", "{\"que\":\"hallazgos\"}\n", "{\"que\":\"baseline\"}\n"])
def test_show_salida_vacia_o_ambigua_es_error(salida):
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, salida, "")
    assert lanzar(s.accion_show_baseline(), nucleo)[1].nivel == s.NIVEL_ERROR
    assert lanzar(s.accion_show_hallazgos(), nucleo)[1].nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("malo", MALOS)
def test_show_baseline_texto_malicioso(malo):
    doc = doc_baseline(permisos_shadow=malo,
                       lista_usuarios=[{"nombre": malo, "uid": malo, "gid": [1], "home": malo, "shell": malo}],
                       lista_grupos=[{"nombre": malo, "gid": None, "miembros": [malo, 5, None]}],
                       lista_reglas_sudoers=[{"fichero": malo, "regla": malo, "nopasswd": malo, "all": malo}],
                       lista_procesos=[{"pid": malo, "nombre": malo, "usuario": malo, "exe": malo}])
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_show_baseline(), nucleo)
    assert r.nivel == s.NIVEL_OK and len(r.filas) == 4
    assert all(sin_control(t) for t in todas_las_lineas(r))
    assert all(len(f.celdas[2]) <= s.MAX_CELDA for f in r.filas)


def test_show_baseline_tope_de_filas_y_campos_raros():
    doc = doc_baseline(lista_usuarios=[{"nombre": f"u{i}"} for i in range(1500)] + [None, 5, "x"],
                       lista_grupos="no es lista", lista_procesos=[{}])
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_show_baseline(), nucleo)
    assert len(r.filas) == s.MAX_FILAS and "primeras 1000" in r.texto


def test_show_hallazgos_valido_y_tope():
    _, r = lanzar(s.accion_show_hallazgos())
    assert r.nivel == s.NIVEL_OK and len(r.filas) == 2 and r.titulos == s.TITULOS_HALLAZGOS
    assert r.filas[0].celdas[:3] == ("#1", "sospechoso", "USR-NUEVO")
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc_hallazgos(50)), "")
    _, r = lanzar(s.accion_show_hallazgos(3), nucleo)
    assert len(r.filas) == 3  # nunca mas filas que el limite pedido


def test_show_hallazgos_vacio_y_raros():
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc_hallazgos(0)), "")
    _, r = lanzar(s.accion_show_hallazgos(), nucleo)
    assert r.nivel == s.NIVEL_OK and r.filas == () and "Sin hallazgos" in r.texto
    doc = {"que": "hallazgos", "hallazgos": [None, 5, {}, {"id": "x", "severidad": 1, "regla": [], "detalle": {}},
                                              {"id": True}]}
    nucleo.respuestas["show"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_show_hallazgos(), nucleo)
    assert r.nivel == s.NIVEL_OK and all(sin_control(t) for t in todas_las_lineas(r))


@pytest.mark.parametrize("malo", MALOS)
def test_show_hallazgos_texto_malicioso(malo):
    doc = {"que": "hallazgos", "hallazgos": [{"id": 1, "severidad": malo, "regla": malo, "detalle": malo,
                                              "huella": malo}]}
    nucleo = Nucleo()
    nucleo.respuestas["show"] = (0, linea(doc), "")
    _, r = lanzar(s.accion_show_hallazgos(), nucleo)
    assert all(sin_control(t) for t in todas_las_lineas(r)) and len(r.filas[0].celdas[3]) <= s.MAX_CELDA


# ------------------------------------------------------------------ init-baseline: interpretacion

@pytest.mark.parametrize("codigo,nivel", [(0, s.NIVEL_OK), (4, s.NIVEL_ATENCION)])
def test_init_baseline_codigos_documentados(codigo, nivel):
    nucleo = Nucleo()
    err = "Aviso: x\nBaseline incompleta: no se pudo leer /etc/shadow\n" if codigo == 4 else ""
    nucleo.respuestas["init-baseline"] = (codigo, TEXTO_INIT, err)
    _, r = lanzar(s.accion_init_baseline(), nucleo)
    assert r.nivel == nivel and r.codigo == codigo and f"codigo de salida {codigo}" in r.mensaje
    assert "Baseline 3 guardada" in r.texto
    assert ("incompleta" in r.texto.lower()) == (codigo == 4)


@pytest.mark.parametrize("codigo", [1, 2, 3, 5, 6, 7, 255, -1])
def test_init_baseline_otros_codigos_son_error(codigo):
    nucleo = Nucleo()
    nucleo.respuestas["init-baseline"] = (codigo, TEXTO_INIT, "Error: algo")
    _, r = lanzar(s.accion_init_baseline(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo


@pytest.mark.parametrize("codigo", [0, 4])
@pytest.mark.parametrize("salida", ["", "\n", "Hecho\n", "Baseline x guardada en y\n", TEXTO_INIT + TEXTO_INIT,
                                    TEXTO_INIT + "otra\n", "Baseline 3 guardada\n"])
def test_init_baseline_salida_vacia_o_ambigua_es_error(codigo, salida):
    nucleo = Nucleo()
    nucleo.respuestas["init-baseline"] = (codigo, salida, "")
    _, r = lanzar(s.accion_init_baseline(), nucleo)
    assert r.nivel == s.NIVEL_ERROR


def test_init_baseline_codigo0_con_incompleta_es_contradictorio():
    nucleo = Nucleo()
    nucleo.respuestas["init-baseline"] = (0, TEXTO_INIT, "Baseline incompleta: no se pudo leer x")
    assert lanzar(s.accion_init_baseline(), nucleo)[1].nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("malo", MALOS)
def test_init_baseline_texto_malicioso(malo):
    nucleo = Nucleo()
    nucleo.respuestas["init-baseline"] = (4, f"Baseline 3 guardada en {malo[:400]}\n", f"Aviso: {malo}\nBaseline incompleta: {malo}")
    _, r = lanzar(s.accion_init_baseline(), nucleo)
    assert all(sin_control(t) for t in todas_las_lineas(r))


# ------------------------------------------------------------------ resolver y revisar: interpretacion

def test_resolver_ok_y_contradicciones():
    nucleo = Nucleo()
    _, r = lanzar(s.accion_resolver(7, True), nucleo)
    assert r.nivel == s.NIVEL_OK and r.codigo == 0 and "resuelta como ejecutada" in r.significado
    nucleo.respuestas["resolver"] = (0, "Solicitud #7 resuelta como fallida.\n", "")
    assert lanzar(s.accion_resolver(7, True), nucleo)[1].nivel == s.NIVEL_ERROR     # pedimos ejecutada
    nucleo.respuestas["resolver"] = (0, "Solicitud #8 resuelta como ejecutada.\n", "")
    assert lanzar(s.accion_resolver(7, True), nucleo)[1].nivel == s.NIVEL_ERROR     # otra solicitud
    for salida in ("", "\n", "ok\n", "Solicitud #7 resuelta como ejecutada.\nSolicitud #7 resuelta como ejecutada.\n"):
        nucleo.respuestas["resolver"] = (0, salida, "")
        assert lanzar(s.accion_resolver(7, True), nucleo)[1].nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("codigo", [1, 2, 4, 7, 8, 255, -1])
def test_resolver_codigo_distinto_de_0_es_error(codigo):
    nucleo = Nucleo()
    nucleo.respuestas["resolver"] = (codigo, "Solicitud #7 resuelta como ejecutada.\n", "Error: la solicitud #7 ya no esta incierta")
    _, r = lanzar(s.accion_resolver(7, True), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo and (codigo != 1 or "ya no esta incierta" in r.mensaje)


def test_revisar_sin_inciertas_ok():
    _, r = lanzar(s.accion_revisar())
    assert r.nivel == s.NIVEL_OK and r.codigo == 0 and r.filas == () and "Sin solicitudes inciertas" in r.texto


def test_revisar_con_inciertas_lista_filas_con_id():
    nucleo = Nucleo()
    nucleo.respuestas["revisar"] = (0, TEXTO_REVISAR, "")
    _, r = lanzar(s.accion_revisar(), nucleo)
    assert r.nivel == s.NIVEL_ATENCION and [f.id for f in r.filas] == [7, 9] and r.titulos == s.TITULOS_INCIERTAS
    assert r.filas[0].celdas[0] == "#7" and "usermod" in r.filas[0].celdas[1]


@pytest.mark.parametrize("codigo", [1, 2, 7, 255, -1])
def test_revisar_codigo_distinto_de_0_es_error(codigo):
    nucleo = Nucleo()
    nucleo.respuestas["revisar"] = (codigo, TEXTO_REVISAR_VACIO, "Error: solo un admin puede revisar")
    _, r = lanzar(s.accion_revisar(), nucleo)
    assert r.nivel == s.NIVEL_ERROR and r.codigo == codigo


@pytest.mark.parametrize("salida", ["", "\n", "Pasadas a incierta: x\n\nSin solicitudes inciertas.\n",
                                    "Pasadas a incierta: 0\n", "Sin solicitudes inciertas.\n",
                                    "Pasadas a incierta: 0\n\nSin solicitudes inciertas.\n#7  x\n",
                                    "Pasadas a incierta: 0\n\nSin solicitudes inciertas.\nInciertas pendientes de resolver\n",
                                    "todo bien\n", "Pasadas a incierta: 0\nOtra cosa\n"])
def test_revisar_salida_vacia_o_contradictoria_es_error(salida):
    nucleo = Nucleo()
    nucleo.respuestas["revisar"] = (0, salida, "")
    assert lanzar(s.accion_revisar(), nucleo)[1].nivel == s.NIVEL_ERROR


@pytest.mark.parametrize("malo", MALOS)
def test_revisar_texto_malicioso_y_tope(malo):
    filas = "".join(f"#{i}  {malo[:50]}  [x]  {malo[:300]}\n" for i in range(1, 1500))
    nucleo = Nucleo()
    nucleo.respuestas["revisar"] = (0, f"Pasadas a incierta: 0\n\nInciertas pendientes de resolver (x):\n{filas}", "")
    _, r = lanzar(s.accion_revisar(), nucleo)
    assert len(r.filas) <= s.MAX_FILAS and all(sin_control(t) for t in todas_las_lineas(r))
    assert all(isinstance(f.id, int) and f.id > 0 for f in r.filas)


# ------------------------------------------------------------------ modelo: acciones basicas

def test_no_se_ejecuta_nada_al_crear_el_modelo():
    nucleo, ctl, app, m = montar()
    assert nucleo.ordenes == [] and app.llamadas == 0 and m.resultado is None and m.texto_detalle() == ""


def test_modelo_scan_muestra_codigo_en_estado_y_panel():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["scan"] = (3, linea(DOC_POR_CODIGO[3]), "")
    assert m.scan() is True
    assert nucleo.timeouts == [600.0] and nucleo.subs() == ["scan"]
    assert "codigo de salida 3" in m.mensaje and "CRITICOS" in m.mensaje
    assert m.texto_detalle().startswith("Codigo de salida: 3") and len(m.filas()) == 1
    m.seleccionar(0)
    assert m.texto_detalle().startswith("severidad: critico")
    m.seleccionar(None)
    assert m.texto_detalle().startswith("Codigo de salida: 3")
    m.seleccionar(99)
    assert m.seleccion is None


def test_modelo_aviso_de_scan_lento_al_lanzar():
    nucleo, ctl, app, m = montar(diferido=True)
    m.scan()
    assert "varios minutos" in m.mensaje and m.ocupado
    app.correr()
    assert "varios minutos" not in m.mensaje and not m.ocupado


def test_modelo_scan_error_no_borra_el_resultado_anterior():
    nucleo, ctl, app, m = montar()
    m.ver_baseline()
    nucleo.respuestas["scan"] = (1, "", "No hay baseline")
    m.scan()
    assert m.resultado.accion == "scan" and m.resultado.nivel == s.NIVEL_ERROR and m.mensaje.startswith("ERROR")


def test_modelo_ver_baseline_y_hallazgos():
    nucleo, ctl, app, m = montar()
    assert m.ver_baseline() and m.resultado.accion == "baseline"
    assert m.ver_hallazgos("2") and m.resultado.accion == "hallazgos"
    assert nucleo.ordenes[1][4:] == ["show", "hallazgos", "--json", "--limite=2", "--token-stdin"]


def test_modelo_revisar_exige_confirmacion():
    nucleo, ctl, app, m = montar()
    assert m.lineas_revisar() and "incierta" in m.lineas_revisar()[0]
    for malo in (False, None, 1, "si", "True"):
        assert m.revisar(malo) is False
    assert nucleo.ordenes == []
    assert m.revisar(True) is True and nucleo.subs() == ["revisar"]
    assert m.id_seleccionado() is None


def test_modelo_revisar_fila_da_id_para_resolver():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["revisar"] = (0, TEXTO_REVISAR, "")
    m.revisar(True)
    m.seleccionar(1)
    assert m.id_seleccionado() == 9 and "id: 9" in m.texto_detalle()


# ------------------------------------------------------------------ init-baseline: doble confirmacion

def flujo_baseline(m, primera, palabra, iniciar=True):
    if iniciar:
        assert m.iniciar_init_baseline()
    if primera is not None:
        m.primera_confirmacion(primera)
    return m.init_baseline(palabra)


def test_init_baseline_explicacion_del_primer_dialogo():
    nucleo, ctl, app, m = montar()
    texto = " ".join(m.iniciar_init_baseline())
    assert "linea base de integridad" in texto and "crea o reinicia" in texto


def test_init_baseline_sin_ninguna_confirmacion_no_ejecuta():
    nucleo, ctl, app, m = montar()
    assert m.init_baseline("BASELINE") is False and nucleo.ordenes == []


def test_init_baseline_solo_la_palabra_sin_primera_no_ejecuta():
    nucleo, ctl, app, m = montar()
    assert flujo_baseline(m, None, "BASELINE") is False and nucleo.ordenes == []


def test_init_baseline_primera_cancelada_no_ejecuta():
    nucleo, ctl, app, m = montar()
    for primera in (False, None, 0, "BASELINE", "si", 1):
        assert flujo_baseline(m, primera, "BASELINE") is False
    assert nucleo.ordenes == []


def test_init_baseline_solo_primera_confirmacion_no_ejecuta():
    nucleo, ctl, app, m = montar()
    m.iniciar_init_baseline()
    assert m.primera_confirmacion(True) is True and nucleo.ordenes == []


@pytest.mark.parametrize("palabra", ["baseline", "Baseline", "BASELINE ", " BASELINE", "", " ", None, "BASELINE\n",
                                     "BASELIN", "BASELINEE", "B A S E L I N E", "BASEL" + chr(0x130) + "NE", 7, b"BASELINE",
                                     "BASELINE\x00"])
def test_init_baseline_palabra_incorrecta_no_ejecuta_ni_deja_reintentar(palabra):
    nucleo, ctl, app, m = montar()
    assert flujo_baseline(m, True, palabra) is False and nucleo.ordenes == []
    assert m.init_baseline("BASELINE") is False and nucleo.ordenes == []  # el flujo se consumio: hay que repetirlo
    assert s.palabra_correcta(palabra) is False


def test_init_baseline_con_las_dos_confirmaciones_ejecuta_una_vez():
    nucleo, ctl, app, m = montar()
    assert flujo_baseline(m, True, "BASELINE") is True
    assert nucleo.ordenes == [[*BASE, "init-baseline", "--token-stdin"]] and nucleo.timeouts == [300.0]
    assert "codigo de salida 0" in m.mensaje and m.mensaje.startswith("OK")
    assert m.init_baseline("BASELINE") is False and len(nucleo.ordenes) == 1  # no se puede repetir sin confirmar


def test_init_baseline_cancelar_reinicia_el_flujo():
    nucleo, ctl, app, m = montar()
    m.iniciar_init_baseline()
    m.primera_confirmacion(True)
    m.cancelar_init_baseline()
    assert m.init_baseline("BASELINE") is False and nucleo.ordenes == []


def test_init_baseline_reiniciar_flujo_exige_volver_a_confirmar():
    nucleo, ctl, app, m = montar()
    m.iniciar_init_baseline()
    m.primera_confirmacion(True)
    m.iniciar_init_baseline()  # empieza de nuevo: la primera confirmacion anterior ya no vale
    assert m.init_baseline("BASELINE") is False and nucleo.ordenes == []


def test_init_baseline_no_se_inicia_con_otra_llamada_en_curso():
    nucleo, ctl, app, m = montar(diferido=True)
    m.scan()
    assert m.iniciar_init_baseline() == ()
    assert m.primera_confirmacion(True) is False and m.init_baseline("BASELINE") is False
    assert app.llamadas == 1


def test_init_baseline_con_codigo_4_se_muestra_como_atencion():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["init-baseline"] = (4, TEXTO_INIT, "Baseline incompleta: no se pudo leer /etc/shadow")
    flujo_baseline(m, True, "BASELINE")
    assert m.resultado.nivel == s.NIVEL_ATENCION and "codigo de salida 4" in m.mensaje and "INCOMPLETA" in m.mensaje


def test_init_baseline_error_se_muestra_como_error():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["init-baseline"] = (1, "", "Error: algo fallo")
    flujo_baseline(m, True, "BASELINE")
    assert m.resultado.nivel == s.NIVEL_ERROR and m.mensaje.startswith("ERROR") and "codigo de salida 1" in m.mensaje


# ------------------------------------------------------------------ resolver: modelo

def test_resolver_consulta_primero_y_pide_confirmacion():
    nucleo, ctl, app, m = montar()
    assert m.preparar_resolver(" 7 ") is True
    assert nucleo.ordenes == [[*BASE, "ver", "7", "--json", "--token-stdin"]]
    assert len(m.peticiones) == 1 and m.peticiones[0].accion == "resolver" and m.peticiones[0].id == 7
    texto = " ".join(m.peticiones[0].lineas)
    assert "#7" in texto and "juan" in texto and "usermod" in texto and "resultado: timeout" in texto


@pytest.mark.parametrize("ejecutada,bandera", [(True, "--ejecutada"), (False, "--no-ejecutada")])
def test_resolver_confirmado_ejecuta_una_vez_con_la_eleccion(ejecutada, bandera):
    nucleo, ctl, app, m = montar()
    m.preparar_resolver("7")
    assert m.resolver(True, ejecutada) is True
    assert nucleo.ordenes[-1] == [*BASE, "resolver", "7", bandera, "--token-stdin"] and nucleo.subs() == ["ver", "resolver"]
    assert m.resultado.nivel == s.NIVEL_OK and "codigo de salida 0" in m.mensaje
    assert m.resolver(True, ejecutada) is False and len(nucleo.ordenes) == 2  # la consulta ya se consumio


@pytest.mark.parametrize("confirmado,ejecutada", [(False, True), (None, True), (1, True), ("si", False), (True, None),
                                                  (True, "ejecutada"), (True, 1)])
def test_resolver_sin_confirmacion_o_eleccion_no_ejecuta(confirmado, ejecutada):
    nucleo, ctl, app, m = montar()
    m.preparar_resolver("7")
    assert m.resolver(confirmado, ejecutada) is False
    assert nucleo.subs() == ["ver"]
    assert m.resolver(True, True) is False and nucleo.subs() == ["ver"]  # cancelar consume la consulta


def test_resolver_sin_consulta_previa_no_ejecuta():
    nucleo, ctl, app, m = montar()
    assert m.resolver(True, True) is False and nucleo.ordenes == []


def test_resolver_cancelar_descarta_la_consulta():
    nucleo, ctl, app, m = montar()
    m.preparar_resolver("7")
    m.cancelar_resolver()
    assert m.resolver(True, True) is False and nucleo.subs() == ["ver"]


@pytest.mark.parametrize("estado", ["pendiente", "aprobada", "rechazada", "ejecutada", "fallida", "ejecutando", "?"])
def test_resolver_solo_sobre_inciertas(estado):
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["ver"] = (0, linea(doc_ver(7, estado)), "")
    m.preparar_resolver("7")
    assert m.peticiones == [] and "no 'incierta'" in m.mensaje
    assert m.resolver(True, True) is False and nucleo.subs() == ["ver"]


def test_resolver_ver_con_otro_id_o_invalido_no_pide():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["ver"] = (0, linea(doc_ver(8)), "")
    m.preparar_resolver("7")
    assert m.peticiones == [] and m.resolver(True, True) is False
    nucleo.respuestas["ver"] = (1, "", "Error: no existe la solicitud #7")
    m.preparar_resolver("7")
    assert m.peticiones == [] and "no existe" in m.mensaje and m.resolver(True, True) is False


def test_resolver_texto_malicioso_en_la_peticion():
    nucleo, ctl, app, m = montar()
    malo = "\x1b[31m--token-stdin\nrm -rf /"
    nucleo.respuestas["ver"] = (0, linea(doc_ver(7, solicitante=malo, argv=["/bin/x", malo], resultado=malo)), "")
    m.preparar_resolver("7")
    assert m.peticiones and all(sin_control(t) for t in m.peticiones[0].lineas)
    m.resolver(True, False)
    assert nucleo.ordenes[-1] == [*BASE, "resolver", "7", "--no-ejecutada", "--token-stdin"]


def test_resolver_error_del_nucleo_se_muestra_con_codigo():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["resolver"] = (1, "", "Error: la solicitud #7 ya no esta incierta")
    m.preparar_resolver("7")
    m.resolver(True, True)
    assert m.resultado.nivel == s.NIVEL_ERROR and "codigo de salida 1" in m.mensaje and "ya no esta incierta" in m.mensaje


# ------------------------------------------------------------------ una llamada a la vez

def test_no_se_pueden_solapar_dos_acciones():
    nucleo, ctl, app, m = montar(diferido=True)
    assert m.scan() is True and m.ocupado and not m.botones_activos()
    assert m.scan() is False and m.ver_baseline() is False and m.ver_hallazgos() is False
    assert m.revisar(True) is False and m.preparar_resolver("7") is False
    assert app.llamadas == 1
    app.correr()
    assert not m.ocupado and m.botones_activos() and m.resultado.accion == "scan"
    m.externo = True  # otra pestana trabaja
    assert m.scan() is False and app.llamadas == 1


def test_aplicacion_rechaza_por_ocupada():
    nucleo, ctl, app, m = montar(diferido=True)
    app.pendiente = (lambda *a: None, None, False)
    assert m.scan() is False and not m.ocupado and "otra operacion" in m.mensaje


# ------------------------------------------------------------------ sesion y errores comunes

def _espia(app, m, pantallas):
    original = app.ejecutar_accion

    def espia(accion, al_terminar=None, refrescar=False):
        def fin(t):
            pantallas.append(t.pantalla)
            al_terminar(t)
        return original(accion, fin, refrescar)

    m._ejecutar = espia


@pytest.mark.parametrize("operacion", ["scan", "baseline", "hallazgos", "revisar", "init-baseline", "ver", "resolver"])
def test_sin_sesion_lleva_al_login(operacion):
    nucleo, ctl, app, m = montar()
    pantallas = []
    _espia(app, m, pantallas)
    sub = {"baseline": "show", "hallazgos": "show", "ver": "ver"}.get(operacion, operacion)
    if operacion == "resolver":
        assert m.preparar_resolver("7")
        pantallas.clear()
    nucleo.respuestas[sub] = (1, "", SIN_SESION)
    {"scan": m.scan, "baseline": m.ver_baseline, "hallazgos": m.ver_hallazgos, "revisar": lambda: m.revisar(True),
     "init-baseline": lambda: flujo_baseline(m, True, "BASELINE"), "ver": lambda: m.preparar_resolver("7"),
     "resolver": lambda: m.resolver(True, True)}[operacion]()
    assert pantallas == [ct.LOGIN] and not ctl.estado.abierta and ctl.estado.token == ""
    assert m.activo is False and not m.ocupado
    assert m.scan() is False and m.revisar(True) is False  # ya no se llama a nada


@pytest.mark.parametrize("operacion", ["scan", "revisar", "init"])
def test_excepcion_inesperada_descarta_token_y_vuelve_al_login(operacion):
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["init-baseline" if operacion == "init" else operacion] = RuntimeError(TOKEN)
    if operacion == "init":
        flujo_baseline(m, True, "BASELINE")
    elif operacion == "scan":
        m.scan()
    else:
        m.revisar(True)
    assert not ctl.estado.abierta and ctl.estado.token == "" and m.activo is False


def test_sudo_no_disponible_se_muestra_sin_salir():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["scan"] = (1, "", "sudo: a password is required")
    m.scan()
    assert "sudoers" in m.mensaje and ctl.estado.abierta and m.activo


def test_tiempo_agotado_en_scan_no_se_confunde_con_resultado():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["scan"] = subprocess.TimeoutExpired("x", 1)
    m.scan()
    assert m.mensaje.startswith("ERROR") and "a tiempo" in m.mensaje and "no se sabe" in m.mensaje
    assert ctl.estado.abierta and m.resultado is None


# ------------------------------------------------------------------ secretos e inyeccion

def test_ningun_secreto_en_repr_ni_mensajes_ni_ordenes():
    nucleo, ctl, app, m = montar()
    nucleo.respuestas["scan"] = (9, "", f"fallo raro con {TOKEN} dentro")
    m.scan()
    nucleo.respuestas["revisar"] = (3, "", f"otro {TOKEN}")
    m.revisar(True)
    nucleo.respuestas["init-baseline"] = (2, "", f"otro {TOKEN}")
    flujo_baseline(m, True, "BASELINE")
    textos = [repr(m), str(m), m.mensaje, m.texto_detalle(), repr(m.resultado), *todas_las_lineas(m.resultado)]
    assert all(TOKEN not in t and CLAVE not in t for t in textos)
    assert all(TOKEN not in " ".join(o) for o in nucleo.ordenes)
    assert all(CLAVE not in e for e in nucleo.entradas)
    assert all(e.splitlines()[0] == TOKEN and len(e.splitlines()) == 1 for e in nucleo.entradas)


def test_texto_del_nucleo_nunca_llega_a_una_orden():
    nucleo, ctl, app, m = montar()
    malo = "--token-stdin; rm -rf / $(reboot)"
    nucleo.respuestas["scan"] = (3, linea(doc_scan(3, [hall("critico", regla=malo, detalle=malo, huella=malo)])), "")
    nucleo.respuestas["revisar"] = (0, f"Pasadas a incierta: 0\n\nInciertas pendientes de resolver (x):\n#7  {malo}\n", "")
    m.scan()
    m.seleccionar(0)
    m.revisar(True)
    m.seleccionar(0)
    m.ver_hallazgos("3")
    m.preparar_resolver(str(m.id_seleccionado() or 7))
    esperadas = [[*BASE, "scan", "--json", "--token-stdin"], [*BASE, "revisar", "--token-stdin"],
                 [*BASE, "show", "hallazgos", "--json", "--limite=3", "--token-stdin"],
                 [*BASE, "ver", "7", "--json", "--token-stdin"]]
    assert nucleo.ordenes == esperadas


# ------------------------------------------------------------------ importacion, anchos y humo

def test_importar_la_pestana_no_carga_tkinter():
    codigo = ("import sys; import bastionlx.gui.sistema, bastionlx.gui.vistas.sistema, "
              "bastionlx.gui.vistas.principal; "
              "sys.exit(1 if any(m == 'tkinter' or m.startswith('tkinter.') for m in sys.modules) else 0)")
    r = subprocess.run([sys.executable, "-c", codigo], env={"PYTHONPATH": str(SRC), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_anchos_coinciden_con_los_titulos():
    from bastionlx.gui.vistas import sistema as v
    assert len(v.ANCHOS["scan"]) == len(s.TITULOS_SCAN) and len(v.ANCHOS["hallazgos"]) == len(s.TITULOS_HALLAZGOS)
    assert len(v.ANCHOS["baseline"]) == len(s.TITULOS_BASELINE) and len(v.ANCHOS["revisar"]) == len(s.TITULOS_INCIERTAS)
    assert max(len(t) for t in (s.TITULOS_SCAN, s.TITULOS_HALLAZGOS, s.TITULOS_BASELINE, s.TITULOS_INCIERTAS)) <= v.NUM_COLUMNAS


_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_vista_sistema():
    import tkinter as tk
    from tkinter import ttk
    from bastionlx.gui.vistas.principal import VistaPrincipal
    from bastionlx.gui.vistas.sistema import DialogoPalabra, DialogoResolver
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
        vista.cuaderno.select(vista.pestanas["Sistema"])
        root.update()
        assert vista.sistema is not None
        assert not {"scan", "show", "init-baseline", "revisar", "resolver", "ver"} & set(nucleo.subs())  # nada al abrir
        textos = [str(w.cget("text")) for w in vista.pestanas["Sistema"].winfo_children() if w.winfo_class() == "TLabel"]
        assert not any("Pendiente (bloque 5.5)" in t for t in textos)
        vista.sistema.modelo.ver_baseline()
        root.update()
        assert len(vista.sistema._tabla.get_children()) == 4
        # dialogo de la palabra: Ejecutar solo con BASELINE exacta
        resultados = []
        d = DialogoPalabra(tk, ttk, vista.pestanas["Sistema"], "t", ["x"], resultados.append)
        assert str(d.b_ok.cget("state")) == "disabled"
        d._palabra.set("baseline")
        d.aceptar()
        assert resultados == [] and str(d.b_ok.cget("state")) == "disabled"
        d._palabra.set("BASELINE")
        assert str(d.b_ok.cget("state")) == "normal"
        d.aceptar()
        assert resultados == ["BASELINE"]
        r = []
        d2 = DialogoResolver(tk, ttk, vista.pestanas["Sistema"], "t", ["x"], r.append)
        d2.aceptar()
        assert r == []  # sin eleccion no se resuelve
        d2.cancelar()
        assert r == [None]
    finally:
        root.destroy()
