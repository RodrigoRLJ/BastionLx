"""Pestana Solicitudes de la GUI (Fase 5, 5.3): logica SIN pantalla, con ejecutor falso.

Nada toca el sistema real: el ejecutor es una funcion que registra las ordenes. Las pruebas de humo con Tk solo
corren si hay tkinter y pantalla; ninguna otra abre ventanas.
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
from bastionlx.gui import solicitudes as sol
from bastionlx.gui.estado import EstadoSesion

TOKEN = "T" * 40
CLAVE = "SuperClave-Secreta-1"
SRC = Path(__file__).resolve().parent.parent / "src"
BASE = [c.SUDO, "-n", "--", c.ENVOLTORIO]
SIN_SESION = "Error: no hay sesion: haz login"


def sin_control(texto: str) -> bool:
    return all(unicodedata.category(ch)[0] != "C" for ch in texto)


def documento(id_=7, tipo="operacion", estado="pendiente", **extra):
    d = {"id": id_, "tipo": tipo, "solicitante": "juan", "uid": 1000, "severidad": "sospechoso", "estado": estado,
         "creada": "2026-11-22T10:00:00+00:00", "operacion": "cambio_grupos", "objetivo": "juan",
         "grupos": ["devs"], "argv": ["/usr/sbin/usermod", "-aG", "devs", "juan"], "hash_argv": "3f2a",
         "proceso": None, "hash_proceso": None, "resultado": None}
    if tipo == "proceso":
        d.update(operacion=None, objetivo=None, grupos=[], argv=None, hash_argv=None, hash_proceso="ab12",
                 proceso={"pid": 4321, "nombre": "miner", "exe": "/tmp/miner", "usuario": "juan",
                          "regla": "PROC-X", "cmdline": "/tmp/miner --pool x"})
    d.update(extra)
    return d


def linea(obj) -> str:
    return json.dumps(obj, ensure_ascii=True) + "\n"


class Nucleo:
    """Ejecutor falso: registra (orden, entrada, timeout) y responde segun el subcomando."""

    def __init__(self):
        self.ordenes, self.entradas, self.timeouts = [], [], []
        self.docs = {7: documento(7), 8: documento(8, "proceso")}
        self.respuestas = {}  # subcomando -> (codigo, out, err) | callable(orden) | Exception

    def subs(self):
        return [o[4] for o in self.ordenes]

    def __call__(self, orden, entrada, timeout):
        self.ordenes.append(list(orden))
        self.entradas.append(entrada)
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
        if sub == "pendientes":
            return 0, linea({"ingeridas": 0, "descartadas": 0, "motivos_descarte": {},
                             "pendientes": [d for d in self.docs.values() if d["estado"] == "pendiente"]}), ""
        if sub == "ver":
            return 0, linea(self.docs[int(orden[5])]), ""
        if sub == "rechazar":
            return 0, f"Solicitud #{orden[5]} rechazada.\n", ""
        return 0, f"Solicitud #{orden[5]}: hecho.\n", ""


class AppFalsa:
    """Imita Aplicacion.ejecutar_accion: una llamada a la vez; sincrona o diferida (correr())."""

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
    cambios = []
    modelo = sol.ModeloSolicitudes(app.ejecutar_accion, lambda: cambios.append(1))
    modelo.cambios = cambios
    return nucleo, ctl, app, modelo


def cargar_y_seleccionar(modelo, id_=7):
    modelo.abrir()
    modelo.seleccionar(id_)
    assert modelo.detalle_actual() is not None


# ------------------------------------------------------------------ ordenes exactas

def ejecutar(accion, nucleo=None):
    nucleo = nucleo or Nucleo()
    return nucleo, accion(c.ClienteNucleo(nucleo), TOKEN)


@pytest.mark.parametrize("accion,resto", [
    (lambda: sol.accion_pendientes(), ["pendientes", "--json"]),
    (lambda: sol.accion_ver(7), ["ver", "7", "--json"]),
    (lambda: sol.accion_decidir("aprobar", 7), ["aprobar", "7"]),
    (lambda: sol.accion_decidir("rechazar", 7), ["rechazar", "7"]),
    (lambda: sol.accion_decidir("rechazar", 7, "no procede"), ["rechazar", "7", "--motivo=no procede"]),
    (lambda: sol.accion_decidir("liberar", 8), ["liberar", "8"]),
    (lambda: sol.accion_decidir("terminar", 8), ["terminar", "8"]),
])
def test_orden_exacta_y_token_solo_por_stdin(accion, resto):
    nucleo = Nucleo()
    nucleo.docs[8] = documento(8, "proceso")
    f = accion()
    try:
        f(c.ClienteNucleo(nucleo), TOKEN)
    except c.ErrorCliente:
        pass
    assert nucleo.ordenes == [BASE + resto + ["--token-stdin"]]
    assert nucleo.entradas == [TOKEN + "\n"]
    assert TOKEN not in " ".join(nucleo.ordenes[0])


@pytest.mark.parametrize("malo", ["abc", "0", "-1", "1-2", "", " 7", "7 ", chr(0xff17), "7\n", "1234567890", "+7",
                                  0, -3, 1.5, None, True, [7], 10 ** 12])
def test_ids_invalidos_se_rechazan_antes_de_ejecutar(malo):
    nucleo = Nucleo()
    for fabrica in (lambda: sol.accion_ver(malo), lambda: sol.accion_decidir("aprobar", malo),
                    lambda: sol.accion_decidir("terminar", malo)):
        with pytest.raises(c.EntradaInvalida):
            fabrica()
    assert nucleo.ordenes == []


def test_verbo_desconocido_se_rechaza():
    for v in ("resolver", "revisar", "login", "", "aprobar; ls", None):
        with pytest.raises(c.EntradaInvalida):
            sol.accion_decidir(v, 7)


def test_id_en_texto_se_normaliza():
    assert sol.validar_id("7") == 7 and sol.validar_id(7) == 7


@pytest.mark.parametrize("motivo,esperado", [
    ("--token-stdin", "--motivo=--token-stdin"),
    ("-n", "--motivo=-n"),
    ("a\nb", "--motivo=a b"),
    ("a\x1b[31mb\x00\r", "--motivo=a [31mb"),
    ("  mucho   espacio  ", "--motivo=mucho espacio"),
])
def test_motivo_se_sanea_y_va_como_valor_de_opcion(motivo, esperado):
    nucleo, _ = ejecutar(sol.accion_decidir("rechazar", 7, motivo))
    orden = nucleo.ordenes[0]
    assert orden[5:7] == ["7", esperado]
    assert all(sin_control(x) for x in orden)
    assert orden.count("--token-stdin") == 1 and orden[-1] == "--token-stdin"


def test_motivo_se_recorta_y_vacio_se_omite():
    nucleo, _ = ejecutar(sol.accion_decidir("rechazar", 7, "x" * 5000))
    valor = nucleo.ordenes[0][6]
    assert valor.startswith("--motivo=") and len(valor) - len("--motivo=") <= sol.MAX_MOTIVO
    for vacio in (None, "", "   ", "\n\t\x00"):
        nucleo, _ = ejecutar(sol.accion_decidir("rechazar", 7, vacio))
        assert nucleo.ordenes[0] == BASE + ["rechazar", "7", "--token-stdin"]


def test_motivo_solo_en_rechazar_y_solo_texto():
    with pytest.raises(c.EntradaInvalida):
        sol.accion_decidir("aprobar", 7, "motivo")
    with pytest.raises(c.EntradaInvalida):
        sol.accion_decidir("rechazar", 7, ["a"])
    with pytest.raises(c.EntradaInvalida):
        sol.accion_decidir("rechazar", 7, 5)


def test_aprobar_tiene_plazo_mayor_que_la_ejecucion_del_nucleo():
    nucleo, _ = ejecutar(sol.accion_decidir("aprobar", 7))
    assert nucleo.timeouts == [sol.TIMEOUT_APROBAR] and sol.TIMEOUT_APROBAR > 120
    nucleo, _ = ejecutar(sol.accion_decidir("terminar", 8))
    assert nucleo.timeouts == [sol.TIMEOUT_DEFECTO]


# ------------------------------------------------------------------ parseo y saneado

def test_pendientes_validos():
    datos = {"ingeridas": 1, "descartadas": 0, "motivos_descarte": {}, "pendientes": [documento(7),
                                                                                          documento(8, "proceso")]}
    filas = sol.parsear_pendientes(datos)
    assert [f.id for f in filas] == [7, 8]
    assert filas[0].tipo == "operacion" and filas[0].solicitante == "juan" and filas[0].estado == "pendiente"
    assert "usermod" in filas[0].descripcion and "-aG" in filas[0].descripcion
    assert "miner" in filas[1].descripcion and "4321" in filas[1].descripcion
    assert filas[0].valores()[0] == "7" and len(filas[0].valores()) == len(sol.COLUMNAS)


def test_pendientes_lista_vacia():
    assert sol.parsear_pendientes({"pendientes": []}) == ()


@pytest.mark.parametrize("malo", [None, [], "x", 5, {}, {"pendientes": None}, {"pendientes": {"a": 1}},
                                  {"pendientes": "abc"}])
def test_pendientes_con_forma_invalida(malo):
    with pytest.raises(c.SalidaInvalida):
        sol.parsear_pendientes(malo)


def test_pendientes_campos_que_faltan_y_tipos_raros():
    raros = {"pendientes": [
        {},                                        # sin id: se descarta
        {"id": "7"}, {"id": 0}, {"id": -1}, {"id": True}, {"id": 1.5}, {"id": None}, "texto", 5, None, [1],
        {"id": 3},                                 # solo el id
        {"id": 4, "tipo": ["x"], "solicitante": {"a": 1}, "severidad": 3.5, "estado": True, "creada": None,
         "argv": "no es lista", "proceso": "no es dict"},
        {"id": 5, "tipo": "proceso", "proceso": {"nombre": ["x"], "pid": None, "cmdline": 7}},
        {"id": 6, "argv": [1, None, ["a"], "ok"]},
    ]}
    filas = sol.parsear_pendientes(raros)
    assert [f.id for f in filas] == [3, 4, 5, 6]
    for f in filas:
        assert all(isinstance(v, str) and sin_control(v) for v in f.valores())


def test_pendientes_texto_malicioso_saneado_y_recortado():
    mal = "\x1b[2J\x1b]0;titulo\x07evil\r\nname\x00" + chr(0x202e) + chr(0x2028) + "x"
    d = documento(9, solicitante=mal, severidad=mal, estado=mal, creada=mal, tipo=mal,
                  argv=["/bin/sh", "-c", "echo " + mal, "A" * 100000])
    filas = sol.parsear_pendientes({"pendientes": [d]})
    f = filas[0]
    for v in f.valores():
        assert sin_control(v) and "\n" not in v and "\x1b" not in v
    assert len(f.descripcion) <= sol.MAX_CELDA and len(f.solicitante) <= 64
    assert len(f.tipo) <= 20 and len(f.estado) <= 20 and len(f.creada) <= 40


def test_pendientes_tope_de_filas():
    datos = {"pendientes": [documento(i) for i in range(1, sol.MAX_FILAS + 50)]}
    assert len(sol.parsear_pendientes(datos)) == sol.MAX_FILAS


def test_detalle_operacion():
    d = sol.parsear_detalle(documento(7, resultado="no hace falta"), 7)
    assert d.id == 7 and d.tipo == "operacion" and d.estado == "pendiente"
    t = d.texto
    for campo in ("id: 7", "solicitante: juan (uid 1000)", "operacion: cambio_grupos", "objetivo: juan",
                  "grupos: devs", "hash_argv: 3f2a", "resultado: no hace falta"):
        assert campo in t
    assert "usermod" in d.descripcion and "-aG" in d.descripcion


def test_detalle_proceso():
    d = sol.parsear_detalle(documento(8, "proceso"), 8)
    assert d.tipo == "proceso"
    for campo in ("pid: 4321", "nombre: miner", "exe: /tmp/miner", "regla: PROC-X", "cmdline: /tmp/miner --pool x",
                  "hash: ab12", "resultado: -"):
        assert campo in d.texto
    assert "miner" in d.descripcion and "/tmp/miner --pool x" in d.descripcion


def test_detalle_texto_malicioso_sin_caracteres_de_control():
    mal = "a\x1b[31mb\r\nc\x00d" + chr(0x2028) + "e\x07"
    d = documento(9, solicitante=mal, objetivo=mal, operacion=mal, grupos=[mal, 5, None], resultado=mal,
                  hash_argv=mal, argv=["/bin/echo", mal, "B" * 200000], estado="pendiente")
    det = sol.parsear_detalle(d, 9)
    assert all(sin_control(x) for x in det.lineas) and sin_control(det.descripcion)
    assert len(det.descripcion) <= sol.MAX_COMANDO and all(len(x) <= 1100 for x in det.lineas)
    # el unico salto de linea del panel es el que pone el propio formato
    assert det.texto.count("\n") == len(det.lineas) - 1
    p = documento(10, "proceso")
    p["proceso"] = {"pid": mal, "nombre": mal, "exe": mal, "usuario": mal, "regla": mal, "cmdline": mal * 5000}
    det = sol.parsear_detalle(p, 10)
    assert all(sin_control(x) for x in det.lineas) and sin_control(det.descripcion)


def test_detalle_campos_que_faltan_y_tipos_raros():
    det = sol.parsear_detalle({"id": 5}, 5)
    assert det.id == 5 and all(sin_control(x) for x in det.lineas)
    det = sol.parsear_detalle({"id": 5, "tipo": "proceso", "proceso": [1], "grupos": "x", "argv": {"a": 1},
                               "estado": 3, "resultado": ["x"], "uid": {"a": 1}}, 5)
    assert all(sin_control(x) for x in det.lineas)


@pytest.mark.parametrize("malo", [None, [], "x", {}, {"id": "7"}, {"id": 0}, {"id": True}, {"id": -2}])
def test_detalle_forma_invalida(malo):
    with pytest.raises(c.SalidaInvalida):
        sol.parsear_detalle(malo)


def test_detalle_de_otra_solicitud_se_rechaza():
    with pytest.raises(c.SalidaInvalida):
        sol.parsear_detalle(documento(8), 7)


def test_json_no_valido_del_nucleo():
    nucleo = Nucleo()
    nucleo.respuestas["pendientes"] = (0, "no es json\n", "")
    with pytest.raises(c.SalidaInvalida):
        ejecutar(sol.accion_pendientes(), nucleo)
    nucleo.respuestas["pendientes"] = (0, "[1]\n", "")
    with pytest.raises(c.SalidaInvalida):
        ejecutar(sol.accion_pendientes(), nucleo)


def test_comando_de_tercero_nunca_se_usa_como_argumento():
    """El texto de una solicitud solo se muestra: las ordenes llevan el ID y nada mas."""
    nucleo, ctl, app, modelo = montar()
    nucleo.docs[7] = documento(7, argv=["/bin/sh", "-c", "rm -rf / --token-stdin"], solicitante="--json")
    cargar_y_seleccionar(modelo)
    assert modelo.decidir("aprobar", True)
    for orden in nucleo.ordenes:
        assert orden[:4] == BASE
        assert not any("rm -rf" in x or "/bin/sh" in x for x in orden)


# ------------------------------------------------------------------ botones

@pytest.mark.parametrize("tipo,estado,activos,visibles", [
    ("operacion", "pendiente", {"aprobar", "rechazar"}, {"aprobar", "rechazar"}),
    ("proceso", "pendiente", {"liberar", "terminar"}, {"aprobar", "rechazar", "liberar", "terminar"}),
    ("operacion", "ejecutada", set(), {"aprobar", "rechazar"}),
    ("operacion", "incierta", set(), {"aprobar", "rechazar"}),
    ("proceso", "ejecutada", set(), {"aprobar", "rechazar"}),
    ("proceso", "rechazada", set(), {"aprobar", "rechazar"}),
    ("otro", "pendiente", set(), {"aprobar", "rechazar"}),
    (None, None, set(), {"aprobar", "rechazar"}),
])
def test_botones_segun_tipo_y_estado(tipo, estado, activos, visibles):
    b = sol.estado_botones(tipo, estado, False)
    assert {v for v, (_, act) in b.items() if act} == activos
    assert {v for v, (vis, _) in b.items() if vis} == visibles
    # ocupado: nada activo
    assert not any(act for _, act in sol.estado_botones(tipo, estado, True).values())


def test_es_cuarentena():
    assert sol.es_cuarentena("proceso", "pendiente")
    assert not sol.es_cuarentena("proceso", "ejecutada") and not sol.es_cuarentena("operacion", "pendiente")


def test_botones_del_modelo_requieren_detalle_cargado():
    nucleo, ctl, app, modelo = montar(diferido=True)
    assert not any(a for _, a in modelo.botones().values())
    modelo.abrir()
    app.correr()
    modelo.seleccionar(7)
    assert not any(a for _, a in modelo.botones().values())  # hay seleccion pero falta el detalle
    app.correr()
    assert {v for v, (_, a) in modelo.botones().items() if a} == {"aprobar", "rechazar"}
    modelo.seleccionar(8)
    assert not any(a for _, a in modelo.botones().values())  # otra fila: detalle aun sin cargar
    app.correr()
    assert {v for v, (_, a) in modelo.botones().items() if a} == {"liberar", "terminar"}


def test_botones_desactivados_mientras_hay_llamada_en_curso():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    assert modelo.botones()["aprobar"][1]
    modelo.externo = True  # otra llamada de la aplicacion (p. ej. cerrar sesion)
    assert not any(a for _, a in modelo.botones().values())
    assert modelo.decidir("aprobar", True) is False and "aprobar" not in nucleo.subs()


# ------------------------------------------------------------------ flujos del modelo

def test_abrir_carga_una_sola_vez():
    nucleo, ctl, app, modelo = montar()
    modelo.abrir()
    modelo.abrir()
    assert nucleo.subs() == ["pendientes"] and modelo.cargada and [f.id for f in modelo.filas] == [7, 8]
    modelo.actualizar()
    assert nucleo.subs() == ["pendientes", "pendientes"]


def test_no_hay_refresco_periodico():
    nucleo, ctl, app, modelo = montar()
    modelo.abrir()
    antes = len(nucleo.ordenes)
    for _ in range(5):
        ctl.tick()
        modelo.abrir()
    assert len(nucleo.ordenes) == antes


def test_seleccionar_pide_el_detalle_y_lo_guarda():
    nucleo, ctl, app, modelo = montar()
    modelo.abrir()
    modelo.seleccionar(7)
    assert nucleo.subs() == ["pendientes", "ver"] and modelo.detalle_actual().id == 7
    modelo.seleccionar(7)  # misma fila: no se vuelve a pedir
    assert nucleo.subs() == ["pendientes", "ver"]
    modelo.seleccionar(999)  # no esta en la lista
    assert modelo.seleccion is None and modelo.detalle_actual() is None


def test_seleccion_mientras_hay_otra_llamada_se_atiende_al_terminar():
    nucleo, ctl, app, modelo = montar(diferido=True)
    modelo.abrir()
    app.correr()
    modelo.actualizar()          # lista en curso
    modelo.seleccionar(8)        # llega la seleccion con la llamada en curso
    assert nucleo.subs() == ["pendientes"]
    app.correr()                 # termina la lista: se pide el detalle de la fila seleccionada
    assert app.pendiente is not None
    app.correr()
    assert modelo.detalle_actual().id == 8


def test_respuesta_de_detalle_obsoleta_se_ignora():
    nucleo, ctl, app, modelo = montar(diferido=True)
    modelo.abrir()
    app.correr()
    modelo.seleccionar(7)        # ver 7 en curso
    modelo.seleccionar(8)        # el usuario cambia de fila
    app.correr()                 # llega ver 7: no se acepta; se pide ver 8
    assert modelo.detalle_actual() is None
    app.correr()
    assert modelo.detalle_actual().id == 8


def test_aprobar_con_exito_recarga_la_lista():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.ordenes.clear()

    def aprobada(orden):
        nucleo.docs[7]["estado"] = "ejecutada"
        return 0, "Solicitud #7: ejecutada. ok\n", ""
    nucleo.respuestas["aprobar"] = aprobada
    assert modelo.decidir("aprobar", True) is True
    assert nucleo.subs() == ["aprobar", "pendientes"]
    assert "ejecutada" in modelo.mensaje and [f.id for f in modelo.filas] == [8]
    assert modelo.seleccion is None and modelo.detalle is None


def test_rechazar_con_motivo_recarga_y_muestra_el_mensaje():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.ordenes.clear()

    def rechazada(orden):
        nucleo.docs[7]["estado"] = "rechazada"
        return 0, "Solicitud #7 rechazada.\n", ""
    nucleo.respuestas["rechazar"] = rechazada
    assert modelo.decidir("rechazar", True, "no procede") is True
    assert nucleo.ordenes[0] == BASE + ["rechazar", "7", "--motivo=no procede", "--token-stdin"]
    assert nucleo.subs() == ["rechazar", "pendientes"]
    assert modelo.mensaje == "Solicitud #7 rechazada." and [f.id for f in modelo.filas] == [8]


@pytest.mark.parametrize("verbo", ["liberar", "terminar"])
def test_liberar_y_terminar_en_cuarentena(verbo):
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo, 8)
    nucleo.ordenes.clear()
    assert modelo.decidir(verbo, True) is True
    assert nucleo.ordenes[0] == BASE + [verbo, "8", "--token-stdin"]
    assert nucleo.subs()[1] == "pendientes"


def test_acciones_que_no_corresponden_al_tipo_no_se_ejecutan():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo, 7)   # operacion
    nucleo.ordenes.clear()
    for v in ("liberar", "terminar", "resolver", "revisar", ""):
        assert modelo.decidir(v, True) is False
    assert nucleo.ordenes == []
    cargar_y_seleccionar(modelo, 8)   # proceso
    nucleo.ordenes.clear()
    for v in ("aprobar", "rechazar"):
        assert modelo.decidir(v, True) is False
    assert nucleo.ordenes == []


@pytest.mark.parametrize("verbo,id_", [("aprobar", 7), ("rechazar", 7), ("liberar", 8), ("terminar", 8)])
@pytest.mark.parametrize("conf", [False, None, 0, 1, "si", "True", [True]])
def test_sin_confirmacion_no_se_ejecuta_nada(verbo, id_, conf):
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo, id_)
    antes = list(nucleo.ordenes)
    assert modelo.decidir(verbo, conf) is False
    assert nucleo.ordenes == antes and verbo not in nucleo.subs()


def test_sin_detalle_cargado_no_se_puede_decidir():
    nucleo, ctl, app, modelo = montar()
    modelo.abrir()
    assert modelo.decidir("aprobar", True) is False and "aprobar" not in nucleo.subs()
    assert "no disponible" in modelo.mensaje


def test_lineas_de_confirmacion_muestran_id_accion_y_comando_exactos():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo, 7)
    texto = "\n".join(modelo.lineas_confirmacion("aprobar"))
    assert "Aprobar" in texto and "#7" in texto and "/usr/sbin/usermod -aG devs juan" in texto
    cargar_y_seleccionar(modelo, 8)
    texto = "\n".join(modelo.lineas_confirmacion("terminar"))
    assert "Terminar" in texto and "#8" in texto and "/tmp/miner --pool x" in texto and "SIGKILL" in texto
    assert all(sin_control(x) for x in modelo.lineas_confirmacion("terminar"))
    assert modelo.lineas_confirmacion("resolver") == []


def test_error_del_nucleo_se_muestra_sin_cerrar_y_sin_recargar():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.ordenes.clear()
    nucleo.respuestas["aprobar"] = (1, "", "Error: la solicitud #7 ya no esta pendiente\n")
    assert modelo.decidir("aprobar", True) is True
    assert modelo.mensaje == "Error: la solicitud #7 ya no esta pendiente"
    assert modelo.activo and nucleo.subs() == ["aprobar"]
    assert ctl.estado.abierta


@pytest.mark.parametrize("codigo", [7, 8])
def test_resultado_fallido_o_incierto_se_muestra_y_recarga(codigo):
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.ordenes.clear()
    nucleo.respuestas["aprobar"] = (codigo, "", "Solicitud #7: fallida. salio con 1\n")
    modelo.decidir("aprobar", True)
    assert "fallida" in modelo.mensaje and nucleo.subs()[:2] == ["aprobar", "pendientes"]


def test_tiempo_agotado_se_muestra_y_la_sesion_sigue():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.respuestas["aprobar"] = subprocess.TimeoutExpired(["x"], 1)
    modelo.decidir("aprobar", True)
    assert "no respondio" in modelo.mensaje and ctl.estado.abierta and modelo.activo


def test_sudo_no_disponible_se_muestra_y_la_sesion_sigue():
    nucleo, ctl, app, modelo = montar()
    nucleo.respuestas["pendientes"] = (1, "", "sudo: a password is required\n")
    modelo.abrir()
    assert "sudo" in modelo.mensaje and ctl.estado.abierta and not modelo.cargada


# ------------------------------------------------------------------ SinSesion y fail-closed

@pytest.mark.parametrize("sub", ["pendientes", "ver", "aprobar", "rechazar", "liberar", "terminar"])
def test_sin_sesion_en_cualquier_accion_lleva_al_login(sub):
    nucleo, ctl, app, modelo = montar()
    acciones = {"pendientes": sol.accion_pendientes(), "ver": sol.accion_ver(7),
                "aprobar": sol.accion_decidir("aprobar", 7), "rechazar": sol.accion_decidir("rechazar", 7, "x"),
                "liberar": sol.accion_decidir("liberar", 8), "terminar": sol.accion_decidir("terminar", 8)}
    nucleo.respuestas[sub] = (1, "", SIN_SESION + "\n")
    t = ctl.ejecutar_accion(acciones[sub])
    assert t.pantalla == ct.LOGIN and not t.exito and not ctl.estado.abierta and not ctl.estado.token


def test_sin_sesion_durante_una_decision_desactiva_el_modelo():
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    nucleo.respuestas["aprobar"] = (1, "", SIN_SESION + "\n")
    modelo.decidir("aprobar", True)
    assert not modelo.activo and not ctl.estado.abierta
    n = len(nucleo.ordenes)
    assert modelo.decidir("aprobar", True) is False and modelo.actualizar() is False
    assert len(nucleo.ordenes) == n  # tras volver al login ya no se llama a nada


def test_excepcion_inesperada_descarta_el_token_y_no_filtra_texto():
    nucleo, ctl, app, modelo = montar()
    nucleo.respuestas["pendientes"] = RuntimeError(f"fallo con {TOKEN} y {CLAVE}")
    modelo.abrir()
    assert not modelo.activo and not ctl.estado.abierta
    assert TOKEN not in modelo.mensaje and CLAVE not in modelo.mensaje


def test_ejecutor_que_lanza_oserror_no_cierra_la_sesion():
    nucleo, ctl, app, modelo = montar()
    nucleo.respuestas["pendientes"] = OSError("sin sudo")
    modelo.abrir()
    assert ctl.estado.abierta and modelo.activo and "sudo" in modelo.mensaje


def test_la_llamada_rechazada_por_la_aplicacion_no_lanza():
    nucleo, ctl, app, modelo = montar(diferido=True)
    modelo.abrir()                    # deja una llamada pendiente en la app
    otro = sol.ModeloSolicitudes(app.ejecutar_accion)
    assert otro.abrir() is False and "otra operacion" in otro.mensaje and not otro.ocupado
    app.correr()


# ------------------------------------------------------------------ secretos

def test_ningun_secreto_en_ordenes_mensajes_ni_repr():
    nucleo, ctl, app, modelo = montar()
    nucleo.respuestas["rechazar"] = (1, "", f"Error: algo con {TOKEN} y mas\n")
    nucleo.respuestas["aprobar"] = (7, "", f"Solicitud #7: fallida. {TOKEN}\n")
    cargar_y_seleccionar(modelo)
    modelo.decidir("rechazar", True, "motivo")
    assert TOKEN not in modelo.mensaje
    modelo.decidir("aprobar", True)
    assert TOKEN not in modelo.mensaje
    for obj in (modelo, ctl, ctl.cliente, ctl.estado, modelo.filas, modelo.detalle):
        assert TOKEN not in repr(obj) and TOKEN not in str(obj) and CLAVE not in repr(obj)
    for orden in nucleo.ordenes:
        assert TOKEN not in " ".join(orden) and CLAVE not in " ".join(orden)
    assert all(e.startswith(TOKEN + "\n") for e in nucleo.entradas)


def test_errores_de_ejecutar_json_no_filtran_el_token():
    nucleo, ctl, app, modelo = montar()
    nucleo.respuestas["pendientes"] = (1, "", f"Error: boom {TOKEN}\n")
    modelo.abrir()
    assert TOKEN not in modelo.mensaje and "boom" in modelo.mensaje


def test_la_salida_de_pytest_no_lleva_secretos(capsys):
    nucleo, ctl, app, modelo = montar()
    cargar_y_seleccionar(modelo)
    modelo.decidir("aprobar", True)
    salida = capsys.readouterr()
    assert TOKEN not in salida.out + salida.err and CLAVE not in salida.out + salida.err


# ------------------------------------------------------------------ importacion y humo con Tk

def test_importar_la_pestana_no_carga_tkinter():
    codigo = ("import sys; import bastionlx.gui.solicitudes, bastionlx.gui.vistas.solicitudes, "
              "bastionlx.gui.vistas.principal; sys.exit(1 if 'tkinter' in sys.modules else 0)")
    r = subprocess.run([sys.executable, "-c", codigo], env={"PYTHONPATH": str(SRC), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


_HAY_TK = importlib.util.find_spec("tkinter") is not None
_HAY_PANTALLA = bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not (_HAY_TK and _HAY_PANTALLA), reason="requiere tkinter y una pantalla (DISPLAY)")
def test_humo_vista_solicitudes():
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
        assert vista.solicitudes is not None and nucleo.subs()[:1] == ["pendientes"]
        textos = [str(w.cget("text")) for w in vista.pestanas["Solicitudes"].winfo_children()
                  if w.winfo_class() == "TLabel"]
        assert not any("Pendiente (bloque 5.3)" in t for t in textos)
        m = vista.solicitudes.modelo
        assert [f.id for f in m.filas] == [7, 8]
        vista.solicitudes._tabla.selection_set("7")
        root.update()
        assert m.detalle_actual() is not None
        n = len(nucleo.ordenes)
        vista.solicitudes._pedir("aprobar")  # abre el dialogo; Cancelar no ejecuta nada
        root.update()
        assert vista.solicitudes._dialogo is not None
        vista.solicitudes._dialogo.cancelar()
        root.update()
        assert len(nucleo.ordenes) == n and "aprobar" not in nucleo.subs()
    finally:
        root.destroy()
