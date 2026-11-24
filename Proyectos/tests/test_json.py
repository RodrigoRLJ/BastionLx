"""Fase 5, bloque 5.1: opcion --json de los comandos de lectura (pendientes, ver, sesion, show,
verificar-auditoria, scan) y el helper de salida. Todo con tmp_path, reloj inyectado, Entrada falsa y entorno de
roles simulado; sin --json la salida es la de siempre (se compara con el texto literal)."""
import copy
import json
from collections import Counter

import pytest

from bastionlx import cli, rutas, salida
from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado import buzon
from bastionlx.bastionado.buzon import Resultado
from bastionlx.bastionado.solicitudes import Solicitudes
from test_auth_cmd import PW, SECRETO, Sistema, env_sudo
from test_cli import ESTADO
from test_ejecutor import ARGV, _entorno

RAIZ_DOC = "docs/formato-json.md"


@pytest.fixture
def s(tmp_path, monkeypatch, capsys):
    """Puerta permisiva (conftest): los comandos de lectura se ejecutan sin sesion; el entorno de roles, el reloj y
    la Entrada son los de Sistema."""
    monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: _entorno())
    return Sistema(tmp_path, monkeypatch, capsys)


@pytest.fixture
def sr(tmp_path, monkeypatch, capsys, autenticador_real):
    """Con la puerta real de sesion (para `sesion`)."""
    return Sistema(tmp_path, monkeypatch, capsys)


def documento(r):
    """stdout es UN documento JSON en UNA linea terminada en salto de linea."""
    assert r.out.endswith("\n") and r.out.count("\n") == 1, repr(r.out)
    assert r.out.isascii()
    return json.loads(r.out)


def nueva_solicitud(nombre="juan", argv=ARGV):
    return Solicitudes(rutas.DB).crear("operacion", 1000, nombre, "sospechoso", argv=list(argv))


def nueva_proceso():
    return Solicitudes(rutas.DB).crear(
        "proceso", 1000, "juan", "critico",
        efecto={"proceso": {"pid": 4321, "nombre": "miner", "exe": "/tmp/miner", "usuario": "juan",
                            "regla": "PROC-EXE-TMP", "cmdline": "/tmp/miner --x"}})


# ---------------------------------------------------------------- el helper

def test_emitir_json_una_linea_ascii_y_orden_de_campos(capsys):
    salida.emitir_json({"z": 1, "a": chr(0xF1) + "\n\x1b[0m", "m": [1, None, True]})
    out = capsys.readouterr().out
    assert out == '{"z":1,"a":"\\u00f1\\n\\u001b[0m","m":[1,null,true]}\n'  # sin ordenar claves, ASCII, una linea


@pytest.mark.parametrize("clave", sorted(salida.CLAVES_PROHIBIDAS))
def test_emitir_json_rechaza_claves_de_secretos(capsys, clave):
    with pytest.raises(ValueError):
        salida.emitir_json({"ok": 1, "anidado": [{clave: "x"}]})
    assert capsys.readouterr().out == ""  # no sale nada


def test_el_secreto_nuevo_solo_cabe_bajo_su_clave_propia(capsys):
    salida.emitir_json({"estado": "secreto", "secreto_agrupado": "ABCD EFGH"})
    assert "secreto_agrupado" in capsys.readouterr().out


COMANDOS_JSON = ("pendientes", "ver", "sesion", "show", "verificar-auditoria", "scan", "auditoria")


@pytest.mark.parametrize("cmd", COMANDOS_JSON)
def test_el_parser_acepta_json_en_los_comandos_de_lectura(cmd):
    assert "--json" in cli._subcomandos(cli._crear_parser())[cmd]._option_string_actions


def test_los_comandos_de_accion_no_tienen_json():
    subs = cli._subcomandos(cli._crear_parser())
    for cmd in ("aprobar", "rechazar", "resolver", "init-baseline", "login", "logout", "cambiar-clave"):
        assert "--json" not in subs[cmd]._option_string_actions


# ---------------------------------------------------------------- pendientes

@pytest.fixture
def pasada(monkeypatch):
    """buzon.pasada simulada: el buzon real no se toca."""
    def preparar(pendientes):
        res = Resultado(ingeridas=[1, 2], descartes=Counter({"no ingerible": 1, "duplicada": 2}),
                        pendientes=pendientes, avisos=["aviso de prueba"])
        monkeypatch.setattr(cli.buzon, "contexto_real", lambda grupo, log: None)
        monkeypatch.setattr(cli.buzon, "pasada", lambda ctx: res)
        return res
    return preparar


def test_pendientes_sin_json_es_el_texto_de_siempre(s, pasada):
    i = nueva_solicitud()
    res = pasada(Solicitudes(rutas.DB).listar("pendiente"))
    r = s.run("pendientes")
    assert r.codigo == 0 and r.err == "Aviso: aviso de prueba\n"
    assert r.out == buzon.formatear(res) + "\n"
    assert r.out.startswith("Ingeridas: 2\nDescartadas: 3\n  - duplicada: 2\n  - no ingerible: 1\n\n"
                            f"#{i}  juan  [sospechoso]  ")


def test_pendientes_json(s, pasada):
    i, p = nueva_solicitud(), nueva_proceso()
    pasada(Solicitudes(rutas.DB).listar("pendiente"))
    r = s.run("pendientes", "--json")
    assert r.codigo == 0 and r.err == "Aviso: aviso de prueba\n"  # los avisos siguen en stderr
    d = documento(r)
    assert list(d) == ["ingeridas", "descartadas", "motivos_descarte", "pendientes"]
    assert d["ingeridas"] == 2 and d["descartadas"] == 3
    assert d["motivos_descarte"] == {"duplicada": 2, "no ingerible": 1}
    op, pr = d["pendientes"]
    claves = ["id", "tipo", "solicitante", "uid", "severidad", "estado", "creada", "operacion", "objetivo", "grupos",
              "argv", "hash_argv", "proceso", "hash_proceso", "resultado"]
    assert list(op) == claves and list(pr) == claves
    assert (op["id"], op["tipo"], op["solicitante"], op["uid"]) == (i, "operacion", "juan", 1000)
    assert op["severidad"] == "sospechoso" and op["estado"] == "pendiente" and isinstance(op["creada"], str)
    assert op["operacion"] == "cambio_grupos"
    assert op["objetivo"] == "juan" and op["grupos"] == ["devs"] and op["argv"] == list(ARGV)
    assert isinstance(op["hash_argv"], str) and op["proceso"] is None and op["hash_proceso"] is None
    assert op["resultado"] is None
    assert (pr["id"], pr["tipo"], pr["severidad"]) == (p, "proceso", "critico")
    assert pr["argv"] is None and pr["operacion"] is None and pr["grupos"] == []
    assert pr["proceso"] == {"pid": 4321, "nombre": "miner", "exe": "/tmp/miner", "usuario": "juan",
                             "regla": "PROC-EXE-TMP", "cmdline": "/tmp/miner --x"}
    assert len(pr["hash_proceso"]) == 64
    assert "Ingeridas" not in r.out  # nada de texto para personas en stdout


def test_pendientes_json_vacio(s, pasada):
    pasada([])
    d = documento(s.run("pendientes", "--json"))
    assert d["pendientes"] == []


def test_pendientes_error_de_buzon_stdout_vacio_y_mismo_codigo(s, monkeypatch):
    def falla(ctx):
        raise buzon.ErrorBuzon("buzon no valido")

    monkeypatch.setattr(cli.buzon, "contexto_real", lambda grupo, log: None)
    monkeypatch.setattr(cli.buzon, "pasada", falla)
    a, b = s.run("pendientes"), s.run("pendientes", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == "" and a.err == b.err == "Error: buzon no valido\n"


# ---------------------------------------------------------------- ver

def test_ver_sin_json_es_el_texto_de_siempre(s):
    i = nueva_solicitud()
    sol = Solicitudes(rutas.DB).obtener(i)
    r = s.run("ver", str(i))
    assert r.codigo == 0 and r.err == ""
    assert r.out == "\n".join([
        f"id:          {i}", "tipo:        operacion", "solicitante: juan (uid 1000)", "severidad:   sospechoso",
        "estado:      pendiente", f"creada:      {sol['creada']}", "operacion:   cambio_grupos", "objetivo:    juan",
        "grupos:      devs", f"argv:        {buzon.argv_completo(ARGV)}", f"hash_argv:   {sol['hash_argv']}"]) + "\n"


def test_ver_json_operacion(s):
    i = nueva_solicitud()
    sol = Solicitudes(rutas.DB).obtener(i)
    r = s.run("ver", str(i), "--json")
    assert r.codigo == 0 and r.err == ""
    d = documento(r)
    assert d["id"] == i and d["tipo"] == "operacion" and d["solicitante"] == "juan" and d["uid"] == 1000
    assert d["creada"] == sol["creada"] and d["hash_argv"] == sol["hash_argv"] and d["argv"] == list(ARGV)
    assert d["operacion"] == "cambio_grupos" and d["objetivo"] == "juan" and d["grupos"] == ["devs"]
    assert d["resultado"] is None and d["proceso"] is None


def test_ver_json_con_resultado(s):
    i = nueva_solicitud()
    sol = Solicitudes(rutas.DB)
    assert sol.transicionar(i, "pendiente", "rechazada", por="admin1", resultado="no hace falta")
    d = documento(s.run("ver", str(i), "--json"))
    assert d["estado"] == "rechazada" and d["resultado"] == "no hace falta"


def test_ver_json_proceso(s):
    p = nueva_proceso()
    d = documento(s.run("ver", str(p), "--json"))
    assert d["tipo"] == "proceso" and d["proceso"]["pid"] == 4321 and d["proceso"]["exe"] == "/tmp/miner"
    assert len(d["hash_proceso"]) == 64 and d["hash_argv"] is None
    texto = s.run("ver", str(p))
    assert texto.out.startswith(f"id:          {p}\ntipo:        proceso\n") and texto.out.count("\n") == 14


def test_ver_inexistente_stdout_vacio_y_mismo_codigo(s):
    a, b = s.run("ver", "99"), s.run("ver", "99", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == ""
    assert a.err == b.err == "Error: no existe la solicitud #99\n"


# ---------------------------------------------------------------- sesion

def test_sesion_texto_y_json(sr):
    sr.crear()
    assert sr.login().codigo == 0
    sr.avanzar(30)
    t = sr.run("sesion")
    assert t.codigo == 0 and t.err == "" and t.out == (
        "usuario: admin1\nmodo: terminal /dev/null\nrestringida: no\n"
        "caduca por inactividad en: 15m 00s\ncaduca por maximo absoluto en: 3h 59m 30s\n")
    r = sr.run("sesion", "--json")
    assert r.codigo == 0 and r.err == ""
    assert documento(r) == {"usuario": "admin1", "modo": "terminal", "terminal": "/dev/null", "restringida": False,
                            "segundos_inactividad_restantes": 900, "segundos_maximo_restantes": 14370}
    assert list(json.loads(r.out)) == ["usuario", "modo", "terminal", "restringida",
                                        "segundos_inactividad_restantes", "segundos_maximo_restantes"]


def test_sesion_json_por_token_y_restringida(sr):
    sr.crear(debe_cambiar=True)
    token = sr.login_token().out.strip()
    for _ in range(17):  # se renueva la inactividad hasta acercarse al maximo absoluto (4 h)
        sr.avanzar(800)
        assert sr.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None)).codigo == 0
    sr.avanzar(700)
    r = sr.run("sesion", "--json", "--token-stdin", lineas=[token], env=env_sudo(None))
    d = documento(r)
    assert d["modo"] == "token" and d["terminal"] is None and d["restringida"] is True
    assert d["segundos_maximo_restantes"] == 14400 - 17 * 800 - 700 == 100
    assert d["segundos_inactividad_restantes"] == 100  # manda el maximo absoluto
    assert token not in r.out + r.err and "token" not in d


def test_sesion_sin_sesion_stdout_vacio_y_mismo_codigo(sr):
    sr.crear()
    a, b = sr.run("sesion"), sr.run("sesion", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == "" and a.err == b.err == "Error: no hay sesion: haz login\n"


# ---------------------------------------------------------------- show

def guardar_baseline(estado=ESTADO):
    con = store.abrir(rutas.DB)
    store.guardar_snapshot(con, "baseline", estado)
    con.close()


def test_show_baseline_texto_y_json(s):
    guardar_baseline()
    t = s.run("show", "baseline")
    assert t.out == "Usuarios: 1\nGrupos: 1\nReglas sudoers: 0\nProcesos: 0\nPermisos /etc/shadow: 0640\n"
    r = s.run("show", "baseline", "--json")
    assert r.codigo == 0 and r.err == ""
    d = documento(r)
    assert list(d) == ["que", "usuarios", "grupos", "reglas_sudoers", "procesos", "permisos_shadow", "tope_lista",
                       "truncado", "lista_usuarios", "lista_grupos", "lista_reglas_sudoers", "lista_procesos"]
    assert (d["que"], d["usuarios"], d["grupos"], d["reglas_sudoers"], d["procesos"]) == ("baseline", 1, 1, 0, 0)
    assert d["permisos_shadow"] == "0640" and d["truncado"] is False and d["tope_lista"] == cli.TOPE_SHOW_JSON
    assert d["lista_usuarios"] == [{"nombre": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash"}]
    assert d["lista_grupos"] == [{"nombre": "root", "gid": 0, "miembros": []}]


def test_show_baseline_json_tiene_tope_de_tamano(s):
    estado = copy.deepcopy(ESTADO)
    estado["usuarios"]["usuarios"] = [{"nombre": f"u{i}", "uid": i, "gid": i, "gecos": "g", "home": "/h", "shell": "/s"}
                                      for i in range(cli.TOPE_SHOW_JSON + 100)]
    estado["sudoers"]["reglas"] = [{"fichero": "/etc/sudoers", "regla": "x" * 5000, "directiva": False,
                                    "nopasswd": False, "all": False}]
    estado["procesos"]["procesos"] = [{"pid": 1, "nombre": "init", "usuario": "root", "exe": "/sbin/init",
                                       "cmdline": ["init", "--secreto=NOMOSTRAR"], "create_time": 1.0}]
    guardar_baseline(estado)
    r = s.run("show", "baseline", "--json")
    d = documento(r)
    assert d["usuarios"] == cli.TOPE_SHOW_JSON + 100  # el total es el real
    assert len(d["lista_usuarios"]) == cli.TOPE_SHOW_JSON and d["truncado"] is True
    assert len(d["lista_reglas_sudoers"][0]["regla"]) == cli.MAX_TEXTO_SHOW_JSON
    assert "gecos" not in r.out and "cmdline" not in r.out and "NOMOSTRAR" not in r.out  # sin datos innecesarios
    assert len(r.out) < 200_000  # el tope mantiene el documento en un tamano razonable


def test_show_hallazgos_texto_y_json(s):
    con = store.abrir(rutas.DB)
    sid = store.guardar_snapshot(con, "scan", ESTADO)
    store.guardar_hallazgos(con, sid, [{"severidad": "critico", "regla": "R1", "detalle": "uno", "huella": "h1"},
                                       {"severidad": "normal", "regla": "R2", "detalle": "dos\nlineas", "huella": "h2"}])
    con.close()
    d = documento(s.run("show", "--json"))
    assert d == {"que": "hallazgos", "hallazgos": [
        {"id": 2, "severidad": "normal", "regla": "R2", "detalle": "dos\nlineas", "huella": "h2"},
        {"id": 1, "severidad": "critico", "regla": "R1", "detalle": "uno", "huella": "h1"}]}
    d = documento(s.run("show", "hallazgos", "--limite", "1", "--json"))
    assert len(d["hallazgos"]) == 1 and d["hallazgos"][0]["id"] == 2


def test_show_sin_hallazgos_json_lista_vacia_y_texto_igual(s):
    assert s.run("show").out == "Sin hallazgos registrados.\n"
    assert documento(s.run("show", "--json")) == {"que": "hallazgos", "hallazgos": []}


def test_show_baseline_sin_baseline_error_igual(s):
    a, b = s.run("show", "baseline"), s.run("show", "baseline", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == ""
    assert a.err == b.err == "No hay baseline: ejecuta 'init-baseline' primero.\n"


# ---------------------------------------------------------------- verificar-auditoria

def log_con_entradas(n=3):
    log = auditlog.LogAuditoria(rutas.LOG)
    for i in range(n):
        log.registrar({"severidad": "normal", "regla": "PRUEBA", "huella": f"h{i}", "detalle": f"d{i}"})


def test_verificar_auditoria_integra(s):
    log_con_entradas()
    t, r = s.run("verificar-auditoria"), s.run("verificar-auditoria", "--json")
    assert t.codigo == 0 and t.out == "Cadena de auditoria integra.\n" and t.err == ""
    assert r.codigo == 0 and r.err == ""
    d = documento(r)
    assert d == {"integra": True, "linea": None, "motivo": None, "codigo_salida": 0}


def test_verificar_auditoria_rota(s):
    log_con_entradas()
    ruta = rutas.LOG
    lineas = open(ruta).read().splitlines()
    lineas[1] = lineas[1].replace('"detalle": "d1"', '"detalle": "dX"')
    open(ruta, "w").write("\n".join(lineas) + "\n")
    t, r = s.run("verificar-auditoria"), s.run("verificar-auditoria", "--json")
    assert t.codigo == r.codigo == 5 and t.out == "" and t.err == r.err
    assert t.err == "Cadena de auditoria rota en la linea 2: hash incorrecto\n"
    assert documento(r) == {"integra": False, "linea": 2, "motivo": "hash incorrecto", "codigo_salida": 5}


def test_verificar_auditoria_sin_log_error_igual(s):
    a, b = s.run("verificar-auditoria"), s.run("verificar-auditoria", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == "" and a.err == b.err
    assert a.err.startswith("No existe el log de auditoria")


# ---------------------------------------------------------------- scan

def fijar_estado(monkeypatch, estado):
    monkeypatch.setattr(cli, "_recolectar", lambda: copy.deepcopy(estado))


def estado_con_intruso():
    e = copy.deepcopy(ESTADO)
    e["usuarios"]["usuarios"].append({"nombre": "mallory", "uid": 0, "gid": 0, "gecos": "", "home": "/", "shell": "/bin/sh"})
    return e


def test_scan_sin_desviaciones(s, monkeypatch):
    fijar_estado(monkeypatch, ESTADO)
    assert s.run("init-baseline").codigo == 0
    t, r = s.run("scan"), s.run("scan", "--json")
    assert t.codigo == r.codigo == 0 and t.out == "Sin desviaciones.\n"
    d = documento(r)
    assert list(d) == ["hallazgos", "errores", "reconciliada", "cuarentena", "auditado", "codigo_salida"]
    assert d == {"hallazgos": [], "errores": [], "reconciliada": None, "cuarentena": None, "auditado": True,
                 "codigo_salida": 0}


def test_scan_json_con_hallazgos_conserva_el_codigo_de_salida(s, monkeypatch):
    fijar_estado(monkeypatch, ESTADO)
    s.run("init-baseline")
    fijar_estado(monkeypatch, estado_con_intruso())
    t, r = s.run("scan"), s.run("scan", "--json")
    assert t.codigo == r.codigo == cli.SALIDA_CRITICO
    assert t.out.startswith("[critico] ") and "mallory" in t.out
    d = documento(r)
    assert d["codigo_salida"] == r.codigo == 3 and d["auditado"] is True
    h = d["hallazgos"][0]
    assert list(h) == ["regla", "severidad", "detalle", "huella", "autorizado"]
    assert h["severidad"] == "critico" and "mallory" in h["detalle"] and len(h["huella"]) == 16
    assert h["autorizado"] is None and isinstance(h["regla"], str)
    assert "[critico]" not in r.out and "Sin desviaciones" not in r.out


def test_scan_json_con_error_de_lectura_da_codigo_4_y_errores(s, monkeypatch):
    fijar_estado(monkeypatch, ESTADO)
    s.run("init-baseline")
    e = copy.deepcopy(ESTADO)
    e["procesos"]["errores"] = ["procesos: sin acceso"]
    fijar_estado(monkeypatch, e)
    t, r = s.run("scan"), s.run("scan", "--json")
    assert t.codigo == r.codigo == cli.SALIDA_INCOMPLETA
    assert t.out == "Verificacion incompleta: procesos: sin acceso\n"
    assert r.err == t.err == "Aviso: procesos: sin acceso\n"
    d = documento(r)
    assert d["errores"] == ["procesos: sin acceso"] and d["codigo_salida"] == 4


def test_scan_json_auditoria_fallida_codigo_6(s, monkeypatch, tmp_path):
    fijar_estado(monkeypatch, ESTADO)
    s.run("init-baseline")
    e = copy.deepcopy(ESTADO)  # un proceso en /tmp: sospechoso (sin critico, que tiene prioridad sobre el 6)
    e["procesos"]["procesos"] = [{"pid": 99, "ppid": 1, "nombre": "x", "usuario": "juan", "exe": "/tmp/x",
                                  "cmdline": ["/tmp/x"], "exe_en_tmp": True, "exe_borrado": False, "create_time": 1.0}]
    fijar_estado(monkeypatch, e)
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "no-existe" / "a.log"))
    r = s.run("scan", "--json")
    d = documento(r)
    assert [h["severidad"] for h in d["hallazgos"]] == ["sospechoso"], d["hallazgos"]
    assert r.codigo == d["codigo_salida"] and d["auditado"] is False and d["codigo_salida"] == 6


def test_scan_json_sin_baseline_stdout_vacio(s, monkeypatch):
    fijar_estado(monkeypatch, ESTADO)
    a, b = s.run("scan"), s.run("scan", "--json")
    assert a.codigo == b.codigo == 1 and a.out == b.out == ""
    assert a.err == b.err == "No hay baseline: ejecuta 'init-baseline' primero.\n"


def test_scan_json_cuarentena_y_reconciliacion_no_ensucian_stdout(s, monkeypatch):
    fijar_estado(monkeypatch, ESTADO)
    s.run("init-baseline")
    monkeypatch.setattr(cli.config, "cargar", lambda: cli.config.Config(cuarentena_activa=True))
    monkeypatch.setattr(cli, "_contener", lambda cfg, procesos, imprimir=True: {
        "suspendido": 2, "fallido": 1, "sin-auditar": 0, "tope": 3})
    r = s.run("scan", "--json")
    d = documento(r)
    assert d["cuarentena"] == {"suspendidos": 2, "fallidos": 1, "sin_auditar": 0, "sobre_el_tope": 3}


# ---------------------------------------------------------------- transversal

def test_campos_con_control_y_saltos_de_linea_salen_escapados(s):
    raro = "ju\nan\x1b[31m\x07" + chr(0xF1)
    i = nueva_solicitud(nombre=raro)
    r = s.run("ver", str(i), "--json")
    d = documento(r)  # una sola linea, ASCII
    assert d["solicitante"] == raro  # el valor es el original; solo el texto esta escapado
    assert "\\n" in r.out and "\\u001b" in r.out and "\x1b" not in r.out and "\x07" not in r.out


def test_ningun_secreto_ni_hash_ni_token_en_las_salidas_json(sr, monkeypatch):
    sr.crear()
    token = sr.login_token().out.strip()
    hash_clave = sr.cred().clave
    nueva_solicitud()
    guardar_baseline()
    log_con_entradas()
    monkeypatch.setattr(cli.buzon, "contexto_real", lambda grupo, log: None)
    monkeypatch.setattr(cli.buzon, "pasada", lambda ctx: Resultado(pendientes=Solicitudes(rutas.DB).listar("pendiente")))
    fijar_estado(monkeypatch, ESTADO)
    sr.run("init-baseline", "--token-stdin", lineas=[token], env=env_sudo(None))
    salidas = []
    for argv in (["pendientes", "--json"], ["ver", "1", "--json"], ["sesion", "--json"], ["show", "--json"],
                 ["show", "baseline", "--json"], ["verificar-auditoria", "--json"], ["scan", "--json"]):
        r = sr.run(*argv, "--token-stdin", lineas=[token], env=env_sudo(None))
        assert r.codigo == 0, (argv, r.err)
        salidas.append(r.out + r.err)
    for texto in salidas:
        for prohibido in (token, hash_clave, PW, SECRETO, "scrypt$"):
            assert prohibido not in texto


def test_la_documentacion_existe_y_cubre_cada_comando():
    from pathlib import Path
    texto = (Path(__file__).resolve().parent.parent / RAIZ_DOC).read_text()
    assert texto.isascii()
    for cmd in COMANDOS_JSON + ("cambiar-clave", "totp-reiniciar"):
        assert f"`{cmd}" in texto, cmd
