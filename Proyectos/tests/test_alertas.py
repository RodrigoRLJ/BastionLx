import json
import logging
import sqlite3

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.alertas.base import seleccionar
from bastionlx.alertas.syslog import NotificadorSyslog
from bastionlx.baseline import store


class Captura(logging.Handler):
    def __init__(self):
        super().__init__()
        self.registros = []

    def emit(self, record):
        self.registros.append(record)


def _h(sev, huella="abc"):
    return {"severidad": sev, "regla": "R", "detalle": "d", "huella": huella}


def test_critico_repetido_se_notifica():
    assert seleccionar([_h("critico")], {"abc"}) == [_h("critico")]


def test_sospechoso_nuevo_si_y_repetido_no():
    assert seleccionar([_h("sospechoso")], set()) == [_h("sospechoso")]
    assert seleccionar([_h("sospechoso")], {"abc"}) == []


def test_normal_nunca():
    assert seleccionar([_h("normal")], set()) == []


def test_store_alertas_vistas(tmp_path):
    con = store.abrir(str(tmp_path / "t.db"))
    assert store.huellas_vistas(con) == set()
    store.registrar_vistas(con, ["a", "b"])
    store.registrar_vistas(con, ["a"])
    assert store.huellas_vistas(con) == {"a", "b"}
    primera, ultima = con.execute("SELECT primera_vez, ultima_vez FROM alertas_vistas WHERE huella='a'").fetchone()
    assert primera <= ultima


def test_store_migra_base_antigua(tmp_path):
    ruta = str(tmp_path / "v.db")
    con = sqlite3.connect(ruta)
    con.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, tipo TEXT, creado TEXT, datos TEXT)")
    con.commit()
    con.close()
    assert store.huellas_vistas(store.abrir(ruta)) == set()


def test_syslog_prioridades_y_formato():
    cap = Captura()
    n = NotificadorSyslog(handler=cap)
    n.enviar(_h("critico", "h1"))
    n.enviar({**_h("sospechoso", "h2"), "detalle": "a\nb"})
    assert [r.levelno for r in cap.registros] == [logging.CRITICAL, logging.WARNING]
    assert cap.registros[1].getMessage() == "severidad=sospechoso regla=R huella=h2 detalle=a b"


def _log(tmp_path, n=3, anclas=None):
    ruta = str(tmp_path / "audit.log")
    log = auditlog.LogAuditoria(ruta, ancla=anclas.append if anclas is not None else None)
    for i in range(n):
        log.registrar(_h("critico", f"h{i}"))
    return ruta


def test_cadena_valida(tmp_path):
    ruta = _log(tmp_path)
    assert auditlog.verificar(ruta) == (True, None, None)
    primera = json.loads(open(ruta).readline())
    assert primera["hash_previo"] == "0" * 64
    assert set(primera) == {"marca", "hallazgo", "hash_previo", "hash"}


def test_log_vacio(tmp_path):
    ruta = tmp_path / "v.log"
    ruta.write_text("")
    assert auditlog.verificar(str(ruta)) == (True, None, None)


def test_linea_modificada(tmp_path):
    ruta = _log(tmp_path)
    lineas = open(ruta).read().splitlines()
    e = json.loads(lineas[1])
    e["hallazgo"]["detalle"] = "manipulado"
    lineas[1] = json.dumps(e)
    open(ruta, "w").write("\n".join(lineas) + "\n")
    assert auditlog.verificar(ruta) == (False, 2, "hash incorrecto")


def test_linea_borrada(tmp_path):
    ruta = _log(tmp_path)
    lineas = open(ruta).read().splitlines()
    open(ruta, "w").write("\n".join([lineas[0], lineas[2]]) + "\n")
    assert auditlog.verificar(ruta) == (False, 2, "hash_previo incorrecto")


def test_linea_insertada(tmp_path):
    ruta = _log(tmp_path)
    lineas = open(ruta).read().splitlines()
    falsa = json.loads(lineas[0])
    falsa["hallazgo"]["huella"] = "falsa"
    open(ruta, "w").write("\n".join([lineas[0], json.dumps(falsa), lineas[1], lineas[2]]) + "\n")
    assert auditlog.verificar(ruta)[:2] == (False, 2)


def test_json_invalido(tmp_path):
    ruta = _log(tmp_path, 1)
    open(ruta, "a").write("basura\n")
    assert auditlog.verificar(ruta) == (False, 2, "JSON invalido")


def test_ancla_se_emite_tras_cada_escritura(tmp_path):
    anclas = []
    ruta = _log(tmp_path, 2, anclas)
    assert anclas == [json.loads(l)["hash"] for l in open(ruta)]


def test_ancla_por_syslog(tmp_path):
    cap = Captura()
    n = NotificadorSyslog(handler=cap)
    log = auditlog.LogAuditoria(str(tmp_path / "a.log"), ancla=n.anclar)
    h = log.registrar(_h("critico"))
    assert cap.registros[0].getMessage() == f"auditoria ancla hash={h}"


def test_reanuda_cadena_en_nueva_instancia(tmp_path):
    ruta = _log(tmp_path, 2)
    auditlog.LogAuditoria(ruta).registrar(_h("critico"))
    assert auditlog.verificar(ruta)[0]


def test_cli_verificar_auditoria(tmp_path, monkeypatch, capsys):
    ruta = _log(tmp_path)
    monkeypatch.setattr(rutas, "LOG", ruta)
    assert cli.main(["verificar-auditoria"]) == 0
    lineas = open(ruta).read().splitlines()
    open(ruta, "w").write(lineas[0] + "\n" + lineas[2] + "\n")
    assert cli.main(["verificar-auditoria"]) == 5
    assert "linea 2" in capsys.readouterr().err
