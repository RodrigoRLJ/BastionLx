import copy
import json
import logging

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.alertas.email import ErrorNotificador
from bastionlx.alertas.syslog import NotificadorSyslog
from bastionlx.baseline import store
from test_cli import ESTADO, _fijar_estado, _usuario


class Falso:
    def __init__(self, fallo=None):
        self.lotes, self._fallo = [], fallo

    def enviar_lote(self, hallazgos):
        if self._fallo:
            raise self._fallo
        self.lotes.append(hallazgos)


class Captura(logging.Handler):
    def __init__(self):
        super().__init__()
        self.mensajes = []

    def emit(self, record):
        self.mensajes.append(record.getMessage())


def _sospechoso():
    """Hallazgo sospechoso que no pasa por el catalogo: un proceso (un usuario nuevo sin solicitud es critico)."""
    return {"pid": 4242, "nombre": "x", "usuario": "ana", "exe": "/tmp/x", "cmdline": ["/tmp/x"],
            "exe_en_tmp": True, "exe_borrado": False}


def _entorno(tmp_path, monkeypatch, notificadores, usuarios, procesos=()):
    """Baseline limpia y estado actual con `usuarios` y `procesos` nuevos; devuelve (args base, log, db)."""
    db, log = rutas.DB, rutas.LOG
    cfg = tmp_path / "c.toml"
    cfg.write_text("[alertas]\nemail = true\n")
    monkeypatch.setattr(rutas, "CONFIG", str(cfg))
    base = []
    _fijar_estado(monkeypatch, ESTADO)
    assert cli.main(base + ["init-baseline"]) == 0
    nuevo = copy.deepcopy(ESTADO)
    nuevo["usuarios"]["usuarios"] += usuarios
    nuevo["procesos"]["procesos"] += list(procesos)
    _fijar_estado(monkeypatch, nuevo)
    if notificadores is not None:  # None = notificadores reales segun la configuracion
        monkeypatch.setattr(cli, "_crear_notificadores", lambda cfg, syslog: notificadores)
    return base, log, db


def _entradas(log):
    return [json.loads(l)["hallazgo"] for l in open(log)] if _existe(log) else []


def _existe(ruta):
    try:
        open(ruta).close()
        return True
    except FileNotFoundError:
        return False


def test_critico_repetido_notifica_y_audita_cada_vez(tmp_path, monkeypatch):
    fake = Falso()
    base, log, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("toor", 0)])
    assert cli.main(base + ["scan"]) == 3
    assert cli.main(base + ["scan"]) == 3
    assert len(fake.lotes) == 2
    assert [h["regla"] for h in _entradas(log)].count("USR-UID0-NUEVO") == 2
    assert auditlog.verificar(log)[0]


def test_sospechoso_repetido_no_vuelve_a_notificar(tmp_path, monkeypatch):
    fake = Falso()
    base, log, db = _entorno(tmp_path, monkeypatch, [("fake", fake)], [], [_sospechoso()])
    assert cli.main(base + ["scan"]) == 2
    assert cli.main(base + ["scan"]) == 2
    assert len(fake.lotes) == 1 and len(_entradas(log)) == 1
    assert len(store.huellas_vistas(store.abrir(db))) == 1


def test_un_correo_por_scan_agrupando_hallazgos(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("toor", 0)], [_sospechoso()])
    cli.main(base + ["scan"])
    assert len(fake.lotes) == 1
    # toor: USR-UID0-NUEVO, USR-GID-PRIV y OP-SIN-APROBAR (sin solicitud); y el proceso
    assert [h["severidad"] for h in fake.lotes[0]] == ["critico", "critico", "critico", "sospechoso"]


def test_fallo_de_email_no_impide_log_ni_otros_notificadores(tmp_path, monkeypatch, capsys):
    ok = Falso()
    roto = Falso(ErrorNotificador("envio de correo fallido: SMTPException"))
    base, log, db = _entorno(tmp_path, monkeypatch, [("email", roto), ("syslog", ok)], [], [_sospechoso()])
    assert cli.main(base + ["scan"]) == 2  # salida igual que en la Fase 1
    assert len(ok.lotes) == 1 and len(_entradas(log)) == 1
    assert "notificador email fallo: envio de correo fallido" in capsys.readouterr().err
    assert len(store.huellas_vistas(store.abrir(db))) == 1  # otro notificador si entrego


def test_si_todo_falla_no_se_marcan_vistas_pero_se_audita(tmp_path, monkeypatch, capsys):
    base, log, db = _entorno(tmp_path, monkeypatch, [("email", Falso(ErrorNotificador("caido")))], [], [_sospechoso()])
    assert cli.main(base + ["scan"]) == 2
    assert store.huellas_vistas(store.abrir(db)) == set()
    assert len(_entradas(log)) == 1
    assert "caido" in capsys.readouterr().err
    # al reintentar vuelve a ser seleccionable
    assert cli.main(base + ["scan"]) == 2
    assert len(_entradas(log)) == 2


def test_sin_notificadores_activos_no_marca_vistas(tmp_path, monkeypatch):
    base, log, db = _entorno(tmp_path, monkeypatch, [], [], [_sospechoso()])
    cli.main(base + ["scan"])
    assert store.huellas_vistas(store.abrir(db)) == set() and len(_entradas(log)) == 1


def test_critico_gana_al_fallo_del_log_pero_avisa_y_notifica(tmp_path, monkeypatch, capsys):
    fake = Falso()
    base, log, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("toor", 0)])
    monkeypatch.setattr(rutas, "LOG", f"{tmp_path}/no/existe/a.log")
    assert cli.main(["scan"]) == cli.SALIDA_CRITICO == 3
    assert len(fake.lotes) == 1
    captura = capsys.readouterr()
    assert "USR-UID0-NUEVO" in captura.out and "log de auditoria" in captura.err


def test_fallo_del_log_da_6_tambien_con_sospechosos(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [], [_sospechoso()])
    monkeypatch.setattr(rutas, "LOG", f"{tmp_path}/no/existe/a.log")
    assert cli.main(["scan"]) == 6
    assert len(fake.lotes) == 1


def test_fallo_del_log_da_6_con_verificacion_incompleta(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [], [_sospechoso()])
    nuevo = copy.deepcopy(ESTADO)
    nuevo["procesos"]["procesos"] += [_sospechoso()]
    nuevo["sudoers"]["errores"] = ["/etc/sudoers: Permission denied"]
    _fijar_estado(monkeypatch, nuevo)
    monkeypatch.setattr(rutas, "LOG", f"{tmp_path}/no/existe/a.log")
    assert cli.main(["scan"]) == 6


def test_log_con_bytes_no_utf8_da_5_sin_traceback(tmp_path, monkeypatch, capsys):
    log = tmp_path / "a.log"
    log.write_bytes(b"\xff\xfe\x80 basura\n")
    monkeypatch.setattr(rutas, "LOG", str(log))
    assert auditlog.verificar(str(log))[:2] == (False, 1)
    assert cli.main(["verificar-auditoria"]) == 5
    err = capsys.readouterr().err
    assert "linea 1" in err and "Traceback" not in err


def test_bytes_no_utf8_en_medio_del_log_localiza_la_linea(tmp_path, monkeypatch, capsys):
    base, log, _ = _entorno(tmp_path, monkeypatch, [], [_usuario("toor", 0)])
    assert cli.main(base + ["scan"]) == 3
    with open(log, "ab") as f:
        f.write(b'{"marca": "\xff"}\n')
    assert cli.main(base + ["verificar-auditoria"]) == 5
    lineas_validas = len(open(log, "rb").read().splitlines()) - 1
    err = capsys.readouterr().err
    assert f"linea {lineas_validas + 1}" in err and "bytes no UTF-8" in err


def test_ancla_por_syslog_tras_cada_entrada(tmp_path, monkeypatch):
    cap = Captura()
    base, log, _ = _entorno(tmp_path, monkeypatch, [], [_usuario("toor", 0)])
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: NotificadorSyslog(handler=cap))
    cli.main(base + ["scan"])
    hashes = [json.loads(l)["hash"] for l in open(log)]
    assert cap.mensajes == [f"auditoria ancla hash={h}" for h in hashes]


def test_email_activo_sin_variables_avisa_con_nombres_sin_caerse(tmp_path, monkeypatch, capsys):
    base, log, db = _entorno(tmp_path, monkeypatch, None, [], [_sospechoso()])
    for n in ("BASTIONLX_SMTP_HOST", "BASTIONLX_SMTP_USUARIO", "BASTIONLX_SMTP_CLAVE", "BASTIONLX_MAIL_DE", "BASTIONLX_MAIL_PARA"):
        monkeypatch.delenv(n, raising=False)
    assert cli.main(base + ["scan"]) == 2
    err = capsys.readouterr().err
    assert "notificador email fallo" in err and "BASTIONLX_SMTP_HOST" in err
    assert store.huellas_vistas(store.abrir(db)) == set() and len(_entradas(log)) == 1
