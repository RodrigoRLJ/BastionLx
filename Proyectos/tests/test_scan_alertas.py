import copy
import json
import logging

from bastionlx import cli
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


def _entorno(tmp_path, monkeypatch, notificadores, usuarios):
    """Baseline limpia y estado actual con `usuarios` nuevos; devuelve (args base, ruta del log)."""
    db, log = str(tmp_path / "t.db"), str(tmp_path / "audit.log")
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'[auditoria]\nruta = "{log}"\n[alertas]\nemail = true\n')
    base = ["--db", db, "--config", str(cfg)]
    _fijar_estado(monkeypatch, ESTADO)
    assert cli.main(base + ["init-baseline"]) == 0
    nuevo = copy.deepcopy(ESTADO)
    nuevo["usuarios"]["usuarios"] += usuarios
    _fijar_estado(monkeypatch, nuevo)
    if notificadores is not None:  # None = notificadores reales según la configuración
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
    base, log, db = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("ana", 1000)])
    assert cli.main(base + ["scan"]) == 2
    assert cli.main(base + ["scan"]) == 2
    assert len(fake.lotes) == 1 and len(_entradas(log)) == 1
    assert len(store.huellas_vistas(store.abrir(db))) == 1


def test_un_correo_por_scan_agrupando_hallazgos(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("ana", 1000), _usuario("toor", 0)])
    cli.main(base + ["scan"])
    assert len(fake.lotes) == 1
    assert [h["severidad"] for h in fake.lotes[0]] == ["critico", "critico", "sospechoso"]


def test_fallo_de_email_no_impide_log_ni_otros_notificadores(tmp_path, monkeypatch, capsys):
    ok = Falso()
    roto = Falso(ErrorNotificador("envío de correo fallido: SMTPException"))
    base, log, db = _entorno(tmp_path, monkeypatch, [("email", roto), ("syslog", ok)], [_usuario("ana", 1000)])
    assert cli.main(base + ["scan"]) == 2  # salida igual que en la Fase 1
    assert len(ok.lotes) == 1 and len(_entradas(log)) == 1
    assert "notificador email falló: envío de correo fallido" in capsys.readouterr().err
    assert len(store.huellas_vistas(store.abrir(db))) == 1  # otro notificador sí entregó


def test_si_todo_falla_no_se_marcan_vistas_pero_se_audita(tmp_path, monkeypatch, capsys):
    base, log, db = _entorno(tmp_path, monkeypatch, [("email", Falso(ErrorNotificador("caído")))], [_usuario("ana", 1000)])
    assert cli.main(base + ["scan"]) == 2
    assert store.huellas_vistas(store.abrir(db)) == set()
    assert len(_entradas(log)) == 1
    assert "caído" in capsys.readouterr().err
    # al reintentar vuelve a ser seleccionable
    assert cli.main(base + ["scan"]) == 2
    assert len(_entradas(log)) == 2


def test_sin_notificadores_activos_no_marca_vistas(tmp_path, monkeypatch):
    base, log, db = _entorno(tmp_path, monkeypatch, [], [_usuario("ana", 1000)])
    cli.main(base + ["scan"])
    assert store.huellas_vistas(store.abrir(db)) == set() and len(_entradas(log)) == 1


def test_critico_gana_al_fallo_del_log_pero_avisa_y_notifica(tmp_path, monkeypatch, capsys):
    fake = Falso()
    base, log, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("toor", 0)])
    cfg = tmp_path / "c2.toml"
    cfg.write_text(f'[auditoria]\nruta = "{tmp_path}/no/existe/a.log"\n')
    assert cli.main(["--db", base[1], "--config", str(cfg), "scan"]) == cli.SALIDA_CRITICO == 3
    assert len(fake.lotes) == 1
    captura = capsys.readouterr()
    assert "USR-UID0-NUEVO" in captura.out and "log de auditoría" in captura.err


def test_fallo_del_log_da_6_tambien_con_sospechosos(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("ana", 1000)])
    cfg = tmp_path / "c2.toml"
    cfg.write_text(f'[auditoria]\nruta = "{tmp_path}/no/existe/a.log"\n')
    assert cli.main(["--db", base[1], "--config", str(cfg), "scan"]) == 6
    assert len(fake.lotes) == 1


def test_fallo_del_log_da_6_con_verificacion_incompleta(tmp_path, monkeypatch):
    fake = Falso()
    base, _, _ = _entorno(tmp_path, monkeypatch, [("fake", fake)], [_usuario("ana", 1000)])
    nuevo = copy.deepcopy(ESTADO)
    nuevo["usuarios"]["usuarios"] += [_usuario("ana", 1000)]
    nuevo["sudoers"]["errores"] = ["/etc/sudoers: Permission denied"]
    _fijar_estado(monkeypatch, nuevo)
    cfg = tmp_path / "c2.toml"
    cfg.write_text(f'[auditoria]\nruta = "{tmp_path}/no/existe/a.log"\n')
    assert cli.main(["--db", base[1], "--config", str(cfg), "scan"]) == 6


def test_log_con_bytes_no_utf8_da_5_sin_traceback(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_bytes(b"\xff\xfe\x80 basura\n")
    assert auditlog.verificar(str(log))[:2] == (False, 1)
    assert cli.main(["verificar-auditoria", "--log", str(log)]) == 5
    err = capsys.readouterr().err
    assert "línea 1" in err and "Traceback" not in err


def test_bytes_no_utf8_en_medio_del_log_localiza_la_linea(tmp_path, monkeypatch, capsys):
    base, log, _ = _entorno(tmp_path, monkeypatch, [], [_usuario("toor", 0)])
    assert cli.main(base + ["scan"]) == 3
    with open(log, "ab") as f:
        f.write(b'{"marca": "\xff"}\n')
    assert cli.main(base + ["verificar-auditoria"]) == 5
    lineas_validas = len(open(log, "rb").read().splitlines()) - 1
    err = capsys.readouterr().err
    assert f"línea {lineas_validas + 1}" in err and "bytes no UTF-8" in err


def test_ancla_por_syslog_tras_cada_entrada(tmp_path, monkeypatch):
    cap = Captura()
    base, log, _ = _entorno(tmp_path, monkeypatch, [], [_usuario("toor", 0)])
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: NotificadorSyslog(handler=cap))
    cli.main(base + ["scan"])
    hashes = [json.loads(l)["hash"] for l in open(log)]
    assert cap.mensajes == [f"auditoria ancla hash={h}" for h in hashes]


def test_email_activo_sin_variables_avisa_con_nombres_sin_caerse(tmp_path, monkeypatch, capsys):
    base, log, db = _entorno(tmp_path, monkeypatch, None, [_usuario("ana", 1000)])
    for n in ("BASTIONLX_SMTP_HOST", "BASTIONLX_SMTP_USUARIO", "BASTIONLX_SMTP_CLAVE", "BASTIONLX_MAIL_DE", "BASTIONLX_MAIL_PARA"):
        monkeypatch.delenv(n, raising=False)
    assert cli.main(base + ["scan"]) == 2
    err = capsys.readouterr().err
    assert "notificador email falló" in err and "BASTIONLX_SMTP_HOST" in err
    assert store.huellas_vistas(store.abrir(db)) == set() and len(_entradas(log)) == 1
