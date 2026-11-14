import copy

from bastionlx import cli

ESTADO = {
    "usuarios": {
        "usuarios": [{"nombre": "root", "uid": 0, "gid": 0, "gecos": "", "home": "/root", "shell": "/bin/bash"}],
        "grupos": [{"nombre": "root", "gid": 0, "miembros": []}],
        "shadow": {"existe": True, "permisos": "0640", "uid": 0, "gid": 42, "mtime": 0},
        "errores": [],
    },
    "sudoers": {"reglas": [], "errores": []},
    "procesos": {"procesos": [], "errores": []},
}


def _fijar_estado(monkeypatch, estado):
    monkeypatch.setattr(cli, "_recolectar", lambda: copy.deepcopy(estado))


def test_scan_sin_baseline_falla(tmp_path, monkeypatch, capsys):
    _fijar_estado(monkeypatch, ESTADO)
    assert cli.main(["--db", str(tmp_path / "t.db"), "scan"]) == 1
    assert "init-baseline" in capsys.readouterr().err


def test_init_baseline_y_scan_sin_cambios(tmp_path, monkeypatch, capsys):
    _fijar_estado(monkeypatch, ESTADO)
    db = str(tmp_path / "t.db")
    assert cli.main(["--db", db, "init-baseline"]) == 0
    assert cli.main(["--db", db, "scan"]) == 0
    assert "Sin desviaciones" in capsys.readouterr().out
    assert cli.main(["--db", db, "show"]) == 0
    assert cli.main(["--db", db, "show", "baseline"]) == 0


def test_scan_guarda_e_imprime_hallazgos_ordenados(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "t.db")
    _fijar_estado(monkeypatch, ESTADO)
    cli.main(["--db", db, "init-baseline"])

    nuevo = copy.deepcopy(ESTADO)
    nuevo["usuarios"]["usuarios"] += [
        {"nombre": "ana", "uid": 1000, "gid": 1000, "gecos": "", "home": "/home/ana", "shell": "/bin/sh"},
        {"nombre": "toor", "uid": 0, "gid": 0, "gecos": "", "home": "/", "shell": "/bin/sh"},
    ]
    _fijar_estado(monkeypatch, nuevo)
    capsys.readouterr()
    assert cli.main(["--db", db, "scan"]) == 3
    lineas = capsys.readouterr().out.splitlines()
    assert any(l.startswith("[critico] USR-UID0-NUEVO") for l in lineas)
    assert any(l.startswith("[sospechoso] USR-NUEVO") for l in lineas)
    assert [l.split("]")[0] for l in lineas] == sorted([l.split("]")[0] for l in lineas], key=["[critico", "[sospechoso"].index)

    assert cli.main(["--db", db, "show"]) == 0
    salida = capsys.readouterr().out
    assert "USR-UID0-NUEVO" in salida and "USR-NUEVO" in salida


def _usuario(nombre, uid):
    return {"nombre": nombre, "uid": uid, "gid": uid, "gecos": "", "home": "/", "shell": "/bin/sh"}


ERROR_SUDOERS = ["/etc/sudoers: Permission denied"]


def _scan_con(tmp_path, monkeypatch, nuevos_usuarios=(), errores=()):
    db = str(tmp_path / "t.db")
    _fijar_estado(monkeypatch, ESTADO)
    assert cli.main(["--db", db, "init-baseline"]) == 0
    nuevo = copy.deepcopy(ESTADO)
    nuevo["usuarios"]["usuarios"] += list(nuevos_usuarios)
    nuevo["sudoers"]["errores"] = list(errores)
    _fijar_estado(monkeypatch, nuevo)
    return cli.main(["--db", db, "scan"])


def test_salida_2_solo_sospechosos(tmp_path, monkeypatch):
    assert _scan_con(tmp_path, monkeypatch, [_usuario("ana", 1000)]) == 2


def test_salida_3_critico(tmp_path, monkeypatch):
    assert _scan_con(tmp_path, monkeypatch, [_usuario("toor", 0)]) == 3


def test_salida_4_errores_de_collector(tmp_path, monkeypatch, capsys):
    assert _scan_con(tmp_path, monkeypatch, errores=ERROR_SUDOERS) == 4
    salida = capsys.readouterr().out
    assert "Verificación incompleta: /etc/sudoers: Permission denied" in salida
    assert "Sin desviaciones" not in salida


def test_critico_prevalece_sobre_errores(tmp_path, monkeypatch):
    assert _scan_con(tmp_path, monkeypatch, [_usuario("toor", 0)], ERROR_SUDOERS) == 3


def test_errores_prevalecen_sobre_sospechosos(tmp_path, monkeypatch):
    assert _scan_con(tmp_path, monkeypatch, [_usuario("ana", 1000)], ERROR_SUDOERS) == 4


def test_init_baseline_incompleta_sale_4_y_guarda(tmp_path, monkeypatch, capsys):
    estado = copy.deepcopy(ESTADO)
    estado["sudoers"]["errores"] = ERROR_SUDOERS
    _fijar_estado(monkeypatch, estado)
    db = str(tmp_path / "t.db")
    assert cli.main(["--db", db, "init-baseline"]) == 4
    assert "incompleta" in capsys.readouterr().err
    assert cli.main(["--db", db, "show", "baseline"]) == 0


def _log_con_entrada(ruta):
    from bastionlx.alertas import auditlog

    auditlog.LogAuditoria(str(ruta)).registrar({"severidad": "critico", "regla": "r", "detalle": "d", "huella": "h"})


def _toml_auditoria(tmp_path, ruta):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[auditoria]\nruta = "' + str(ruta) + '"\n')
    return str(cfg)


def test_verificar_auditoria_sin_log_usa_ruta_de_config(tmp_path, capsys):
    log = tmp_path / "audit.log"
    _log_con_entrada(log)
    assert cli.main(["--config", _toml_auditoria(tmp_path, log), "verificar-auditoria"]) == 0
    assert "íntegra" in capsys.readouterr().out


def test_verificar_auditoria_log_gana_a_config(tmp_path):
    log = tmp_path / "audit.log"
    _log_con_entrada(log)
    cfg = _toml_auditoria(tmp_path, tmp_path / "no-existe.log")
    assert cli.main(["--config", cfg, "verificar-auditoria", "--log", str(log)]) == 0


def test_verificar_auditoria_permiso_denegado(tmp_path, monkeypatch, capsys):
    log = tmp_path / "audit.log"
    log.write_text("")

    def denegar(ruta):
        raise PermissionError(13, "Permission denied", ruta)

    monkeypatch.setattr(cli.auditlog, "verificar", denegar)
    assert cli.main(["verificar-auditoria", "--log", str(log)]) == 1
    err = capsys.readouterr().err
    assert str(log) in err and "Permission denied" in err and "Traceback" not in err
