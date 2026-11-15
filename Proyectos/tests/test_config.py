import os

import pytest

from bastionlx import cli, config, rutas


def _toml(tmp_path, texto):
    ruta = tmp_path / "c.toml"
    ruta.write_text(texto)
    return str(ruta)


def test_valido(tmp_path):
    cfg = config.cargar(_toml(tmp_path, """
[auditoria]
ruta = "/tmp/a.log"
[syslog]
direccion = "log.ejemplo.org:514"
[alertas]
email = true
syslog = false
"""))
    assert cfg == config.Config("/tmp/a.log", ("log.ejemplo.org", 514), True, False)


@pytest.mark.parametrize("contenido", [b"\xff\xfe", b'[auditoria]\nruta = "a\xffb"\n'])
def test_bytes_no_utf8_es_config_error(tmp_path, contenido):
    ruta = tmp_path / "c.toml"
    ruta.write_bytes(contenido)
    with pytest.raises(config.ConfigError) as e:
        config.cargar(str(ruta))
    assert "no es UTF-8 valido" in str(e.value) and str(ruta) in str(e.value)


def test_valido_y_sin_permisos_no_cambian(tmp_path):
    ruta = tmp_path / "c.toml"
    ruta.write_text("[alertas]\nemail = true\n")
    assert config.cargar(str(ruta)).alerta_email is True
    ruta.chmod(0)
    try:
        if os.access(ruta, os.R_OK):
            pytest.skip("el usuario ignora los permisos")
        with pytest.raises(config.ConfigError, match="no se pudo leer"):
            config.cargar(str(ruta))
    finally:
        ruta.chmod(0o600)


def test_defecto_sin_fichero():
    cfg = config.cargar()  # rutas.CONFIG apunta a un fichero inexistente (conftest)
    assert cfg.alerta_syslog is True and cfg.alerta_email is False
    assert cfg.syslog_direccion == "/dev/log"


def test_defecto_con_fichero_vacio(tmp_path):
    cfg = config.cargar(_toml(tmp_path, ""))
    assert (cfg.alerta_email, cfg.alerta_syslog) == (False, True)


def test_ruta_por_defecto_inyectable(tmp_path, monkeypatch):
    monkeypatch.setattr(rutas, "CONFIG", _toml(tmp_path, "[alertas]\nemail = true\n"))
    assert config.cargar().alerta_email is True


def test_grupo_admin_configurable_y_por_defecto(tmp_path):
    assert config.cargar(_toml(tmp_path, "")).grupo_admin == "bastionlx"
    assert config.cargar(_toml(tmp_path, '[bastionlx]\ngrupo_admin = "seguridad"\n')).grupo_admin == "seguridad"
    with pytest.raises(config.ConfigError, match="grupo_admin"):
        config.cargar(_toml(tmp_path, "[bastionlx]\ngrupo_admin = 3\n"))


def test_ruta_explicita_inexistente_es_error(tmp_path):
    with pytest.raises(config.ConfigError, match="no existe"):
        config.cargar(str(tmp_path / "no.toml"))


@pytest.mark.parametrize("nombre", ["clave", "password", "token", "secret", "Password"])
def test_rechaza_secretos(tmp_path, nombre):
    with pytest.raises(config.ConfigError) as e:
        config.cargar(_toml(tmp_path, f'[alertas]\n{nombre} = "valor-secreto"\n'))
    assert nombre in str(e.value) and "valor-secreto" not in str(e.value)


def test_rechaza_secreto_anidado(tmp_path):
    with pytest.raises(config.ConfigError, match=r"alertas\.smtp\.token"):
        config.cargar(_toml(tmp_path, '[alertas.smtp]\ntoken = "x"\n'))


def test_tipo_invalido_y_toml_roto(tmp_path):
    with pytest.raises(config.ConfigError, match="bool"):
        config.cargar(_toml(tmp_path, '[alertas]\nemail = "si"\n'))
    with pytest.raises(config.ConfigError, match="TOML"):
        config.cargar(_toml(tmp_path, "[alertas\n"))


def test_scan_con_config_invalida_sale_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rutas, "CONFIG", _toml(tmp_path, '[alertas]\ntoken = "x"\n'))
    assert cli.main(["scan"]) == 1
    assert "Error de configuracion" in capsys.readouterr().err
