import pytest

from bastionlx import cli, config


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


def test_defecto_sin_fichero():
    cfg = config.cargar()  # RUTA_POR_DEFECTO apunta a un fichero inexistente (conftest)
    assert cfg.alerta_syslog is True and cfg.alerta_email is False
    assert cfg.syslog_direccion == "/dev/log"


def test_defecto_con_fichero_vacio(tmp_path):
    cfg = config.cargar(_toml(tmp_path, ""))
    assert (cfg.alerta_email, cfg.alerta_syslog) == (False, True)


def test_ruta_por_defecto_inyectable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RUTA_POR_DEFECTO", _toml(tmp_path, "[alertas]\nemail = true\n"))
    assert config.cargar().alerta_email is True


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


def test_scan_con_config_invalida_sale_1(tmp_path, capsys):
    ruta = _toml(tmp_path, '[alertas]\ntoken = "x"\n')
    assert cli.main(["--db", str(tmp_path / "t.db"), "--config", ruta, "scan"]) == 1
    assert "Error de configuración" in capsys.readouterr().err
