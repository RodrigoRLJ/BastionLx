import pytest

from bastionlx import cli, config


@pytest.fixture(autouse=True)
def _aislar_alertas(tmp_path, monkeypatch):
    """Ningún test toca /etc, /var/lib, syslog ni SMTP reales."""
    monkeypatch.setattr(config, "RUTA_POR_DEFECTO", str(tmp_path / "sin-config.toml"))
    monkeypatch.setattr(config, "AUDITORIA_POR_DEFECTO", str(tmp_path / "auditoria-por-defecto.log"))
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: None)
    monkeypatch.delenv("BASTIONLX_SMTP_CLAVE", raising=False)
