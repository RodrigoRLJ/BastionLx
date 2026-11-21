import pytest

from bastionlx import cli, rutas
from bastionlx.bastionado import roles
from bastionlx.bastionado.autenticador import Autenticador, Permiso

ADMIN_UID = 1500


def entorno_admin(uid=0, euid=0, sudo_uid=ADMIN_UID, sudo_user="admin1", grupos_admin=("admin1",)):
    """Roles simulados: por defecto, 'admin1' (uid 1500) lanza con sudo y es miembro de bastionlx."""
    environ = {}
    if sudo_uid is not None:
        environ["SUDO_UID"] = str(sudo_uid)
    if sudo_user is not None:
        environ["SUDO_USER"] = sudo_user
    return roles.entorno_falso(
        uid=uid, euid=euid, environ=environ,
        usuarios=[("admin1", ADMIN_UID, ADMIN_UID), ("juan", 1000, 1000), ("ana", 1001, 1001)],
        grupos=[("bastionlx", 990, list(grupos_admin)), ("admin1", ADMIN_UID, []), ("juan", 1000, [])],
    )


@pytest.fixture(autouse=True)
def _admin_simulado(monkeypatch):
    """La zona de administracion del CLI ve un admin simulado; los tests de roles lo sustituyen."""
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin())


class AutenticadorPermisivo(Autenticador):
    """Solo para tests: no exige sesion. NO existe en src/ ni se puede elegir por configuracion, variable de
    entorno o argumento: el CLI real siempre usa AutenticadorSesion."""

    def exigir(self, args, admin):
        return Permiso()


_AUTENTICADOR_REAL = cli._autenticador  # capturado al importar, antes de que ningun test lo sustituya


@pytest.fixture(autouse=True)
def _autenticador_permisivo(monkeypatch):
    """Los tests existentes (anteriores a 4.5) no abren sesion: la puerta es permisiva salvo que pidan
    `autenticador_real`."""
    monkeypatch.setattr(cli, "_autenticador", lambda cfg, env: AutenticadorPermisivo())


@pytest.fixture
def autenticador_real(monkeypatch, _autenticador_permisivo):
    """Restaura la puerta real de sesion (los tests de la puerta y de exigir_sesion)."""
    monkeypatch.setattr(cli, "_autenticador", _AUTENTICADOR_REAL)


@pytest.fixture(autouse=True)
def _sin_ejecucion_real(monkeypatch):
    """Ningun test ejecuta comandos reales del sistema ni hace chown real."""
    def prohibido(argv, **opciones):
        raise AssertionError(f"ejecucion real prohibida en tests: {argv}")

    monkeypatch.setattr(cli, "_ejecutar", prohibido)
    monkeypatch.setattr(cli, "_chown", lambda ruta, uid, gid: None)


@pytest.fixture(autouse=True)
def _aislar_alertas(tmp_path, monkeypatch):
    """Ningun test toca /etc, /var, syslog ni SMTP reales: las rutas fijas apuntan a tmp_path."""
    monkeypatch.setattr(rutas, "CONFIG", str(tmp_path / "sin-config.toml"))
    monkeypatch.setattr(rutas, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "auditoria.log"))
    monkeypatch.setattr(rutas, "BUZON", str(tmp_path / "spool" / "pendientes"))
    monkeypatch.setattr(rutas, "TRABAJO", str(tmp_path / "spool" / "trabajo"))
    monkeypatch.setattr(rutas, "ESTADO", str(tmp_path / "spool" / "estado"))
    monkeypatch.setattr(rutas, "CUARENTENA", str(tmp_path / "spool" / "cuarentena"))
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: None)
    monkeypatch.delenv("BASTIONLX_SMTP_CLAVE", raising=False)
