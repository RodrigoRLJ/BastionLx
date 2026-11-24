"""Roles (bloque 4): quien es admin, y entrypoint con Python -I. Todo con entornos simulados."""
import tomllib
from pathlib import Path

import pytest

from bastionlx.bastionado import roles
from conftest import ADMIN_UID, entorno_admin

RAIZ = Path(__file__).resolve().parent.parent


def test_miembro_valido_pasa_y_devuelve_identidad():
    admin = roles.comprobar_admin("bastionlx", entorno_admin())
    assert admin == roles.Admin(ADMIN_UID, "admin1")


def test_sudo_i_sin_sudo_user_vale():
    assert roles.comprobar_admin("bastionlx", entorno_admin(sudo_user=None)).nombre == "admin1"


@pytest.mark.parametrize("uid,euid", [(1500, 1500), (0, 1500), (1500, 0)])
def test_no_root_niega(uid, euid):
    with pytest.raises(roles.NoAutorizado, match="root"):
        roles.comprobar_admin("bastionlx", entorno_admin(uid=uid, euid=euid))


def test_sudo_uid_ignorado_si_el_uid_real_no_es_root():
    # p. ej. un binario setuid: euid 0 pero uid real de un usuario, con SUDO_UID puesto a mano
    with pytest.raises(roles.NoAutorizado):
        roles.comprobar_admin("bastionlx", entorno_admin(uid=1000, euid=0))


def test_sesion_root_directa_sin_sudo_uid_niega():
    with pytest.raises(roles.NoAutorizado, match="SUDO_UID"):
        roles.comprobar_admin("bastionlx", entorno_admin(sudo_uid=None, sudo_user=None))


@pytest.mark.parametrize("valor", ["0", "abc", "-1", "15 00", chr(0x661) + chr(0x665)])
def test_sudo_uid_invalido_o_root_niega(valor):
    with pytest.raises(roles.NoAutorizado):
        roles.comprobar_admin("bastionlx", entorno_admin(sudo_uid=valor, sudo_user=None))


def test_sudo_uid_sin_cuenta_niega():
    with pytest.raises(roles.NoAutorizado, match="passwd"):
        roles.comprobar_admin("bastionlx", entorno_admin(sudo_uid=4242, sudo_user=None))


def test_sudo_user_distinto_de_sudo_uid_niega():
    with pytest.raises(roles.NoAutorizado, match="SUDO_USER"):
        roles.comprobar_admin("bastionlx", entorno_admin(sudo_user="juan"))


def test_no_miembro_niega():
    with pytest.raises(roles.NoAutorizado, match="no pertenece"):
        roles.comprobar_admin("bastionlx", entorno_admin(sudo_uid=1000, sudo_user="juan"))


def test_grupo_primario_cuenta():
    # juan tiene como grupo primario el gid 990 (bastionlx) y no figura en gr_mem
    env = roles.entorno_falso(environ={"SUDO_UID": "1000"}, usuarios=[("juan", 1000, 990)],
                              grupos=[("bastionlx", 990, [])])
    assert roles.comprobar_admin("bastionlx", env) == roles.Admin(1000, "juan")


def test_usa_getgrouplist_y_no_gr_mem():
    llamadas = []
    base = entorno_admin(grupos_admin=())  # admin1 no esta en gr_mem

    def getgrouplist(nombre, gid):
        llamadas.append((nombre, gid))
        return [gid, 990]

    env = roles.EntornoRoles(base.getuid, base.geteuid, base.environ, base.getpwuid, base.getgrnam, getgrouplist)
    assert roles.comprobar_admin("bastionlx", env).nombre == "admin1"
    assert llamadas == [("admin1", ADMIN_UID)]


@pytest.mark.parametrize("grupo", [None, ""])
def test_sin_grupo_admin_niega(grupo):
    with pytest.raises(roles.NoAutorizado, match="grupo_admin"):
        roles.comprobar_admin(grupo, entorno_admin())


def test_grupo_inexistente_niega():
    with pytest.raises(roles.NoAutorizado, match="no existe"):
        roles.comprobar_admin("seguridad", entorno_admin())


def test_entorno_real_usa_getgrouplist():
    import os
    assert roles.entorno_real().getgrouplist is os.getgrouplist


# --- entrypoint con -I ---------------------------------------------------------------------------

def test_entrypoint_lanza_python_con_I():
    datos = tomllib.loads((RAIZ / "pyproject.toml").read_text())
    assert "scripts" not in datos["project"]  # el lanzador generado no admite -I
    scripts = datos["tool"]["setuptools"]["script-files"]
    assert scripts == ["scripts/bastionlx", "scripts/bastionlx-gui"]  # el segundo es el lanzador de la GUI (5.2)
    for script in scripts:
        primera = (RAIZ / script).read_text().splitlines()[0]
        assert primera.startswith("#!python") and primera.split()[1:] == ["-I"]


def test_modulo_main_existe():
    assert "from bastionlx.cli import main" in (RAIZ / "src" / "bastionlx" / "__main__.py").read_text()
