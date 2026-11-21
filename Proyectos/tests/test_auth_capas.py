"""Anadidos del bloque 4.4 a las capas inferiores: roles (root directo, miembro), login (verificar_clave_actual,
fijar_ultimo_paso) y credenciales (listar). Todo con tmp_path y reloj inyectado."""
import functools
import os

import pytest

from bastionlx.baseline import store
from bastionlx.bastionado import clave, credenciales, login, roles, totp
from bastionlx.bastionado.login import ResultadoLogin
from conftest import entorno_admin

PW = "AAbb11!!xxyyzz"
SECRETO = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
UID = os.getuid()
T0 = 1_700_000_010


@functools.cache
def hash_prueba():
    return clave.hashear(PW)


@pytest.fixture
def entorno(tmp_path):
    d = tmp_path / "auth"
    d.mkdir()
    d.chmod(0o700)
    credenciales.guardar(d, "admin1", credenciales.Credencial(hash_prueba(), SECRETO, "2026", False), uid_esperado=UID)
    con = store.abrir(str(tmp_path / "b.db"))
    return d, con


# ---------------------------------------------------------------- roles

def raiz(environ=None, uid=0, euid=0):
    return roles.entorno_falso(uid=uid, euid=euid, environ=environ,
                               usuarios=[("admin1", 1500, 1500), ("ana", 1001, 1001)],
                               grupos=[("bastionlx", 990, ["admin1"])])


def test_root_directo_vale():
    roles.comprobar_root_directo(raiz())
    roles.comprobar_root_directo(raiz(environ={"HOME": "/root", "SUDO_GID": "1500"}))


@pytest.mark.parametrize("environ", [{"SUDO_UID": "1500"}, {"SUDO_USER": "admin1"}, {"SUDO_COMMAND": "/bin/x"},
                                      {"SUDO_UID": ""}, {"SUDO_COMMAND": ""}])
def test_root_directo_rechaza_rastros_de_sudo(environ):
    with pytest.raises(roles.NoAutorizado, match="sudo"):
        roles.comprobar_root_directo(raiz(environ=environ))


@pytest.mark.parametrize("uid,euid", [(1500, 1500), (1500, 0), (0, 1500)])
def test_root_directo_rechaza_no_root(uid, euid):
    with pytest.raises(roles.NoAutorizado, match="root"):
        roles.comprobar_root_directo(raiz(uid=uid, euid=euid))


def test_comprobar_admin_sigue_rechazando_la_sesion_root_directa():
    with pytest.raises(roles.NoAutorizado, match="SUDO_UID"):
        roles.comprobar_admin("bastionlx", raiz())
    assert roles.comprobar_admin("bastionlx", entorno_admin()).nombre == "admin1"


def test_comprobar_miembro():
    assert roles.comprobar_miembro("bastionlx", "admin1", raiz()) == 1500
    with pytest.raises(roles.NoAutorizado, match="no pertenece"):
        roles.comprobar_miembro("bastionlx", "ana", raiz())
    with pytest.raises(roles.NoAutorizado, match="no existe"):
        roles.comprobar_miembro("bastionlx", "nadie", raiz())
    with pytest.raises(roles.NoAutorizado, match="no existe"):
        roles.comprobar_miembro("otro", "admin1", raiz())
    with pytest.raises(roles.NoAutorizado, match="grupo_admin"):
        roles.comprobar_miembro(None, "admin1", raiz())


def test_comprobar_miembro_sin_getpwnam():
    base = raiz()
    sin = roles.EntornoRoles(base.getuid, base.geteuid, base.environ, base.getpwuid, base.getgrnam, base.getgrouplist)
    with pytest.raises(roles.NoAutorizado):
        roles.comprobar_miembro("bastionlx", "admin1", sin)


# ---------------------------------------------------------------- login.verificar_clave_actual

def test_clave_actual_acierto_no_toca_el_ultimo_paso(entorno):
    d, con = entorno
    with store.transaccion_auth(con):
        store.escribir_auth(con, "admin1", 2, 1, 0.0, 77)
    assert login.verificar_clave_actual(con, d, "admin1", PW, T0, UID) == ResultadoLogin("ok")
    assert store.leer_auth(con, "admin1") == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0,
                                               "ultimo_paso_totp": 77}


def test_clave_actual_acierto_sin_fila_no_crea_filas(entorno):
    d, con = entorno
    assert login.verificar_clave_actual(con, d, "admin1", PW, T0, UID).resultado == "ok"
    assert store.leer_auth(con, "admin1") is None


def test_clave_actual_mismo_bloqueo_escalonado_que_el_login(entorno):
    d, con = entorno
    r = [login.verificar_clave_actual(con, d, "admin1", "mal", T0, UID) for _ in range(3)]
    assert r[0] == r[1] == ResultadoLogin("fallo")
    assert r[2] == ResultadoLogin("fallo", bloqueado_hasta=T0 + 300, nuevo_bloqueo=True)
    # bloqueado: ni el acierto vale, y el login tampoco (misma tabla)
    assert login.verificar_clave_actual(con, d, "admin1", PW, T0 + 1, UID) == ResultadoLogin(
        "bloqueado", bloqueado_hasta=T0 + 300)
    cod = totp.codigo(SECRETO, totp.contador_en(T0 + 1))
    assert login.verificar_login(con, d, "admin1", PW, cod, T0 + 1, UID).resultado == "bloqueado"
    # segundo bloqueo de una hora
    for _ in range(2):
        login.verificar_clave_actual(con, d, "admin1", "mal", T0 + 301, UID)
    r = login.verificar_clave_actual(con, d, "admin1", "mal", T0 + 301, UID)
    assert r.nuevo_bloqueo and r.bloqueado_hasta == T0 + 301 + 3600


def test_clave_actual_fallos_del_login_y_de_cambiar_clave_se_suman(entorno):
    d, con = entorno
    cod = totp.codigo(SECRETO, totp.contador_en(T0))
    login.verificar_login(con, d, "admin1", "mal", cod, T0, UID)
    login.verificar_clave_actual(con, d, "admin1", "mal", T0, UID)
    assert login.verificar_clave_actual(con, d, "admin1", "mal", T0, UID).nuevo_bloqueo is True


def test_clave_actual_sin_credenciales_o_reloj_invalido(entorno):
    d, con = entorno
    assert login.verificar_clave_actual(con, d, "ana", PW, T0, UID) == ResultadoLogin("fallo")
    assert store.leer_auth(con, "ana") is None
    assert login.verificar_clave_actual(con, d, "admin1", PW, -1, UID).resultado == "bloqueado"
    assert login.verificar_clave_actual(con, d, "admin1", PW, float("nan"), UID).resultado == "bloqueado"
    assert store.leer_auth(con, "admin1") is None


# ---------------------------------------------------------------- login.fijar_ultimo_paso

def test_fijar_ultimo_paso_upsert_y_conserva_contadores(entorno):
    _, con = entorno
    login.fijar_ultimo_paso(con, "admin1", 5)
    assert store.leer_auth(con, "admin1")["ultimo_paso_totp"] == 5
    with store.transaccion_auth(con):
        store.escribir_auth(con, "admin1", 2, 1, 99.0, 5)
    login.fijar_ultimo_paso(con, "admin1", 9)
    assert store.leer_auth(con, "admin1") == {"fallos": 2, "bloqueos": 1, "bloqueado_hasta": 99.0, "ultimo_paso_totp": 9}
    login.fijar_ultimo_paso(con, "admin1", 11, poner_a_cero=True)
    assert store.leer_auth(con, "admin1") == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0, "ultimo_paso_totp": 11}


@pytest.mark.parametrize("paso", [-1, 1.5, "3", None, True])
def test_fijar_ultimo_paso_valida_el_paso(entorno, paso):
    _, con = entorno
    with pytest.raises(store.ErrorEstadoAuth):
        login.fijar_ultimo_paso(con, "admin1", paso)


def test_fijar_ultimo_paso_valida_el_usuario(entorno):
    _, con = entorno
    with pytest.raises(credenciales.ErrorCredenciales):
        login.fijar_ultimo_paso(con, "../x", 3)


def test_codigo_de_confirmacion_no_se_reutiliza_tras_fijar(entorno):
    d, con = entorno
    c = totp.contador_en(T0)
    login.fijar_ultimo_paso(con, "admin1", c, poner_a_cero=True)
    cod = totp.codigo(SECRETO, c)
    assert login.verificar_login(con, d, "admin1", PW, cod, T0, UID).resultado == "fallo"


# ---------------------------------------------------------------- credenciales.listar

def test_listar_solo_usuarios_validos_y_ordenados(entorno):
    d, _ = entorno
    cred = credenciales.Credencial(hash_prueba(), SECRETO, "2026", False)
    credenciales.guardar(d, "ana", cred, uid_esperado=UID)
    (d / "Mal.cred").write_text("x")
    (d / "otro.txt").write_text("x")
    (d / ".admin1.abc.tmp").write_text("x")
    assert credenciales.listar(d, UID) == ["admin1", "ana"]


def test_listar_directorio_no_valido(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    d.chmod(0o755)
    with pytest.raises(credenciales.ErrorCredenciales):
        credenciales.listar(d, UID)
    with pytest.raises(credenciales.ErrorCredenciales):
        credenciales.listar(tmp_path / "no-existe", UID)
