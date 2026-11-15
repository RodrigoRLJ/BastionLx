import json

import pytest

from bastionlx.bastionado import catalogo
from bastionlx.bastionado.catalogo import ErrorCatalogo, entorno_falso, entorno_real, validar

USERADD, USERMOD = "/usr/sbin/useradd", "/usr/sbin/usermod"
GPASSWD, USERDEL, PASSWD = "/usr/bin/gpasswd", "/usr/sbin/userdel", "/usr/bin/passwd"

PRIVILEGIADOS = ["sudo", "wheel", "adm", "shadow", "docker", "disk", "lxd", "staff", "kvm", "libvirt", "systemd-journal"]
NORMALES = ["devs", "contabilidad"]


def _u(nombre, uid, gid=None, home=None, shell="/bin/bash"):
    return {"nombre": nombre, "uid": uid, "gid": gid or uid, "home": home or f"/home/{nombre}", "shell": shell}


def _g(nombre, gid, miembros=()):
    return {"nombre": nombre, "gid": gid, "miembros": list(miembros)}


@pytest.fixture
def env():
    usuarios = [
        _u("root", 0, 0, "/root"),
        _u("juan", 1000), _u("ana", 1001),
        _u("sshd", 110, 65534, "/run/sshd", "/usr/sbin/nologin"),
        _u("nobody", 65534, 65534, "/nonexistent"),
        _u("fuera", 1500, home="/srv/fuera"),
        _u("raro", 1501, home="/home/../etc"),
        _u("admin1", 1100), _u("admin2", 1101, gid=990),  # admin2: admin por grupo primario
    ]
    grupos = [_g("root", 0), _g("bastionlx", 990, ["admin1"]), _g("devs", 2000), _g("contabilidad", 2001),
              _g("alias0", 0)]
    grupos += [_g(n, 100 + i) for i, n in enumerate(PRIVILEGIADOS)]
    return entorno_falso(usuarios, grupos, shells=("/bin/bash", "/bin/sh"), uid_min=1000)


def _err(env, argv, texto=None):
    with pytest.raises(ErrorCatalogo) as e:
        validar(argv, env)
    if texto:
        assert texto in str(e.value)


# --- operaciones permitidas ---------------------------------------------------------------------

def test_alta_usuario(env):
    r = validar([USERADD, "-m", "-s", "/bin/bash", "-G", "devs,contabilidad", "-c", "Pepe P\N{LATIN SMALL LETTER E WITH ACUTE}rez", "pepe"], env)
    assert r["operacion"] == "alta_usuario" and r["objetivo"] == "pepe"
    assert r["grupos"] == ["devs", "contabilidad"] and r["severidad"] == "sospechoso"
    assert r["argv_normalizado"] == [USERADD, "-m", "-s", "/bin/bash", "-G", "devs,contabilidad",
                                     "-c", "Pepe P\N{LATIN SMALL LETTER E WITH ACUTE}rez", "--", "pepe"]
    assert json.loads(json.dumps(r)) == r


def test_alta_usuario_minima_y_con_separador(env):
    a = validar([USERADD, "pepe"], env)
    b = validar([USERADD, "--", "pepe"], env)
    assert a == b and a["argv_normalizado"] == [USERADD, "--", "pepe"]


@pytest.mark.parametrize("argv,esperado", [
    ([USERMOD, "-aG", "devs", "juan"], [USERMOD, "-aG", "devs", "--", "juan"]),
    ([USERMOD, "-G", "devs,contabilidad", "--", "juan"], [USERMOD, "-G", "devs,contabilidad", "--", "juan"]),
    ([USERMOD, "-g", "devs", "juan"], [USERMOD, "-g", "devs", "--", "juan"]),
    ([USERMOD, "-L", "juan"], [USERMOD, "-L", "--", "juan"]),
    ([USERMOD, "-U", "juan"], [USERMOD, "-U", "--", "juan"]),
])
def test_cambio_grupos(env, argv, esperado):
    r = validar(argv, env)
    assert r["operacion"] == "cambio_grupos" and r["objetivo"] == "juan"
    assert r["argv_normalizado"] == esperado and r["severidad"] == "sospechoso"


@pytest.mark.parametrize("opcion", ["-a", "-d"])
def test_grupo_miembro(env, opcion):
    r = validar([GPASSWD, opcion, "juan", "devs"], env)
    assert r["operacion"] == "grupo_miembro" and r["grupos"] == ["devs"]
    assert r["argv_normalizado"] == [GPASSWD, opcion, "juan", "devs"]


@pytest.mark.parametrize("extra", [[], ["-r"]])
def test_baja_usuario(env, extra):
    r = validar([USERDEL, *extra, "juan"], env)
    assert r["operacion"] == "baja_usuario" and r["argv_normalizado"] == [USERDEL, *extra, "--", "juan"]


@pytest.mark.parametrize("opcion", ["-l", "-u"])
def test_bloqueo_cuenta(env, opcion):
    r = validar([PASSWD, opcion, "juan"], env)
    assert r["operacion"] == "bloqueo_cuenta" and r["argv_normalizado"] == [PASSWD, opcion, "--", "juan"]


# --- severidad ----------------------------------------------------------------------------------

@pytest.mark.parametrize("grupo", PRIVILEGIADOS)
def test_severidad_critica_por_grupo_privilegiado(env, grupo):
    assert validar([USERADD, "-G", grupo, "pepe"], env)["severidad"] == "critico"
    assert validar([USERMOD, "-aG", f"devs,{grupo}", "juan"], env)["severidad"] == "critico"
    assert validar([USERMOD, "-G", grupo, "juan"], env)["severidad"] == "critico"
    assert validar([USERMOD, "-g", grupo, "juan"], env)["severidad"] == "critico"
    assert validar([GPASSWD, "-a", "juan", grupo], env)["severidad"] == "critico"


def test_grupo_admin_siempre_critico_en_motor_pero_rechazado_en_catalogo(env):
    from bastionlx.rules import motor
    assert motor.es_privilegiado("bastionlx")
    _err(env, [GPASSWD, "-a", "juan", "bastionlx"], "grupo de admins")


def test_severidad_sospechosa_si_no_hay_grupos_privilegiados(env):
    assert validar([GPASSWD, "-a", "juan", "devs"], env)["severidad"] == "sospechoso"


# --- rechazos -----------------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    [USERADD, "-o", "-u", "1000", "pepe"],
    [USERADD, "-o", "pepe"],
    [USERADD, "-u", "0", "pepe"],
    [USERADD, "-u", "1500", "pepe"],
    [USERMOD, "-o", "-u", "1002", "juan"],
    [USERMOD, "-u", "0", "juan"],
    [USERADD, "--non-unique", "pepe"],
])
def test_rechaza_o_y_uid(env, argv):
    _err(env, argv)


@pytest.mark.parametrize("argv", [
    [USERADD, "-R", "/tmp/x", "pepe"], [USERADD, "--root", "/tmp/x", "pepe"], [USERADD, "--prefix", "/x", "pepe"],
    [USERMOD, "-R", "/tmp", "-aG", "devs", "juan"], [USERDEL, "--root", "/tmp", "juan"],
    [PASSWD, "-R", "/tmp", "-l", "juan"],
])
def test_rechaza_root_dir_y_prefix(env, argv):
    _err(env, argv, "prohibida")


@pytest.mark.parametrize("g", ["root", "alias0"])
def test_rechaza_gid_0(env, g):
    _err(env, [USERADD, "-G", g, "pepe"], "GID 0")
    _err(env, [USERMOD, "-aG", g, "juan"], "GID 0")
    _err(env, [USERMOD, "-g", g, "juan"], "GID 0")
    _err(env, [GPASSWD, "-a", "juan", g], "GID 0")


@pytest.mark.parametrize("argv", [
    [USERMOD, "-aG", "devs", "root"], [USERDEL, "root"], [PASSWD, "-l", "root"], [GPASSWD, "-a", "root", "devs"],
    [USERADD, "root"], [USERMOD, "-L", "root"],
])
def test_rechaza_root(env, argv):
    _err(env, argv)


@pytest.mark.parametrize("nombre", ["Juan", "1abc", "a" * 33, "a b", "a;b", "", "juan$", "\N{LATIN SMALL LETTER N WITH TILDE}u", "a.b"])
def test_rechaza_nombres_invalidos(env, nombre):
    _err(env, [USERADD, nombre], "no valido")
    _err(env, [USERDEL, nombre])
    _err(env, [USERMOD, "-L", nombre])
    _err(env, [USERADD, "-G", nombre, "pepe"])


def test_acepta_nombre_de_32_caracteres(env):
    assert validar([USERADD, "a" * 32], env)["objetivo"] == "a" * 32


def test_rechaza_grupos_inexistentes(env):
    _err(env, [USERADD, "-G", "devs,noexiste", "pepe"], "no existe")
    _err(env, [USERMOD, "-aG", "noexiste", "juan"], "no existe")
    _err(env, [USERMOD, "-g", "noexiste", "juan"], "no existe")
    _err(env, [GPASSWD, "-a", "juan", "noexiste"], "no existe")


def test_rechaza_usuario_inexistente_y_alta_de_existente(env):
    _err(env, [USERMOD, "-L", "fantasma"], "no existe")
    _err(env, [USERADD, "juan"], "ya existe")
    _err(env, [USERADD, "devs"], "ya existe")  # el grupo privado chocaria


@pytest.mark.parametrize("argv", [
    [USERADD, "-M", "pepe"], [USERADD, "-d", "/tmp", "pepe"], [USERADD, "-r", "pepe"], [USERADD, "-U", "pepe"],
    [USERMOD, "-d", "/tmp", "juan"], [USERMOD, "-s", "/bin/sh", "juan"], [USERMOD, "-l", "x", "juan"],
    [USERDEL, "-f", "juan"], [USERDEL, "-rf", "juan"], [GPASSWD, "-A", "juan", "devs"], [GPASSWD, "-M", "juan", "devs"],
    [PASSWD, "-d", "juan"], [PASSWD, "-e", "juan"], [PASSWD, "-S", "juan"],
])
def test_rechaza_opciones_desconocidas(env, argv):
    _err(env, argv, "no permitida")


@pytest.mark.parametrize("argv", [
    [USERADD, "-c", "-x", "pepe"], [USERADD, "-s", "-x", "pepe"], [USERADD, "-G", "-x", "pepe"],
    [USERADD, "-G", "-devs", "pepe"],
    [USERMOD, "-aG", "-devs", "juan"], [USERMOD, "-L", "-juan"],
    [USERADD, "--", "-pepe"], [USERADD, "-m"], [USERDEL, "-juan"], [PASSWD, "-l", "-juan"],
    [GPASSWD, "-a", "-juan", "devs"], [GPASSWD, "-a", "juan", "-devs"],
    [USERADD, "-m", "--", "-m", "pepe"],
])
def test_rechaza_argumentos_que_empiezan_por_guion(env, argv):
    _err(env, argv)


@pytest.mark.parametrize("comentario", ["a:b", "a\nb", "a\rb", ":", "x" * 300, ""])
def test_rechaza_comentario_invalido(env, comentario):
    _err(env, [USERADD, "-c", comentario, "pepe"])


@pytest.mark.parametrize("argv", [
    [USERADD, "-c", "a\x00b", "pepe"], [USERADD, "-c", "a\x1bb[31m", "pepe"], [USERADD, "-c", "a\tb", "pepe"],
    [USERADD, "-c", "a\x7fb", "pepe"], [USERMOD, "-aG", "dev\x07s", "juan"], [USERDEL, "juan\n"],
    [USERADD, "-s", "/bin/bash\n", "pepe"],
])
def test_rechaza_caracteres_de_control(env, argv):
    _err(env, argv, "control")


def test_rechaza_shell_fuera_de_etc_shells(env):
    _err(env, [USERADD, "-s", "/bin/zsh", "pepe"], "shell")
    _err(env, [USERADD, "-s", "/usr/sbin/nologin", "pepe"], "shell")
    assert validar([USERADD, "-s", "/bin/sh", "pepe"], env)


@pytest.mark.parametrize("argv", [
    [PASSWD, "juan"], [PASSWD, "--", "juan"], [PASSWD, "-l", "-u", "juan"], [PASSWD, "-l"], [PASSWD],
    [PASSWD, "-l", "--", "juan", "ana"],
])
def test_passwd_solo_l_o_u(env, argv):
    _err(env, argv)


@pytest.mark.parametrize("argv", [
    [USERMOD, "-aG", "devs", "-L", "juan"], [USERMOD, "-aG", "devs", "-aG", "devs", "juan"],
    [USERMOD, "juan"], [USERMOD, "-L", "-U", "juan"], [USERADD, "-s", "/bin/sh", "-s", "/bin/sh", "pepe"],
    [USERADD, "-G", "devs,devs", "pepe"], [USERDEL, "-r", "-r", "juan"],
    [GPASSWD, "-a", "juan"], [GPASSWD, "-a", "juan", "devs", "extra"],
])
def test_rechaza_combinaciones_y_aridad_incorrecta(env, argv):
    _err(env, argv)


@pytest.mark.parametrize("argv", [
    [], "useradd pepe", None, [USERADD, 3], ["useradd", "pepe"], ["/bin/useradd", "pepe"], ["/usr/bin/sudo", "ls"],
    ["/usr/sbin/useradd ", "pepe"],
])
def test_rechaza_binarios_fuera_de_catalogo_o_argv_mal_formado(env, argv):
    _err(env, argv)


# --- objetivos humanos --------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    [USERMOD, "-L", "sshd"], [USERDEL, "-r", "sshd"], [PASSWD, "-l", "sshd"], [GPASSWD, "-a", "sshd", "devs"],
    [USERMOD, "-aG", "devs", "nobody"], [USERDEL, "nobody"],
])
def test_rechaza_uid_por_debajo_de_uid_min(env, argv):
    _err(env, argv, "cuenta humana")


def test_uid_min_configurable():
    e = entorno_falso([_u("bajo", 500), _u("alto", 5000)], [_g("devs", 2000)], uid_min=500)
    assert validar([USERMOD, "-L", "bajo"], e)
    e2 = entorno_falso([_u("bajo", 500)], [_g("devs", 2000)], uid_min=1000)
    _err(e2, [USERMOD, "-L", "bajo"], "cuenta humana")


@pytest.mark.parametrize("argv", [
    [USERDEL, "-r", "fuera"], [USERMOD, "-L", "fuera"], [PASSWD, "-l", "fuera"], [GPASSWD, "-a", "fuera", "devs"],
    [USERMOD, "-L", "raro"],
])
def test_rechaza_home_fuera_de_home(env, argv):
    _err(env, argv, "/home")


# --- admins -------------------------------------------------------------------------------------

@pytest.mark.parametrize("admin", ["admin1", "admin2"])  # miembro suplementario y por grupo primario
def test_rechaza_operaciones_sobre_cuentas_admin(env, admin):
    for argv in ([USERMOD, "-L", admin], [USERMOD, "-aG", "devs", admin], [USERDEL, "-r", admin],
                 [PASSWD, "-l", admin], [GPASSWD, "-d", admin, "devs"]):
        _err(env, argv, "admin")


def test_rechaza_operaciones_sobre_el_grupo_admin(env):
    _err(env, [USERADD, "-G", "bastionlx", "pepe"], "grupo de admins")
    _err(env, [USERMOD, "-aG", "devs,bastionlx", "juan"], "grupo de admins")
    _err(env, [USERMOD, "-g", "bastionlx", "juan"], "grupo de admins")
    _err(env, [GPASSWD, "-a", "juan", "bastionlx"], "grupo de admins")
    _err(env, [GPASSWD, "-d", "admin1", "bastionlx"])
    _err(env, [USERADD, "bastionlx"])


def test_grupo_admin_configurable():
    e = entorno_falso([_u("juan", 1000), _u("sec", 1001)], [_g("seg", 900, ["sec"]), _g("bastionlx", 901)],
                      grupo_admin="seg")
    _err(e, [USERMOD, "-L", "sec"], "admin")
    _err(e, [GPASSWD, "-a", "juan", "seg"], "grupo de admins")
    assert validar([GPASSWD, "-a", "juan", "bastionlx"], e)["severidad"] == "critico"  # privilegiado por defecto


# --- entorno real (solo lectura, ficheros temporales) -------------------------------------------

def test_entorno_real_lee_shells_y_uid_min(tmp_path):
    shells, defs = tmp_path / "shells", tmp_path / "login.defs"
    shells.write_text("# comentario\n/bin/bash\n/bin/sh\n\n")
    defs.write_text("# UID_MIN 5\nUID_MAX 60000\nUID_MIN\t\t 1200 # humano\n")
    e = entorno_real(ruta_shells=str(shells), ruta_login_defs=str(defs))
    assert set(e.shells()) == {"/bin/bash", "/bin/sh"} and e.uid_min() == 1200


def test_entorno_real_valores_por_defecto_si_faltan_ficheros(tmp_path):
    e = entorno_real(ruta_shells=str(tmp_path / "no"), ruta_login_defs=str(tmp_path / "no2"))
    assert e.uid_min() == 1000 and set(e.shells()) == set()


def test_entorno_real_usuarios_y_grupos_del_sistema():
    e = entorno_real(grupo_admin="grupo-que-no-existe-xyz")
    assert e.usuario("root")["uid"] == 0 and e.usuario("no-existe-xyz") is None
    assert e.grupo("root")["gid"] == 0 and e.grupo("no-existe-xyz") is None
    assert e.miembros_admin() == set()


def test_validar_no_usa_path_ni_modifica_argv(env):
    argv = [USERMOD, "-L", "juan"]
    copia = list(argv)
    validar(argv, env)
    assert argv == copia and catalogo._BINARIOS and all(b.startswith("/") for b in catalogo._BINARIOS)
