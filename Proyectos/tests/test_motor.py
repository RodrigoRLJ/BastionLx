import copy

import pytest

from bastionlx.rules import motor


def _u(nombre, uid, gid):
    return {"nombre": nombre, "uid": uid, "gid": gid, "gecos": "", "home": "/", "shell": "/bin/sh"}


def _regla(texto, fichero="/etc/sudoers", nopasswd=False, todo=False, directiva=False):
    return {"fichero": fichero, "regla": texto, "directiva": directiva, "nopasswd": nopasswd, "all": todo}


BASE = {
    "usuarios": {
        "usuarios": [_u("root", 0, 0), _u("ana", 1000, 1000)],
        "grupos": [
            {"nombre": "root", "gid": 0, "miembros": []},
            {"nombre": "sudo", "gid": 27, "miembros": []},
            {"nombre": "adm", "gid": 4, "miembros": []},
            {"nombre": "docker", "gid": 998, "miembros": []},
            {"nombre": "ana", "gid": 1000, "miembros": []},
        ],
        "shadow": {"existe": True, "permisos": "0640", "uid": 0, "gid": 42, "mtime": 0},
        "errores": [],
    },
    "sudoers": {"reglas": [_regla("root ALL=(ALL) ALL", todo=True)], "errores": []},
    "procesos": {"procesos": [], "errores": []},
}


def _cambiar(fn):
    estado = copy.deepcopy(BASE)
    fn(estado)
    return motor.comparar(estado, BASE)


def _reglas(hallazgos, severidad=None):
    return {h["regla"] for h in hallazgos if severidad in (None, h["severidad"])}


def test_sin_cambios():
    assert motor.comparar(copy.deepcopy(BASE), BASE) == []


def test_usuario_nuevo_uid0():
    h = _cambiar(lambda e: e["usuarios"]["usuarios"].append(_u("toor", 0, 0)))
    assert "USR-UID0-NUEVO" in _reglas(h, motor.CRITICO)


def test_usuario_existente_pasa_a_uid0():
    def f(e):
        e["usuarios"]["usuarios"][1]["uid"] = 0
    assert "USR-UID0-CAMBIO" in _reglas(_cambiar(f), motor.CRITICO)


def test_sudoers_nopasswd_y_all_son_criticos():
    def f(e):
        e["sudoers"]["reglas"] += [
            _regla("ana ALL=(ALL) ALL", "/etc/sudoers.d/a", todo=True),
            _regla("bob host=NOPASSWD: /bin/ls", "/etc/sudoers.d/b", nopasswd=True),
        ]
    h = _cambiar(f)
    assert [x["regla"] for x in h] == ["SUDO-NOPASSWD-ALL", "SUDO-NOPASSWD-ALL"]
    assert all(x["severidad"] == motor.CRITICO for x in h)


def test_sudoers_nueva_sin_nopasswd_ni_all_es_sospechosa():
    h = _cambiar(lambda e: e["sudoers"]["reglas"].append(_regla("ana host=/bin/ls", "/etc/sudoers.d/a")))
    assert _reglas(h) == {"SUDO-NUEVA"} and h[0]["severidad"] == motor.SOSPECHOSO


def test_shadow_mas_abierto():
    def f(e):
        e["usuarios"]["shadow"]["permisos"] = "0644"
    assert "SHADOW-PERMISOS" in _reglas(_cambiar(f), motor.CRITICO)


def test_shadow_mas_restrictivo_no_alerta():
    def f(e):
        e["usuarios"]["shadow"]["permisos"] = "0600"
    assert _cambiar(f) == []


def test_gid_primario_pasa_a_grupo_privilegiado():
    def f(e):
        e["usuarios"]["usuarios"][1]["gid"] = 27
    assert "USR-GID-PRIV" in _reglas(_cambiar(f), motor.CRITICO)


def test_grupo_existente_pasa_a_gid0():
    def f(e):
        e["usuarios"]["grupos"][4]["gid"] = 0
    assert "GRP-GID0" in _reglas(_cambiar(f), motor.CRITICO)


def test_grupo_privilegiado_gana_miembros():
    def f(e):
        e["usuarios"]["grupos"][1]["miembros"] = ["ana"]
    h = _cambiar(f)
    assert {"GRP-MIEMBROS-PRIV", "USR-GRUPO-PRIV"} <= _reglas(h, motor.CRITICO)


def test_usuario_movido_a_grupo_con_mas_privilegios():
    base = copy.deepcopy(BASE)
    base["usuarios"]["grupos"][2]["miembros"] = ["ana"]  # ana en adm
    actual = copy.deepcopy(base)
    actual["usuarios"]["grupos"][2]["miembros"] = []
    actual["usuarios"]["grupos"][3]["miembros"] = ["ana"]  # ahora en docker
    h = motor.comparar(actual, base)
    assert any(x["regla"] == "USR-GRUPO-PRIV" and "docker" in x["detalle"] for x in h)


def test_miembro_en_grupo_no_privilegiado_no_alerta():
    def f(e):
        e["usuarios"]["grupos"][4]["miembros"] = ["root"]
    assert _cambiar(f) == []


def test_usuario_y_grupo_nuevos_no_privilegiados_son_sospechosos():
    def f(e):
        e["usuarios"]["usuarios"].append(_u("bob", 1001, 1001))
        e["usuarios"]["grupos"].append({"nombre": "bob", "gid": 1001, "miembros": []})
    h = _cambiar(f)
    assert _reglas(h) == {"USR-NUEVO", "GRP-NUEVO"}
    assert all(x["severidad"] == motor.SOSPECHOSO for x in h)


@pytest.mark.parametrize("grupo", ["staff", "kvm", "libvirt", "systemd-journal", "bastionlx"])
def test_grupos_privilegiados_nuevos_son_criticos(grupo):
    def f(e):
        e["usuarios"]["grupos"].append({"nombre": grupo, "gid": 990, "miembros": ["ana"]})
    assert {"GRP-MIEMBROS-PRIV", "USR-GRUPO-PRIV"} <= _reglas(_cambiar(f), motor.CRITICO)


def test_grupo_admin_configurable_es_critico():
    actual = copy.deepcopy(BASE)
    actual["usuarios"]["grupos"].append({"nombre": "seguridad", "gid": 990, "miembros": ["ana"]})
    assert "GRP-MIEMBROS-PRIV" not in _reglas(motor.comparar(actual, BASE))
    assert "GRP-MIEMBROS-PRIV" in _reglas(motor.comparar(actual, BASE, grupo_admin="seguridad"), motor.CRITICO)
    assert motor.es_privilegiado("seguridad", "seguridad") and not motor.es_privilegiado("seguridad")


def test_procesos_sospechosos_solo_se_marcan():
    def f(e):
        e["procesos"]["procesos"] = [
            {"pid": 10, "nombre": "x", "exe": "/tmp/x", "exe_en_tmp": True, "exe_borrado": False},
            {"pid": 11, "nombre": "x", "exe": "/tmp/x", "exe_en_tmp": True, "exe_borrado": False},
            {"pid": 12, "nombre": "y", "exe": "/usr/bin/y (deleted)", "exe_en_tmp": False, "exe_borrado": True},
            {"pid": 13, "nombre": "z", "exe": "/usr/bin/z", "exe_en_tmp": False, "exe_borrado": False},
        ]
    h = _cambiar(f)
    assert _reglas(h, motor.SOSPECHOSO) == {"PROC-EXE-TMP", "PROC-EXE-BORRADO"}
    assert len(h) == 2  # los dos pids del mismo exe se agrupan


def test_huella_estable_y_ordenacion():
    def f(e):
        e["usuarios"]["usuarios"] += [_u("bob", 1001, 1001), _u("toor", 0, 0)]
    h1, h2 = _cambiar(f), _cambiar(f)
    assert [x["huella"] for x in h1] == [x["huella"] for x in h2]
    assert len({x["huella"] for x in h1}) == len(h1)
    severidades = [x["severidad"] for x in h1]
    assert severidades[-1] == motor.SOSPECHOSO and set(severidades[:-1]) == {motor.CRITICO}
