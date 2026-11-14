import json
import os

import pytest

from bastionlx.collectors import sudoers


def test_reglas_y_marcas(tmp_path):
    f = tmp_path / "sudoers"
    f.write_text(
        "# comentario\n\nDefaults env_reset\n"
        "root ALL=(ALL:ALL) ALL\n"
        "ana ALL=(ALL) NOPASSWD: /usr/bin/apt\n"
        "bob host=(root) /bin/ls, \\\n  /bin/cat\n"
        "#includedir /etc/sudoers.d\n"
    )
    d = tmp_path / "sudoers.d"
    d.mkdir()
    (d / "10-x").write_text("evil ALL=(ALL) NOPASSWD: ALL\n")
    r = sudoers.recolectar(str(f), str(d))
    reglas = {x["regla"]: x for x in r["reglas"]}
    assert len(r["reglas"]) == 5
    assert reglas["Defaults env_reset"]["directiva"] is True
    assert reglas["root ALL=(ALL:ALL) ALL"]["all"] is True
    assert reglas["root ALL=(ALL:ALL) ALL"]["nopasswd"] is False
    apt = reglas["ana ALL=(ALL) NOPASSWD: /usr/bin/apt"]
    assert apt["nopasswd"] and apt["all"] and apt["fichero"] == str(f)
    assert reglas["bob host=(root) /bin/ls,   /bin/cat"]["all"] is False
    malo = reglas["evil ALL=(ALL) NOPASSWD: ALL"]
    assert malo["fichero"] == str(d / "10-x") and malo["nopasswd"]
    assert r["errores"] == []
    json.dumps(r)


def test_ficheros_inexistentes(tmp_path):
    r = sudoers.recolectar(str(tmp_path / "no"), str(tmp_path / "nod"))
    assert r["reglas"] == []
    assert len(r["errores"]) == 2


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignora los permisos")
def test_permiso_denegado(tmp_path):
    f = tmp_path / "sudoers"
    f.write_text("root ALL=(ALL) ALL\n")
    d = tmp_path / "sudoers.d"
    d.mkdir()
    (d / "a").write_text("x ALL=(ALL) ALL\n")
    (d / "b").write_text("y ALL=(ALL) ALL\n")
    os.chmod(d / "a", 0)
    r = sudoers.recolectar(str(f), str(d))
    assert [x["regla"] for x in r["reglas"]] == ["root ALL=(ALL) ALL", "y ALL=(ALL) ALL"]
    assert len(r["errores"]) == 1 and "a" in r["errores"][0]
