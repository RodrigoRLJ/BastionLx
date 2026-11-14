import json
import os

from bastionlx.collectors import usuarios

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "ana:x:1000:1000:Ana,,,:/home/ana:/bin/zsh\n"
)
GROUP = "root:x:0:\nsudo:x:27:ana,root\nana:x:1000:\n"


def _preparar(tmp_path, passwd=PASSWD):
    p, g, s = tmp_path / "passwd", tmp_path / "group", tmp_path / "shadow"
    p.write_text(passwd)
    g.write_text(GROUP)
    s.write_text("root:$6$HASHSECRETO:19000:0:99999:7:::\n")
    os.chmod(s, 0o640)
    os.utime(s, (1_700_000_000, 1_700_000_000))
    return str(p), str(g), str(s)


def test_caso_normal(tmp_path):
    p, g, s = _preparar(tmp_path)
    r = usuarios.recolectar(p, g, s)
    assert [u["nombre"] for u in r["usuarios"]] == ["root", "ana"]
    assert r["usuarios"][1] == {
        "nombre": "ana", "uid": 1000, "gid": 1000,
        "gecos": "Ana,,,", "home": "/home/ana", "shell": "/bin/zsh",
    }
    assert r["grupos"][1] == {"nombre": "sudo", "gid": 27, "miembros": ["ana", "root"]}
    assert r["shadow"]["permisos"] == "0640"
    assert r["shadow"]["mtime"] == 1_700_000_000
    assert r["errores"] == []
    # serializable y sin rastro del contenido de shadow
    assert "HASHSECRETO" not in json.dumps(r)


def test_usuario_nuevo_uid_cero(tmp_path):
    p, g, s = _preparar(tmp_path, PASSWD + "backdoor:x:0:0::/root:/bin/sh\n")
    r = usuarios.recolectar(p, g, s)
    con_uid_cero = [u["nombre"] for u in r["usuarios"] if u["uid"] == 0]
    assert con_uid_cero == ["backdoor", "root"]


def test_ficheros_ausentes(tmp_path):
    r = usuarios.recolectar(
        str(tmp_path / "a"), str(tmp_path / "b"), str(tmp_path / "c")
    )
    assert r["usuarios"] == [] and r["grupos"] == []
    assert r["shadow"] == {"existe": False}
    assert len(r["errores"]) == 3
    json.dumps(r)
