import json

from bastionlx.collectors import procesos


def _p(pid, exe, name="x", user="ana", cmd=None):
    return {"pid": pid, "name": name, "username": user, "exe": exe, "cmdline": cmd or [exe or name]}


def test_marcas():
    def fuente():
        return [
            _p(3, "/tmp/miner", cmd=["/tmp/miner", "-o", "pool"]),
            _p(1, "/usr/sbin/init", user="root"),
            _p(2, "/dev/shm/a"),
            _p(4, "/var/tmp/b"),
            _p(5, "/usr/bin/foo (deleted)"),
            _p(6, "/tmp/z (deleted)"),
            _p(7, None, name="kthreadd", cmd=[]),
            _p(8, "/tmpfoo/bar"),
        ]

    r = procesos.recolectar(fuente)
    por_pid = {p["pid"]: p for p in r["procesos"]}
    assert [p["pid"] for p in r["procesos"]] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert por_pid[3] == {
        "pid": 3, "ppid": None, "nombre": "x", "usuario": "ana", "exe": "/tmp/miner",
        "cmdline": ["/tmp/miner", "-o", "pool"], "exe_en_tmp": True, "exe_borrado": False,
        "create_time": None,
    }
    assert not por_pid[1]["exe_en_tmp"] and not por_pid[1]["exe_borrado"]
    assert por_pid[2]["exe_en_tmp"] and por_pid[4]["exe_en_tmp"]
    assert por_pid[5]["exe_borrado"] and not por_pid[5]["exe_en_tmp"]
    assert por_pid[6]["exe_borrado"] and por_pid[6]["exe_en_tmp"]
    assert por_pid[7]["exe"] is None and not por_pid[7]["exe_borrado"]
    assert not por_pid[8]["exe_en_tmp"]
    assert r["errores"] == []
    json.dumps(r)


def test_fuente_que_falla():
    def fuente():
        yield _p(1, "/bin/a")
        raise RuntimeError("boom")

    r = procesos.recolectar(fuente)
    assert len(r["procesos"]) == 1
    assert r["errores"] == ["procesos: boom"]


def test_fuente_real():
    r = procesos.recolectar()
    assert r["procesos"]
    json.dumps(r)
