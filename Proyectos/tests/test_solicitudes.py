import os
import sqlite3
import stat
import threading
from datetime import datetime, timedelta, timezone

import pytest

from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado.solicitudes import Solicitudes, TransicionInvalida, TRANSICIONES, hash_argv


class Reloj:
    def __init__(self):
        self.t = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def avanzar(self, **kw):
        self.t += timedelta(**kw)


@pytest.fixture
def reloj():
    return Reloj()


@pytest.fixture
def sol(tmp_path, reloj):
    return Solicitudes(str(tmp_path / "b.db"), reloj=reloj)


ARGV = ["/usr/sbin/usermod", "-aG", "sudo", "--", "ana"]


def nueva(sol):
    return sol.crear("operacion", 1001, "ana", "critico", argv=ARGV, efecto={"huellas": ["x"]})


def test_crear_y_esquema(sol):
    i = nueva(sol)
    s = sol.obtener(i)
    assert s["estado"] == "pendiente" and s["argv"] == ARGV and s["efecto"] == {"huellas": ["x"]}
    assert s["hash_argv"] == hash_argv(ARGV) and len(s["hash_argv"]) == 64
    assert s["creada"].endswith("Z") and s["caduca"] > s["creada"]
    assert sol.argv_integro(i)


def test_tipo_proceso_sin_argv(sol):
    i = sol.crear("proceso", 0, "root", "sospechoso")
    s = sol.obtener(i)
    assert s["argv"] is None and s["hash_argv"] is None and not sol.argv_integro(i)
    with pytest.raises(ValueError):
        sol.crear("otro", 1, "x", "normal")
    with pytest.raises(ValueError):
        sol.crear("operacion", 1, "x", "alta")


def test_hash_argv_cambia_con_argv():
    assert hash_argv(["a", "b"]) == hash_argv(["a", "b"])
    assert hash_argv(["a", "b"]) != hash_argv(["a", "c"])
    assert hash_argv(["ab"]) != hash_argv(["a", "b"])


def test_hash_manipulado_detectado(tmp_path, reloj):
    ruta = str(tmp_path / "b.db")
    sol = Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    con = sqlite3.connect(ruta)
    con.execute("UPDATE solicitudes SET argv = ? WHERE id = ?", ('["/usr/sbin/userdel","ana"]', i))
    con.commit()
    assert not sol.argv_integro(i)


@pytest.mark.parametrize("desde,a", [(d, a) for d, v in TRANSICIONES.items() for a in v])
def test_transiciones_validas(sol, desde, a):
    i = nueva(sol)
    camino = {"pendiente": [], "ejecutando": ["ejecutando"], "incierta": ["ejecutando", "incierta"]}
    if desde in camino:
        actual = "pendiente"
        for paso in camino[desde]:
            assert sol.transicionar(i, actual, paso, por="admin")
            actual = paso
    else:
        pytest.skip("estados finales sin salidas")
    assert sol.transicionar(i, desde, a, por="admin", resultado="r")
    assert sol.obtener(i)["estado"] == a


@pytest.mark.parametrize("desde,a", [
    ("pendiente", "ejecutada"), ("pendiente", "incierta"), ("ejecutando", "pendiente"),
    ("ejecutando", "rechazada"), ("ejecutada", "pendiente"), ("rechazada", "ejecutando"),
    ("caducada", "ejecutando"), ("fallida", "ejecutada"), ("incierta", "ejecutando"),
])
def test_transiciones_invalidas(sol, desde, a):
    i = nueva(sol)
    with pytest.raises(TransicionInvalida):
        sol.transicionar(i, desde, a)
    assert sol.obtener(i)["estado"] == "pendiente"


def test_transicion_desde_estado_incorrecto_devuelve_false(sol):
    i = nueva(sol)
    assert sol.transicionar(i, "pendiente", "rechazada", por="admin")
    assert not sol.transicionar(i, "pendiente", "ejecutando", por="admin")
    assert sol.obtener(i)["estado"] == "rechazada"


def test_caducidad_configurable_y_reloj(tmp_path, reloj):
    sol = Solicitudes(str(tmp_path / "c.db"), reloj=reloj)
    i = nueva(sol)
    reloj.avanzar(minutes=59)
    assert sol.caducar_vencidas() == []
    reloj.avanzar(minutes=2)
    assert not sol.pasar_a_ejecutando(i, "admin")  # vencida: no se puede aprobar aunque siga pendiente
    assert sol.obtener(i)["estado"] == "pendiente"
    assert sol.caducar_vencidas() == [i]
    assert sol.obtener(i)["estado"] == "caducada"

    corta = Solicitudes(str(tmp_path / "c2.db"), reloj=reloj, caducidad=timedelta(minutes=5))
    j = nueva(corta)
    reloj.avanzar(minutes=6)
    assert not corta.pasar_a_ejecutando(j, "admin")


def test_doble_aprobacion_dos_hilos(tmp_path, reloj):
    ruta = str(tmp_path / "h.db")
    sol = Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    barrera = threading.Barrier(2)
    resultados = []

    def aprobar(nombre):
        propio = Solicitudes(ruta, reloj=reloj)  # conexión propia del hilo
        barrera.wait()
        resultados.append(propio.pasar_a_ejecutando(i, nombre))
        propio.cerrar()

    hilos = [threading.Thread(target=aprobar, args=(n,)) for n in ("a", "b")]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    assert sorted(resultados) == [False, True]
    assert sol.obtener(i)["estado"] == "ejecutando"


def test_doble_aprobacion_misma_instancia_conexion_por_hilo(sol):
    i = nueva(sol)
    barrera = threading.Barrier(4)
    resultados = []

    def aprobar():
        barrera.wait()
        resultados.append(sol.pasar_a_ejecutando(i, "x"))

    hilos = [threading.Thread(target=aprobar) for _ in range(4)]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    assert resultados.count(True) == 1


def test_incierta_solo_con_funcion_explicita(tmp_path, reloj):
    ruta = str(tmp_path / "i.db")
    sol = Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    assert sol.pasar_a_ejecutando(i, "admin")
    reloj.avanzar(hours=5)
    # abrir y reconsultar no cambian nada
    store.abrir(ruta).close()
    assert sol.obtener(i)["estado"] == "ejecutando"
    reloj_antes = timedelta(minutes=10)
    assert sol.marcar_inciertas(reloj_antes) == [i]
    assert sol.obtener(i)["estado"] == "incierta"
    # el admin la resuelve
    assert sol.transicionar(i, "incierta", "fallida", por="admin")


def test_incierta_respeta_plazo(sol, reloj):
    i = nueva(sol)
    sol.pasar_a_ejecutando(i, "admin")
    reloj.avanzar(minutes=5)
    assert sol.marcar_inciertas(timedelta(minutes=10)) == []
    reloj.avanzar(minutes=6)
    assert sol.marcar_inciertas(timedelta(minutes=10)) == [i]


def test_abrir_no_escribe(tmp_path, reloj):
    ruta = str(tmp_path / "a.db")
    sol = Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    sol.pasar_a_ejecutando(i, "admin")
    reloj.avanzar(days=1)
    antes = sqlite3.connect(ruta).execute("SELECT * FROM solicitudes").fetchall()
    con = store.abrir(ruta)
    con.close()
    despues = sqlite3.connect(ruta).execute("SELECT * FROM solicitudes").fetchall()
    assert antes == despues and despues[0][8] == "ejecutando"


def test_abrir_crea_tabla_solicitudes(tmp_path):
    con = store.abrir(str(tmp_path / "n.db"))
    assert con.execute("SELECT count(*) FROM solicitudes").fetchone() == (0,)


def modo(ruta):
    return stat.S_IMODE(os.stat(ruta).st_mode)


def test_permisos_0600_con_umask_abierto(tmp_path):
    anterior = os.umask(0)
    try:
        store.abrir(str(tmp_path / "x.db")).close()
        Solicitudes(str(tmp_path / "y.db"))
        auditlog.LogAuditoria(str(tmp_path / "a.log")).registrar({"regla": "R"})
    finally:
        os.umask(anterior)
    assert modo(tmp_path / "x.db") == 0o600
    assert modo(tmp_path / "y.db") == 0o600
    assert modo(tmp_path / "a.log") == 0o600


def test_log_concurrente_no_bifurca_cadena(tmp_path):
    ruta = str(tmp_path / "c.log")
    n_hilos, por_hilo = 6, 15
    barrera = threading.Barrier(n_hilos)

    def escribir(k):
        log = auditlog.LogAuditoria(ruta)
        barrera.wait()
        for j in range(por_hilo):
            log.registrar({"regla": "R", "detalle": f"{k}-{j}"})

    hilos = [threading.Thread(target=escribir, args=(k,)) for k in range(n_hilos)]
    [h.start() for h in hilos]
    [h.join() for h in hilos]
    assert auditlog.verificar(ruta) == (True, None, None)
    with open(ruta) as f:
        assert len(f.readlines()) == n_hilos * por_hilo


def test_log_corrupto_sigue_fallando(tmp_path):
    ruta = tmp_path / "k.log"
    ruta.write_text("basura\n")
    with pytest.raises(ValueError):
        auditlog.LogAuditoria(str(ruta)).registrar({"regla": "R"})
