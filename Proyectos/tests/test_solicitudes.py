import ast
import os
import sqlite3
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado.solicitudes import (
    ANTIGUEDAD_MAXIMA, ESTADOS, Solicitudes, TransicionInvalida, TRANSICIONES, hash_argv,
)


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
    ("fallida", "ejecutada"), ("incierta", "ejecutando"),
    ("pendiente", "caducada"), ("caducada", "ejecutando"), ("caducada", "rechazada"),  # ya no existe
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


def test_estado_caducada_no_existe(sol):
    assert "caducada" not in TRANSICIONES and "caducada" not in ESTADOS
    i = nueva(sol)
    with pytest.raises(sqlite3.IntegrityError):  # el CHECK del esquema tampoco lo admite
        sol._con().execute("UPDATE solicitudes SET estado = 'caducada' WHERE id = ?", (i,))


def test_plazo_por_defecto_7_dias(sol):
    s = sol.obtener(nueva(sol))
    assert ANTIGUEDAD_MAXIMA == timedelta(days=7)
    assert s["caduca"] == (datetime(2026, 1, 8, 12, 0, tzinfo=timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def test_aprobar_vencida_sin_leerla_falla(sol, reloj):
    i = nueva(sol)
    reloj.avanzar(days=8)
    assert not sol.pasar_a_ejecutando(i, "admin")  # nadie la ha leido (sigue pendiente), pero caduca > ahora falla
    assert sol.obtener(i)["estado"] == "rechazada"  # el primer acceso la rechaza


def test_aprobar_de_hace_6_dias_funciona(sol, reloj):
    i = nueva(sol)
    reloj.avanzar(days=6)
    assert sol.pasar_a_ejecutando(i, "admin")


def test_antiguedad_configurable(tmp_path, reloj):
    corta = Solicitudes(str(tmp_path / "c2.db"), reloj=reloj, antiguedad_maxima=timedelta(minutes=5))
    vigente, vencida = nueva(corta), nueva(corta)
    reloj.avanzar(minutes=4)
    assert corta.pasar_a_ejecutando(vigente, "admin")
    reloj.avanzar(minutes=2)
    assert not corta.pasar_a_ejecutando(vencida, "admin")
    s = corta.obtener(vencida)
    assert s["estado"] == "rechazada" and s["decidida_por"] == "sistema"
    assert s["resultado"] == "rechazada automaticamente: mas de 5 minutos pendiente"
    assert corta.obtener(vigente)["estado"] == "ejecutando"


# --- rechazo automatico de vencidas (rechazar_vencidas, disparada por obtener/listar) -------------

def _con_callback(tmp_path, reloj, callback=None):
    llamadas = []

    def registrar(s):
        llamadas.append(s)
        if callback:
            callback(s)
    return Solicitudes(str(tmp_path / "r.db"), reloj=reloj, al_rechazar_auto=registrar), llamadas


def _estado_crudo(sol, i):
    return sol._con().execute("SELECT estado FROM solicitudes WHERE id = ?", (i,)).fetchone()[0]


@pytest.mark.parametrize("acceso", ["obtener", "listar", "listar_pendiente", "argv_integro"])
def test_pendiente_de_8_dias_se_rechaza_al_acceder(tmp_path, reloj, acceso):
    sol, llamadas = _con_callback(tmp_path, reloj)
    i = nueva(sol)
    reloj.avanzar(days=8)
    assert _estado_crudo(sol, i) == "pendiente"  # nada la ha tocado todavia
    if acceso == "obtener":
        s = sol.obtener(i)
    elif acceso == "listar":
        (s,) = sol.listar()
    else:
        if acceso == "listar_pendiente":
            assert sol.listar("pendiente") == []
        else:
            sol.argv_integro(i)
        assert _estado_crudo(sol, i) == "rechazada"
        s = sol.obtener(i)
    assert s["estado"] == "rechazada" and s["decidida_por"] == "sistema"
    assert s["decidida"] == reloj().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    assert s["resultado"] == "rechazada automaticamente: mas de 7 dias pendiente"
    assert [c["id"] for c in llamadas] == [i] and llamadas[0]["estado"] == "rechazada"


def test_pendiente_de_6_dias_no_se_rechaza(tmp_path, reloj):
    sol, llamadas = _con_callback(tmp_path, reloj)
    i = nueva(sol)
    reloj.avanzar(days=6)
    assert sol.obtener(i)["estado"] == "pendiente" and [s["id"] for s in sol.listar("pendiente")] == [i]
    assert llamadas == [] and sol.rechazar_vencidas() == []


def test_rechazar_vencidas_devuelve_las_actualizadas(sol, reloj):
    a, b = nueva(sol), nueva(sol)
    reloj.avanzar(days=3)
    c = nueva(sol)
    reloj.avanzar(days=5)
    afectadas = sol.rechazar_vencidas()
    assert [s["id"] for s in afectadas] == [a, b]
    assert all(s["estado"] == "rechazada" and s["decidida_por"] == "sistema" for s in afectadas)
    assert _estado_crudo(sol, c) == "pendiente"
    assert sol._rechazar_vencidas() == []  # alias interno, ya no queda nada que rechazar


def test_no_toca_ejecutando_ni_estados_finales(tmp_path, reloj):
    sol, llamadas = _con_callback(tmp_path, reloj)
    ids = {e: nueva(sol) for e in ("ejecutando", "ejecutada", "fallida", "incierta", "rechazada")}
    for e, i in ids.items():
        if e == "rechazada":
            assert sol.transicionar(i, "pendiente", "rechazada", por="admin", resultado="no")
            continue
        assert sol.pasar_a_ejecutando(i, "admin")
        if e == "incierta":
            assert sol.transicionar(i, "ejecutando", "incierta")
        elif e != "ejecutando":
            assert sol.transicionar(i, "ejecutando", e, resultado="r")
    antes = sol._con().execute("SELECT * FROM solicitudes ORDER BY id").fetchall()
    reloj.avanzar(days=30)
    sol.listar()
    assert sol._con().execute("SELECT * FROM solicitudes ORDER BY id").fetchall() == antes
    assert llamadas == [] and sol.obtener(ids["rechazada"])["decidida_por"] == "admin"


def test_segunda_lectura_no_repite_el_callback(tmp_path, reloj):
    sol, llamadas = _con_callback(tmp_path, reloj)
    i = nueva(sol)
    reloj.avanzar(days=8)
    primera = sol.obtener(i)
    reloj.avanzar(days=1)
    sol.listar()
    assert sol.obtener(i) == primera and len(llamadas) == 1


def test_callback_una_vez_por_solicitud_rechazada(tmp_path, reloj):
    sol, llamadas = _con_callback(tmp_path, reloj)
    vencidas = [nueva(sol) for _ in range(3)]
    reloj.avanzar(days=2)
    vigente = nueva(sol)
    reloj.avanzar(days=6)
    sol.listar()
    sol.listar()
    assert sorted(c["id"] for c in llamadas) == vencidas and vigente not in [c["id"] for c in llamadas]


def test_callback_que_falla_no_interrumpe_el_acceso(tmp_path, reloj, capsys):
    def falla(s):
        raise RuntimeError("log roto")
    sol, llamadas = _con_callback(tmp_path, reloj, falla)
    i, j = nueva(sol), nueva(sol)
    reloj.avanzar(days=8)
    assert [s["estado"] for s in sol.listar()] == ["rechazada", "rechazada"]
    assert len(llamadas) == 2 and sol.obtener(j)["estado"] == "rechazada"
    err = capsys.readouterr().err
    assert f"#{i}" in err and "log roto" in err


def test_callback_que_relee_no_se_repite(tmp_path, reloj):
    """El callback del buzon vuelve a listar (estado del usuario): no rechaza ni avisa dos veces."""
    llamadas = []
    sol = Solicitudes(str(tmp_path / "re.db"), reloj=reloj, al_rechazar_auto=lambda s: llamadas.append(sol.listar()))
    nueva(sol)
    reloj.avanzar(days=8)
    sol.listar()
    assert len(llamadas) == 1 and llamadas[0][0]["estado"] == "rechazada"


def test_rechazo_respeta_otra_decision_previa(tmp_path, reloj):
    ruta = str(tmp_path / "cc.db")
    sol, otro = Solicitudes(ruta, reloj=reloj), Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    reloj.avanzar(days=8)
    assert otro.transicionar(i, "pendiente", "rechazada", por="admin", resultado="a mano")
    assert sol.rechazar_vencidas() == [] and sol.obtener(i)["decidida_por"] == "admin"


def test_nadie_fuera_de_solicitudes_llama_a_rechazar_vencidas():
    raiz = Path(__file__).resolve().parent.parent / "src"
    propio = raiz / "bastionlx" / "bastionado" / "solicitudes.py"
    usos = []
    for ruta in sorted(raiz.rglob("*.py")):
        if ruta == propio:
            continue
        texto = ruta.read_text()
        for nodo in ast.walk(ast.parse(texto)):
            nombre = getattr(nodo, "attr", None) or getattr(nodo, "id", None)
            if nombre in ("rechazar_vencidas", "_rechazar_vencidas"):
                usos.append(f"{ruta}:{nodo.lineno}")
        if "rechazar_vencidas" in texto:
            usos.append(f"{ruta}: texto")
    assert usos == []


def test_doble_aprobacion_dos_hilos(tmp_path, reloj):
    ruta = str(tmp_path / "h.db")
    sol = Solicitudes(ruta, reloj=reloj)
    i = nueva(sol)
    barrera = threading.Barrier(2)
    resultados = []

    def aprobar(nombre):
        propio = Solicitudes(ruta, reloj=reloj)  # conexion propia del hilo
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
