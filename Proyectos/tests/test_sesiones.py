import hashlib
import sqlite3
import stat
import threading
from types import SimpleNamespace

import pytest

from bastionlx.baseline import store
from bastionlx.bastionado import sesiones
from bastionlx.bastionado.sesiones import ErrorSesion, ResultadoSesion, Sesion

T0 = 1_700_000_000.0
TTY = "/dev/pts/3"
CT = 1_700_000_000_123_456_789
UID = 1000
INACT = sesiones.INACTIVIDAD
MAX = sesiones.MAXIMO_ABSOLUTO


@pytest.fixture
def con(tmp_path):
    c = store.abrir(str(tmp_path / "bastionlx.db"))
    yield c
    c.close()


def cli(con, ahora=T0, usuario="admin1", uid=UID, tty=TTY, ct=CT, **kw):
    return sesiones.crear_sesion_cli(con, usuario, uid, tty, ct, ahora, **kw)


def val(con, ahora, usuario="admin1", uid=UID, tty=TTY, ct=CT, **kw):
    return sesiones.validar_sesion_cli(con, usuario, uid, tty, ct, ahora, **kw)


def filas(con):
    return con.execute("SELECT COUNT(*) FROM sesiones").fetchone()[0]


# ---------------------------------------------------------------- plazos

def test_valida_a_los_900_s_justos_y_caduca_despues(con):
    cli(con)
    assert val(con, T0 + INACT).estado == "valida"
    cli(con)
    r = val(con, T0 + INACT + 0.001)
    assert r == ResultadoSesion("caducada") and filas(con) == 0


def test_cada_validacion_renueva(con):
    cli(con)
    t = T0
    for _ in range(10):  # cada 10 minutos, 100 minutos en total
        t += 600
        r = val(con, t)
        assert r.estado == "valida" and r.sesion.ultima_actividad == t and r.sesion.creada == T0


def test_maximo_absoluto_aunque_se_use(con):
    cli(con)
    t = T0
    while t + 600 <= T0 + MAX:
        t += 600
        assert val(con, t).estado == "valida"
    assert val(con, T0 + MAX).estado == "valida"
    assert val(con, T0 + MAX + 1).estado == "caducada"


def test_tras_caducar_la_fila_desaparece(con):
    cli(con)
    assert val(con, T0 + INACT + 1).estado == "caducada"
    assert filas(con) == 0
    assert val(con, T0 + INACT + 2) == ResultadoSesion("inexistente")


@pytest.mark.parametrize("columna", ["ultima_actividad", "creada"])
def test_reloj_retrocede_caduca_y_borra(con, columna):
    cli(con)
    con.execute("UPDATE sesiones SET %s = ?" % columna, (T0 + 500,))
    con.commit()
    assert val(con, T0 + 100).estado == "caducada" and filas(con) == 0


def test_ultima_anterior_a_creada_caduca(con):
    cli(con)
    con.execute("UPDATE sesiones SET ultima_actividad = ?", (T0 - 5,))
    con.commit()
    assert val(con, T0 + 1).estado == "caducada" and filas(con) == 0


@pytest.mark.parametrize("malo", [None, "1700000000", float("nan"), float("inf"), float("-inf"), -1, True, b"1"])
def test_ahora_invalido_no_toca_la_base(con, malo):
    cli(con)
    token, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    antes = con.execute("SELECT * FROM sesiones ORDER BY id").fetchall()
    llamadas = [
        lambda: val(con, malo),
        lambda: cli(con, ahora=malo),
        lambda: sesiones.validar_sesion_token(con, token, malo),
        lambda: sesiones.crear_sesion_token(con, "admin1", UID, malo),
        lambda: sesiones.limpiar_caducadas(con, malo),
    ]
    for f in llamadas:
        with pytest.raises(ErrorSesion):
            f()
    assert con.execute("SELECT * FROM sesiones ORDER BY id").fetchall() == antes


@pytest.mark.parametrize("ina,mx", [(0, 10), (-1, 10), (10, 0), (True, 10), (10, float("nan")), ("9", 10)])
def test_plazos_invalidos(con, ina, mx):
    cli(con)
    with pytest.raises(ErrorSesion):
        val(con, T0, inactividad=ina, maximo=mx)
    with pytest.raises(ErrorSesion):
        sesiones.limpiar_caducadas(con, T0, inactividad=ina, maximo=mx)


def test_plazos_sobreescribibles(con):
    cli(con)
    assert val(con, T0 + 11, inactividad=10, maximo=100).estado == "caducada"


# ---------------------------------------------------------------- ligadura CLI

@pytest.mark.parametrize("cambio", [
    {"usuario": "otro"}, {"uid": UID + 1}, {"tty": "/dev/pts/4"}, {"ct": CT + 1},
])
def test_ligadura_cada_campo_por_separado(con, cambio):
    cli(con)
    assert val(con, T0 + 1, **cambio) == ResultadoSesion("inexistente")
    assert val(con, T0 + 2).estado == "valida"  # la de verdad no se ha tocado


def test_login_nuevo_sustituye_y_deja_una_fila(con):
    a = cli(con, T0)
    b = cli(con, T0 + 5)
    assert filas(con) == 1 and a.id != b.id and val(con, T0 + 6).sesion.id == b.id


def test_dos_terminales_independientes(con):
    cli(con)
    cli(con, tty="/dev/pts/9", ct=CT + 7)
    assert filas(con) == 2
    assert sesiones.revocar_sesion_cli(con, "admin1", UID, TTY, CT)
    assert val(con, T0 + 1).estado == "inexistente"
    assert val(con, T0 + 1, tty="/dev/pts/9", ct=CT + 7).estado == "valida"


def test_usuarios_distintos_misma_terminal(con):
    cli(con, usuario="uno", uid=1)
    cli(con, usuario="dos", uid=2)
    assert filas(con) == 2
    assert val(con, T0 + 1, usuario="uno", uid=1).estado == "valida"
    assert val(con, T0 + 1, usuario="dos", uid=2).estado == "valida"


def test_misma_ruta_otro_dispositivo_no_vale_y_no_se_borra(con):
    cli(con)
    assert val(con, T0 + 1, ct=CT + 1).estado == "inexistente"
    assert filas(con) == 1


@pytest.mark.parametrize("args", [
    {"usuario": "Mal Nombre"}, {"usuario": 5}, {"uid": True}, {"uid": -1}, {"uid": "1"},
    {"tty": ""}, {"tty": "pts/1"}, {"tty": "/dev/../etc/x"}, {"tty": None}, {"ct": 0}, {"ct": True},
])
def test_parametros_cli_invalidos(con, args):
    with pytest.raises(ErrorSesion):
        cli(con, **args)
    with pytest.raises(ErrorSesion):
        val(con, T0, **args)
    assert filas(con) == 0


def test_restringida_debe_ser_bool(con):
    with pytest.raises(ErrorSesion):
        cli(con, restringida=1)


# ---------------------------------------------------------------- identidad_terminal

def falso(modo=stat.S_IFCHR | 0o620, ctime=CT):
    return lambda ruta: SimpleNamespace(st_mode=modo, st_ctime_ns=ctime)


def test_identidad_terminal_valida():
    assert sesiones.identidad_terminal("/dev/pts/0", falso()) == ("/dev/pts/0", CT)


@pytest.mark.parametrize("ruta", [
    "/tmp/pts/0", "dev/pts/0", "/dev/../etc/passwd", "/dev/pts/0\x00x", "/dev/" + "a" * 60, "/dev/",
    None, 5, b"/dev/pts/0", "/dev/pts/0\n", "/dev/pts/ 0",
])
def test_identidad_terminal_rutas_malas(ruta):
    llamado = []
    with pytest.raises(ErrorSesion) as e:
        sesiones.identidad_terminal(ruta, lambda r: llamado.append(r))
    assert llamado == [] and str(e.value) == "terminal no identificable"


@pytest.mark.parametrize("modo", [stat.S_IFREG | 0o600, stat.S_IFDIR | 0o700, stat.S_IFLNK, stat.S_IFBLK])
def test_identidad_terminal_no_es_dispositivo_de_caracteres(modo):
    with pytest.raises(ErrorSesion):
        sesiones.identidad_terminal("/dev/pts/0", falso(modo))


def test_identidad_terminal_fallos_de_stat_sin_datos():
    def roto(ruta):
        raise FileNotFoundError(2, "No such file", ruta)

    with pytest.raises(ErrorSesion) as e:
        sesiones.identidad_terminal("/dev/pts/77", roto)
    assert "pts" not in str(e.value) and "No such" not in str(e.value) and e.value.__cause__ is None
    for ct in (0, -1, "1", True, None):
        with pytest.raises(ErrorSesion):
            sesiones.identidad_terminal("/dev/pts/0", falso(ctime=ct))


def test_identidad_terminal_real_dev_null():
    tty, ct = sesiones.identidad_terminal("/dev/null")
    assert tty == "/dev/null" and ct > 0


# ---------------------------------------------------------------- token

def todos_los_bytes(raiz):
    return b"".join(p.read_bytes() for p in raiz.rglob("*") if p.is_file())


def test_token_solo_se_guarda_su_sha256(con, tmp_path):
    token, s = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    assert isinstance(token, str) and len(token) >= 43 and s.tty == ""
    guardado = con.execute("SELECT token_hash FROM sesiones").fetchone()[0]
    assert guardado == hashlib.sha256(token.encode()).hexdigest()
    con.commit()
    sesiones.validar_sesion_token(con, token, T0 + 1)
    con.close()
    datos = todos_los_bytes(tmp_path)
    assert token.encode() not in datos and datos  # tambien en el WAL o journal si los hubiera


def test_token_valida_y_renueva(con):
    token, s = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    r = sesiones.validar_sesion_token(con, token, T0 + 300)
    assert r.estado == "valida" and r.sesion.id == s.id and r.sesion.usuario == "admin1"
    assert r.sesion.ultima_actividad == T0 + 300 and r.sesion.uid == UID


@pytest.mark.parametrize("malo", [
    "", "abc", "A" * 19, "A" * 129, "x" * 43, "a b" * 10, "a" * 42 + "\n", "\xe9" * 30, None, 5, b"x" * 43, "a/b" * 15,
])
def test_token_malo_es_inexistente(con, malo):
    sesiones.crear_sesion_token(con, "admin1", UID, T0)
    assert sesiones.validar_sesion_token(con, malo, T0 + 1) == ResultadoSesion("inexistente")
    assert sesiones.revocar_sesion_token(con, malo) is False
    assert filas(con) == 1


def test_token_mal_formado_no_toca_la_base(con):
    con.close()  # una conexion cerrada fallaria si se intentara usar
    assert sesiones.validar_sesion_token(con, "no es token", T0) == ResultadoSesion("inexistente")


def test_token_de_cli_y_tty_no_validan(con):
    cli(con)
    assert sesiones.validar_sesion_token(con, TTY, T0 + 1).estado == "inexistente"
    assert sesiones.validar_sesion_token(con, "A" * 43, T0 + 1).estado == "inexistente"
    # una fila de CLI jamas casa por token_hash, aunque alguien conociera un hash
    h = hashlib.sha256(b"B" * 43).hexdigest()
    con.execute("UPDATE sesiones SET token_hash = ?", (h,))
    con.commit()
    assert sesiones.validar_sesion_token(con, "B" * 43, T0 + 1).estado == "inexistente"


def test_token_de_otro_usuario_da_su_propia_sesion(con):
    t1, _ = sesiones.crear_sesion_token(con, "uno", 1, T0)
    t2, _ = sesiones.crear_sesion_token(con, "dos", 2, T0)
    assert sesiones.validar_sesion_token(con, t1, T0 + 1).sesion.usuario == "uno"
    assert sesiones.validar_sesion_token(con, t2, T0 + 1).sesion.usuario == "dos"


def test_una_sola_sesion_de_token_por_usuario(con):
    t1, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    t2, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0 + 1)
    assert t1 != t2 and filas(con) == 1
    assert sesiones.validar_sesion_token(con, t1, T0 + 2) == ResultadoSesion("inexistente")
    assert sesiones.validar_sesion_token(con, t2, T0 + 2).estado == "valida"


def test_token_y_cli_conviven(con):
    cli(con)
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    assert filas(con) == 2
    assert val(con, T0 + 1).estado == "valida"
    assert sesiones.validar_sesion_token(con, t, T0 + 1).estado == "valida"


def test_token_plazos(con):
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    assert sesiones.validar_sesion_token(con, t, T0 + INACT).estado == "valida"
    assert sesiones.validar_sesion_token(con, t, T0 + 2 * INACT + 0.5).estado == "caducada"
    assert filas(con) == 0
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    x = T0
    while x + 600 <= T0 + MAX:
        x += 600
        assert sesiones.validar_sesion_token(con, t, x).estado == "valida"
    assert sesiones.validar_sesion_token(con, t, T0 + MAX + 1).estado == "caducada"
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    con.execute("UPDATE sesiones SET ultima_actividad = ?", (T0 + 50,))
    con.commit()
    assert sesiones.validar_sesion_token(con, t, T0 + 10).estado == "caducada"


# ---------------------------------------------------------------- restringida

def test_restringida_se_guarda_y_se_conserva(con):
    assert cli(con).restringida is False
    s = cli(con, restringida=True)
    assert s.restringida is True
    r = val(con, T0 + 10)
    assert r.sesion.restringida is True
    assert val(con, T0 + 20).sesion.restringida is True
    t, st = sesiones.crear_sesion_token(con, "otro", 5, T0, restringida=True)
    assert st.restringida and sesiones.validar_sesion_token(con, t, T0 + 1).sesion.restringida


# ---------------------------------------------------------------- revocar y limpiar

def test_revocar_cli_solo_esa_terminal(con):
    cli(con)
    cli(con, tty="/dev/pts/9")
    assert sesiones.revocar_sesion_cli(con, "admin1", UID, TTY, CT) is True
    assert sesiones.revocar_sesion_cli(con, "admin1", UID, TTY, CT) is False
    assert sesiones.revocar_sesion_cli(con, "admin1", UID + 1, "/dev/pts/9", CT) is False  # no es la suya
    assert filas(con) == 1


def test_revocar_token(con):
    t1, _ = sesiones.crear_sesion_token(con, "uno", 1, T0)
    t2, _ = sesiones.crear_sesion_token(con, "dos", 2, T0)
    assert sesiones.revocar_sesion_token(con, t1) is True
    assert sesiones.revocar_sesion_token(con, t1) is False
    assert sesiones.validar_sesion_token(con, t2, T0 + 1).estado == "valida"


def test_revocar_todas(con):
    cli(con)
    cli(con, tty="/dev/pts/9")
    sesiones.crear_sesion_token(con, "admin1", UID, T0)
    cli(con, usuario="otro", uid=2)
    assert sesiones.revocar_todas(con, "admin1") == 3
    assert sesiones.revocar_todas(con, "admin1") == 0
    assert filas(con) == 1 and val(con, T0 + 1, usuario="otro", uid=2).estado == "valida"
    with pytest.raises(ErrorSesion):
        sesiones.revocar_todas(con, "x; DROP")


def test_limpiar_caducadas_solo_las_vencidas(con):
    cli(con, T0, tty="/dev/pts/1")                      # vieja por inactividad
    cli(con, T0 + 5000, tty="/dev/pts/2")               # viva
    cli(con, T0 + 5000, tty="/dev/pts/3")               # futura (reloj incoherente)
    con.execute("UPDATE sesiones SET creada = ?, ultima_actividad = ? WHERE tty = '/dev/pts/3'",
                (T0 + 99999, T0 + 99999))
    con.commit()
    cli(con, T0, tty="/dev/pts/4")                      # vieja por maximo, usada hace poco
    con.execute("UPDATE sesiones SET ultima_actividad = ? WHERE tty = '/dev/pts/4'", (T0 + MAX + 10,))
    con.commit()
    ahora = T0 + MAX + 20
    con.execute("UPDATE sesiones SET ultima_actividad = ? WHERE tty = '/dev/pts/2'", (ahora - 10,))
    con.commit()
    assert sesiones.limpiar_caducadas(con, ahora) == 3
    restantes = [f[0] for f in con.execute("SELECT tty FROM sesiones")]
    assert restantes == ["/dev/pts/2"]


def test_limpiar_caducadas_en_el_limite(con):
    cli(con)
    assert sesiones.limpiar_caducadas(con, T0 + INACT) == 0
    assert sesiones.limpiar_caducadas(con, T0 + INACT + 0.001) == 1


# ---------------------------------------------------------------- fallo cerrado

def test_base_bloqueada_falla_cerrado(con, tmp_path):
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    cli(con)
    otra = sqlite3.connect(str(tmp_path / "bastionlx.db"), isolation_level=None)
    otra.execute("BEGIN IMMEDIATE")
    try:
        llamadas = [
            lambda: val(con, T0 + 1, espera=0.1),
            lambda: sesiones.validar_sesion_token(con, t, T0 + 1, espera=0.1),
            lambda: cli(con, T0 + 1, espera=0.1),
            lambda: sesiones.crear_sesion_token(con, "admin1", UID, T0 + 1, espera=0.1),
            lambda: sesiones.revocar_todas(con, "admin1", espera=0.1),
            lambda: sesiones.revocar_sesion_cli(con, "admin1", UID, TTY, CT, espera=0.1),
            lambda: sesiones.revocar_sesion_token(con, t, espera=0.1),
            lambda: sesiones.limpiar_caducadas(con, T0, espera=0.1),
        ]
        for f in llamadas:
            with pytest.raises(store.ErrorEstadoAuth) as e:
                f()
            assert str(e.value) == "estado de autenticacion no disponible"
    finally:
        otra.execute("ROLLBACK")
        otra.close()
    assert val(con, T0 + 2).estado == "valida"


@pytest.mark.parametrize("sql", [
    "UPDATE sesiones SET uid = 'x'",
    "UPDATE sesiones SET creada = 'ayer'",
    "UPDATE sesiones SET restringida = 7",
    "UPDATE sesiones SET restringida = 'si'",
    "UPDATE sesiones SET token_hash = 'abc'",  # fila de CLI con hash
    "UPDATE sesiones SET tty_ctime_ns = 'x'",
    "UPDATE sesiones SET creada = 1e999",
])
def test_fila_corrupta_no_concede(con, sql):
    cli(con)
    con.execute("PRAGMA ignore_check_constraints = 1")
    con.execute(sql)
    con.commit()
    with pytest.raises(store.ErrorEstadoAuth):
        val(con, T0 + 1)
    assert filas(con) == 1


def test_fila_de_token_corrupta_no_concede(con):
    t, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    con.execute("UPDATE sesiones SET uid = 1.5")
    con.commit()
    with pytest.raises(store.ErrorEstadoAuth):
        sesiones.validar_sesion_token(con, t, T0 + 1)
    con.execute("UPDATE sesiones SET uid = 1, usuario = 'Mal Usuario'")
    con.commit()
    with pytest.raises(store.ErrorEstadoAuth):
        sesiones.validar_sesion_token(con, t, T0 + 1)


def test_transaccion_ya_abierta_falla_cerrado(con):
    con.execute("BEGIN")
    with pytest.raises(store.ErrorEstadoAuth):
        val(con, T0)
    con.rollback()


# ---------------------------------------------------------------- concurrencia

def test_concurrencia_crear_misma_terminal_deja_una_fila(tmp_path):
    ruta = str(tmp_path / "bastionlx.db")
    store.abrir(ruta).close()
    errores = []
    barrera = threading.Barrier(8)

    def hilo(i):
        c = store.abrir(ruta)
        try:
            barrera.wait()
            for k in range(5):
                sesiones.crear_sesion_cli(c, "admin1", UID, TTY, CT, T0 + i + k)
        except Exception as e:  # noqa: BLE001
            errores.append(e)
        finally:
            c.close()

    hs = [threading.Thread(target=hilo, args=(i,)) for i in range(8)]
    [h.start() for h in hs]
    [h.join() for h in hs]
    assert errores == []
    c = store.abrir(ruta)
    assert filas(c) == 1
    c.close()


def test_concurrencia_validar_la_misma_sesion(tmp_path):
    ruta = str(tmp_path / "bastionlx.db")
    c0 = store.abrir(ruta)
    cli(c0)
    t, _ = sesiones.crear_sesion_token(c0, "admin1", UID, T0)
    c0.close()
    resultados, errores = [], []
    barrera = threading.Barrier(8)

    def hilo(i):
        c = store.abrir(ruta)
        try:
            barrera.wait()
            for k in range(5):
                resultados.append(val(c, T0 + 10).estado)  # mismo reloj: uno menor seria "reloj retrocede"
                resultados.append(sesiones.validar_sesion_token(c, t, T0 + 10).estado)
        except Exception as e:  # noqa: BLE001
            errores.append(e)
        finally:
            c.close()

    hs = [threading.Thread(target=hilo, args=(i,)) for i in range(8)]
    [h.start() for h in hs]
    [h.join() for h in hs]
    assert errores == [] and set(resultados) == {"valida"} and len(resultados) == 80
    c = store.abrir(ruta)
    assert filas(c) == 2
    c.close()


# ---------------------------------------------------------------- secretos

def test_repr_str_y_excepciones_sin_secretos(con):
    token, s = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    h = hashlib.sha256(token.encode()).hexdigest()
    r = sesiones.validar_sesion_token(con, token, T0 + 1)
    textos = [repr(s), str(s), repr(r), str(r), repr(r.sesion), str(ResultadoSesion("caducada"))]
    for malo in (token, "B" * 43, T0 - 1):
        try:
            sesiones.validar_sesion_token(con, token, "x" + str(token))
        except ErrorSesion as e:
            textos += [str(e), repr(e)]
    con.execute("UPDATE sesiones SET uid = 'x'")
    con.commit()
    try:
        sesiones.validar_sesion_token(con, token, T0 + 2)
    except store.ErrorEstadoAuth as e:
        textos += [str(e), repr(e)]
    for t in textos:
        assert token not in t and h not in t
    assert "token" not in repr(s) and "hash" not in repr(s)


def test_resultado_incoherente_rechazado():
    for args in (("valida",), ("caducada", object()), ("otro",)):
        with pytest.raises(ErrorSesion):
            ResultadoSesion(*args)


def test_dataclasses_inmutables(con):
    s = cli(con)
    with pytest.raises(Exception):
        s.usuario = "otro"
    assert isinstance(s, Sesion)


# ---------------------------------------------------------------- migracion y esquema

def test_migracion_base_sin_tabla_sesiones(tmp_path):
    ruta = str(tmp_path / "vieja.db")
    c = sqlite3.connect(ruta)
    c.executescript(store.ESQUEMA.split("CREATE TABLE IF NOT EXISTS sesiones")[0])  # esquema del bloque 4.2
    c.execute("INSERT INTO auth_estado (usuario, fallos) VALUES ('admin1', 2)")
    c.execute("INSERT INTO snapshots (tipo, creado, datos) VALUES ('baseline', 'x', '{}')")
    c.commit()
    assert not c.execute("SELECT name FROM sqlite_master WHERE name = 'sesiones'").fetchall()
    c.close()
    n = store.abrir(ruta)
    assert n.execute("SELECT name FROM sqlite_master WHERE name = 'sesiones'").fetchall()
    assert n.execute("SELECT usuario, fallos FROM auth_estado").fetchall() == [("admin1", 2)]
    assert n.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 1
    cli(n)
    n.close()
    n = store.abrir(ruta)  # reabrir no pierde ni duplica nada
    assert filas(n) == 1
    n.close()


def test_esquema_columnas_e_indices(con):
    cols = {f[1]: f for f in con.execute("PRAGMA table_info(sesiones)")}
    assert list(cols) == ["id", "usuario", "uid", "tty", "tty_ctime_ns", "token_hash", "restringida",
                          "creada", "ultima_actividad"]
    assert cols["token_hash"][3] == 0 and cols["restringida"][4] == "0"
    unicos = [i[1] for i in con.execute("PRAGMA index_list(sesiones)") if i[2] == 1]
    assert len(unicos) == 2
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO sesiones (usuario, uid, tty, tty_ctime_ns, creada, ultima_actividad) "
                    "VALUES ('a', 1, '/dev/x', 1, 1, 1), ('a', 1, '/dev/x', 1, 1, 1)")
    con.rollback()


# ---------------------------------------------------------------- renovar=False

def ultima(con):
    return con.execute("SELECT ultima_actividad FROM sesiones").fetchone()[0]


def test_renovar_false_cli_valida_sin_modificar_ultima_actividad(con):
    cli(con)
    r = val(con, T0 + 600, renovar=False)
    assert r.estado == "valida" and r.sesion.ultima_actividad == T0 and ultima(con) == T0
    assert val(con, T0 + 600).sesion.ultima_actividad == T0 + 600  # por defecto renueva
    assert ultima(con) == T0 + 600


def test_renovar_false_token_valida_sin_modificar_ultima_actividad(con):
    token, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    r = sesiones.validar_sesion_token(con, token, T0 + 600, renovar=False)
    assert r.estado == "valida" and ultima(con) == T0
    assert sesiones.validar_sesion_token(con, token, T0 + 600).sesion.ultima_actividad == T0 + 600
    assert ultima(con) == T0 + 600


def test_renovar_false_sigue_caducando_y_borrando(con):
    cli(con)
    assert val(con, T0 + INACT + 1, renovar=False) == ResultadoSesion("caducada") and filas(con) == 0
    token, _ = sesiones.crear_sesion_token(con, "admin1", UID, T0)
    assert sesiones.validar_sesion_token(con, token, T0 + MAX + 1, renovar=False).estado == "caducada"
    assert filas(con) == 0
    cli(con)  # reloj incoherente: ultima_actividad en el futuro
    assert val(con, T0 - 5, renovar=False).estado == "caducada" and filas(con) == 0


def test_renovar_debe_ser_bool(con):
    cli(con)
    with pytest.raises(ErrorSesion):
        val(con, T0, renovar=0)


def test_renovar_sesion_renueva_una_vez_y_respeta_plazos(con):
    s = cli(con)
    r = sesiones.renovar_sesion(con, s.id, T0 + 600)
    assert r.estado == "valida" and r.sesion.ultima_actividad == T0 + 600 and ultima(con) == T0 + 600
    assert sesiones.renovar_sesion(con, s.id, T0 + 600 + INACT + 1) == ResultadoSesion("caducada")
    assert filas(con) == 0
    assert sesiones.renovar_sesion(con, s.id, T0) == ResultadoSesion("inexistente")
    with pytest.raises(ErrorSesion):
        sesiones.renovar_sesion(con, "1", T0)
