import functools
import os
import sqlite3
import threading

import pytest

from bastionlx.baseline import store
from bastionlx.bastionado import clave, credenciales, login, totp
from bastionlx.bastionado.login import ResultadoLogin

PW = "AAbb11!!xxyyzz"
SECRETO = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
UID = os.getuid()
T0 = 1_700_000_010  # reloj inyectado base (cada paso TOTP son 30 s)
FALLO = ResultadoLogin("fallo")


@functools.cache
def hash_prueba() -> str:
    return clave.hashear(PW)


def cod(ahora, delta=0):
    return totp.codigo(SECRETO, totp.contador_en(ahora) + delta)


def cod_malo(ahora):
    bueno = {cod(ahora, d) for d in (-2, -1, 0, 1, 2)}
    return next(c for c in ("000000", "111111", "222222") if c not in bueno)


@pytest.fixture
def entorno(tmp_path):
    d = tmp_path / "auth"
    d.mkdir()
    d.chmod(0o700)
    credenciales.guardar(d, "admin1", credenciales.Credencial(hash_prueba(), SECRETO, "2026", False), uid_esperado=UID)
    con = store.abrir(str(tmp_path / "bastionlx.db"))
    yield d, con, tmp_path
    con.close()


def intento(entorno, ahora, pw=PW, codigo=None, usuario="admin1", **kw):
    d, con, _ = entorno
    return login.verificar_login(con, d, usuario, pw, cod(ahora) if codigo is None else codigo, ahora,
                                 uid_esperado=UID, **kw)


def estado(con, usuario="admin1"):
    return store.leer_auth(con, usuario)


def mal(entorno, ahora):
    return intento(entorno, ahora, pw="Mala1234!!zzzz")


# ---------------------------------------------------------------- acierto y anti reutilizacion

def test_acierto(entorno):
    r = intento(entorno, T0)
    assert r == ResultadoLogin("ok", contador_totp=totp.contador_en(T0))
    assert estado(entorno[1]) == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0,
                                  "ultimo_paso_totp": totp.contador_en(T0)}


def test_mismo_codigo_dos_veces(entorno):
    assert intento(entorno, T0).resultado == "ok"
    assert intento(entorno, T0 + 1) == FALLO


def test_paso_anterior_al_ultimo_falla(entorno):
    assert intento(entorno, T0, codigo=cod(T0, 1)).resultado == "ok"
    assert intento(entorno, T0 + 1, codigo=cod(T0, 0)) == FALLO
    assert intento(entorno, T0 + 2, codigo=cod(T0, -1)) == FALLO


def test_paso_siguiente_funciona(entorno):
    assert intento(entorno, T0).resultado == "ok"
    r = intento(entorno, T0 + 1, codigo=cod(T0, 1))
    assert r.resultado == "ok" and r.contador_totp == totp.contador_en(T0) + 1


def test_clave_ok_codigo_mal_no_consume_paso(entorno):
    assert intento(entorno, T0, codigo=cod_malo(T0)) == FALLO
    assert estado(entorno[1])["ultimo_paso_totp"] == -1
    assert intento(entorno, T0).resultado == "ok"


def test_codigo_ok_clave_mal_no_consume_paso(entorno):
    assert mal(entorno, T0) == FALLO
    assert estado(entorno[1])["ultimo_paso_totp"] == -1
    assert estado(entorno[1])["fallos"] == 1
    assert intento(entorno, T0).resultado == "ok"  # el mismo codigo sigue valido


def test_tres_fallos_identicos_a_la_vista(entorno):
    a = intento(entorno, T0, codigo=cod_malo(T0))
    login.desbloquear(entorno[1], "admin1")
    b = mal(entorno, T0 + 1)
    login.desbloquear(entorno[1], "admin1")
    c = intento(entorno, T0 + 2, pw="Mala1234!!zzzz", codigo=cod_malo(T0))
    assert a == b == c == FALLO
    assert repr(a) == repr(b) == repr(c)


def test_clave_no_texto_y_codigo_raro(entorno):
    assert intento(entorno, T0, pw=None) == FALLO
    assert intento(entorno, T0 + 1, codigo=12345) == FALLO
    login.desbloquear(entorno[1], "admin1")
    assert intento(entorno, T0 + 2, codigo="12345") == FALLO


# ---------------------------------------------------------------- dos factores siempre

def espias(monkeypatch):
    llamadas = []
    real_c, real_t = clave.verificar, totp.verificar

    def vc(*a, **k):
        llamadas.append(("clave", a))
        return real_c(*a, **k)

    def vt(*a, **k):
        llamadas.append(("totp", a))
        return real_t(*a, **k)

    monkeypatch.setattr(clave, "verificar", vc)
    monkeypatch.setattr(totp, "verificar", vt)
    return llamadas


def test_se_evaluan_siempre_los_dos(entorno, monkeypatch):
    llamadas = espias(monkeypatch)
    mal(entorno, T0)
    assert [n for n, _ in llamadas] == ["clave", "totp"]
    llamadas.clear()
    intento(entorno, T0 + 1, codigo=cod_malo(T0))
    assert [n for n, _ in llamadas] == ["clave", "totp"]
    assert all(a[1] != login.HASH_RELLENO for n, a in llamadas if n == "clave")


def test_usuario_inexistente_y_fichero_invalido(entorno, monkeypatch):
    d, con, tmp = entorno
    (d / "roto.cred").write_bytes(b"{")
    (d / "roto.cred").chmod(0o600)
    llamadas = espias(monkeypatch)
    for usuario in ("nadie", "roto", "../x", "Mayus"):
        llamadas.clear()
        assert intento(entorno, T0, usuario=usuario) == FALLO
        assert ("clave", (PW, login.HASH_RELLENO)) in llamadas
    assert intento(entorno, T0, usuario="admin1", pw="Mala1234!!zzzz") == FALLO
    assert intento(entorno, T0 + 1, pw="Mala1234!!zzzz") == FALLO
    assert con.execute("SELECT usuario FROM auth_estado").fetchall() == [("admin1",)]
    # fichero invalido: nunca bloquea ni cuenta
    for i in range(5):
        assert intento(entorno, T0 + i, usuario="roto") == FALLO


def test_scrypt_ficticio_llega_a_hashlib(entorno, monkeypatch):
    llamadas = []
    real = hashlib_scrypt = clave.hashlib.scrypt

    def espia(*a, **k):
        llamadas.append(k.get("n"))
        return real(*a, **k)

    monkeypatch.setattr(clave.hashlib, "scrypt", espia)
    assert intento(entorno, T0, usuario="nadie") == FALLO
    assert llamadas == [clave.SCRYPT_N] and hashlib_scrypt is real


# ---------------------------------------------------------------- bloqueo

def test_tres_fallos_bloquean_5_minutos(entorno):
    assert mal(entorno, T0) == FALLO
    assert mal(entorno, T0 + 1) == FALLO
    r = mal(entorno, T0 + 2)
    assert r == ResultadoLogin("fallo", bloqueado_hasta=T0 + 2 + 300, nuevo_bloqueo=True)
    s = estado(entorno[1])
    assert (s["fallos"], s["bloqueos"], s["bloqueado_hasta"]) == (0, 1, T0 + 302)


def test_durante_el_bloqueo_no_se_evalua_nada(entorno, monkeypatch):
    for i in range(3):
        mal(entorno, T0 + i)
    llamadas = espias(monkeypatch)
    leidas = []
    real = credenciales.leer
    monkeypatch.setattr(credenciales, "leer", lambda *a, **k: leidas.append(a) or real(*a, **k))
    r = intento(entorno, T0 + 10)  # clave y codigo correctos
    assert r == ResultadoLogin("bloqueado", bloqueado_hasta=T0 + 302)
    assert llamadas == [] and leidas == []
    assert intento(entorno, T0 + 301).resultado == "bloqueado"
    s = estado(entorno[1])
    assert (s["fallos"], s["bloqueos"]) == (0, 1)  # los rechazados no cuentan


def test_pasado_el_bloqueo_se_vuelve_a_evaluar(entorno):
    for i in range(3):
        mal(entorno, T0 + i)
    assert intento(entorno, T0 + 302).resultado == "ok"


def test_escalera_5_min_1_hora_1_hora(entorno):
    t = T0
    for i in range(3):
        r = mal(entorno, t + i)
    assert r.bloqueado_hasta == t + 2 + 300
    t = r.bloqueado_hasta
    assert mal(entorno, t) == FALLO  # justo al vencer ya se evalua
    assert mal(entorno, t + 1) == FALLO
    r = mal(entorno, t + 2)
    assert r == ResultadoLogin("fallo", bloqueado_hasta=t + 2 + 3600, nuevo_bloqueo=True)
    t = r.bloqueado_hasta
    assert intento(entorno, t - 1).resultado == "bloqueado"
    for i in range(3):
        r = mal(entorno, t + i)
    assert r.bloqueado_hasta == t + 2 + 3600 and r.nuevo_bloqueo
    assert estado(entorno[1])["bloqueos"] == 3


def test_acierto_antes_de_3_pone_a_cero(entorno):
    mal(entorno, T0)
    mal(entorno, T0 + 1)
    assert intento(entorno, T0 + 2).resultado == "ok"
    s = estado(entorno[1])
    assert (s["fallos"], s["bloqueos"], s["bloqueado_hasta"]) == (0, 0, 0.0)
    assert mal(entorno, T0 + 3) == FALLO
    assert mal(entorno, T0 + 4) == FALLO  # vuelve a hacer falta contar 3 desde cero
    assert estado(entorno[1])["fallos"] == 2


def test_acierto_tras_bloqueo_reinicia_la_escalera(entorno):
    for i in range(3):
        mal(entorno, T0 + i)
    t = T0 + 400
    assert intento(entorno, t).resultado == "ok"
    assert estado(entorno[1])["bloqueos"] == 0
    for i in range(3):
        r = mal(entorno, t + 1 + i)
    assert r.bloqueado_hasta == t + 3 + 300


def test_desbloquear_y_reiniciar(entorno):
    d, con, _ = entorno
    assert intento(entorno, T0).resultado == "ok"
    for i in range(3):
        mal(entorno, T0 + 1 + i)
    assert login.estado_bloqueo(con, "admin1", T0 + 5).bloqueado
    login.desbloquear(con, "admin1")
    assert estado(con) == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0,
                           "ultimo_paso_totp": totp.contador_en(T0)}
    assert not login.estado_bloqueo(con, "admin1", T0 + 5).bloqueado
    mal(entorno, T0 + 6)
    login.reiniciar_estado(con, "admin1")
    assert estado(con) == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0, "ultimo_paso_totp": -1}
    assert intento(entorno, T0 + 7).resultado == "ok"  # el mismo codigo vale con el paso reiniciado


def test_desbloquear_no_crea_filas_ni_acepta_nombres_malos(entorno):
    con = entorno[1]
    login.desbloquear(con, "nadie")
    login.reiniciar_estado(con, "nadie")
    assert con.execute("SELECT COUNT(*) FROM auth_estado").fetchone() == (0,)
    with pytest.raises(credenciales.ErrorCredenciales):
        login.desbloquear(con, "../x")


def test_estado_bloqueo_solo_marcas(entorno):
    con = entorno[1]
    assert login.estado_bloqueo(con, "admin1", T0) == login.EstadoBloqueo(0, 0, 0.0, False)
    mal(entorno, T0)
    e = login.estado_bloqueo(con, "admin1", T0)
    assert e == login.EstadoBloqueo(1, 0, 0.0, False)
    assert set(e.__dataclass_fields__) == {"fallos", "bloqueos", "bloqueado_hasta", "bloqueado"}


# ---------------------------------------------------------------- reloj incoherente

@pytest.mark.parametrize("ahora", [-1, -1.5, float("nan"), float("inf"), None, "5", True])
def test_reloj_invalido_niega_sin_evaluar(entorno, monkeypatch, ahora):
    llamadas = espias(monkeypatch)
    r = login.verificar_login(entorno[1], entorno[0], "admin1", PW, "123456", ahora, uid_esperado=UID)
    assert r.resultado == "bloqueado" and llamadas == []
    assert login.estado_bloqueo(entorno[1], "admin1", ahora).bloqueado


def test_reloj_retrocede_sigue_bloqueado(entorno):
    for i in range(3):
        mal(entorno, T0 + i)
    assert intento(entorno, T0 - 100_000).resultado == "bloqueado"
    con = entorno[1]
    con.execute("UPDATE auth_estado SET bloqueado_hasta = ?", (T0 + 10 ** 9,))
    con.commit()
    assert intento(entorno, T0 + 1000).resultado == "bloqueado"


def test_paso_futuro_guardado_niega(entorno):
    assert intento(entorno, T0 + 3000).resultado == "ok"
    assert intento(entorno, T0).resultado == "fallo"  # el reloj retrocedio: ningun codigo vale


def test_fila_corrupta_niega_con_error(entorno):
    con = entorno[1]
    con.execute("INSERT INTO auth_estado VALUES ('admin1', 'x', 0, 0, -1)")
    con.commit()
    with pytest.raises(store.ErrorEstadoAuth):
        intento(entorno, T0)


# ---------------------------------------------------------------- concurrencia

def lanzar(entorno, n, fn):
    d, _, tmp = entorno
    resultados, errores = [], []
    barrera = threading.Barrier(n)

    def hilo():
        con = store.abrir(str(tmp / "bastionlx.db"))
        try:
            barrera.wait(10)
            resultados.append(fn(con, d))
        except BaseException as e:
            errores.append(e)
        finally:
            con.close()

    hilos = [threading.Thread(target=hilo) for _ in range(n)]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join(60)
    assert not errores
    return resultados


def test_concurrencia_mismo_codigo_solo_uno_gana(entorno):
    codigo = cod(T0)
    res = lanzar(entorno, 6, lambda con, d: login.verificar_login(con, d, "admin1", PW, codigo, T0, UID))
    # el que gana pone todo a cero; los demas reutilizan el codigo: nunca "ok" (acaban en fallo o bloqueo)
    assert [r.resultado for r in res].count("ok") == 1
    assert len(res) == 6


def test_concurrencia_fallos_no_saltan_el_bloqueo(entorno):
    res = lanzar(entorno, 7, lambda con, d: login.verificar_login(con, d, "admin1", "Mala1234!!zzzz", "000000", T0, UID))
    assert sorted(r.resultado for r in res) == ["bloqueado"] * 4 + ["fallo"] * 3
    assert sum(r.nuevo_bloqueo for r in res) == 1
    s = estado(entorno[1])
    assert (s["fallos"], s["bloqueos"], s["bloqueado_hasta"]) == (0, 1, T0 + 300)


def test_base_bloqueada_falla_cerrado(entorno):
    d, con, tmp = entorno
    otra = sqlite3.connect(str(tmp / "bastionlx.db"), isolation_level=None)
    otra.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(store.ErrorEstadoAuth):
            intento(entorno, T0, espera=0.2)
        with pytest.raises(store.ErrorEstadoAuth):
            login.desbloquear(con, "admin1", espera=0.2)
    finally:
        otra.execute("ROLLBACK")
        otra.close()
    assert intento(entorno, T0).resultado == "ok"  # nada quedo a medias


def test_base_corrupta_falla_cerrado(entorno):
    con = entorno[1]
    con.execute("DROP TABLE auth_estado")
    con.commit()
    with pytest.raises(store.ErrorEstadoAuth):
        intento(entorno, T0)


# ---------------------------------------------------------------- secretos

def test_ningun_secreto_en_la_base_ni_otros_ficheros(entorno):
    d, con, tmp = entorno
    codigos = [cod(T0 + 30 * i, d_) for i in range(3) for d_ in (-1, 0, 1)]
    intento(entorno, T0)
    mal(entorno, T0 + 1)
    intento(entorno, T0 + 2, codigo=cod_malo(T0))
    intento(entorno, T0 + 31)
    intento(entorno, T0 + 40, usuario="nadie")
    for i in range(3):
        mal(entorno, T0 + 50 + i)
    login.desbloquear(con, "admin1")
    con.commit()
    prohibidos = [PW.encode(), SECRETO.encode(), hash_prueba().encode(), hash_prueba().split("$")[-1].encode()]
    prohibidos += [c.encode() for c in codigos]
    vistos = 0
    for raiz, _, nombres in os.walk(tmp):
        for n in nombres:
            ruta = os.path.join(raiz, n)
            if ruta.endswith(".cred"):
                continue
            contenido = open(ruta, "rb").read()
            vistos += 1
            for p in prohibidos:
                assert p not in contenido
    assert vistos >= 1
    tablas = {f[0] for f in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "auth_estado" in tablas
    cols = [f[1] for f in con.execute("PRAGMA table_info(auth_estado)")]
    assert cols == ["usuario", "fallos", "bloqueos", "bloqueado_hasta", "ultimo_paso_totp"]
    assert con.execute("SELECT usuario FROM auth_estado").fetchall() == [("admin1",)]


def test_resultado_sin_secretos(entorno):
    r = intento(entorno, T0)
    assert set(r.__dataclass_fields__) == {"resultado", "bloqueado_hasta", "nuevo_bloqueo", "contador_totp"}
    with pytest.raises(Exception):
        r.resultado = "x"
    assert PW not in repr(r) and SECRETO not in repr(r)


# ---------------------------------------------------------------- esquema y migracion

def test_migracion_desde_fase3(tmp_path):
    ruta = str(tmp_path / "vieja.db")
    viejo = sqlite3.connect(ruta)
    viejo.executescript(store.ESQUEMA.split("CREATE TABLE IF NOT EXISTS auth_estado")[0])
    viejo.execute("INSERT INTO snapshots (tipo, creado, datos) VALUES ('baseline', 'ayer', '{}')")
    viejo.commit()
    assert "auth_estado" not in {f[0] for f in viejo.execute("SELECT name FROM sqlite_master")}
    viejo.close()
    con = store.abrir(ruta)
    assert con.execute("SELECT creado FROM snapshots").fetchall() == [("ayer",)]
    assert con.execute("SELECT COUNT(*) FROM auth_estado").fetchone() == (0,)
    con.close()
    con = store.abrir(ruta)  # idempotente
    store.escribir_auth(con, "a", 1, 0, 0.0, -1)
    con.commit()
    assert store.leer_auth(con, "a") == {"fallos": 1, "bloqueos": 0, "bloqueado_hasta": 0.0, "ultimo_paso_totp": -1}
    con.close()


def test_valores_por_defecto_de_la_tabla(tmp_path):
    con = store.abrir(str(tmp_path / "x.db"))
    con.execute("INSERT INTO auth_estado (usuario) VALUES ('u')")
    assert store.leer_auth(con, "u") == {"fallos": 0, "bloqueos": 0, "bloqueado_hasta": 0.0, "ultimo_paso_totp": -1}
    con.close()
