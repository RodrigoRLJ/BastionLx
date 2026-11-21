import functools
import json
import os
import stat

import pytest

from bastionlx.bastionado import clave, credenciales
from bastionlx.bastionado.credenciales import Credencial, ErrorCredenciales

PW = "AAbb11!!xxyyzz"
SECRETO = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
UID = os.getuid()


@functools.cache
def hash_prueba() -> str:
    return clave.hashear(PW)


def cred(**cambios):
    datos = dict(clave=hash_prueba(), secreto=SECRETO, alta="2026-11-16T10:00:00+00:00", debe_cambiar=True)
    datos.update(cambios)
    return Credencial(**datos)


@pytest.fixture
def dir_auth(tmp_path):
    d = tmp_path / "auth"
    d.mkdir()
    d.chmod(0o700)
    return d


def guardar(d, usuario="admin1", c=None, **kw):
    credenciales.guardar(d, usuario, c or cred(), uid_esperado=UID, **kw)


def leer(d, usuario="admin1", uid=UID):
    return credenciales.leer(d, usuario, uid_esperado=uid)


def escribir_crudo(d, contenido, modo=0o600, usuario="admin1"):
    ruta = d / (usuario + ".cred")
    ruta.write_bytes(contenido if isinstance(contenido, bytes) else json.dumps(contenido).encode())
    ruta.chmod(modo)
    return ruta


def datos_validos(**cambios):
    d = {"version": 1, "clave": hash_prueba(), "secreto": SECRETO, "alta": "2026", "debe_cambiar": False}
    d.update(cambios)
    return d


def test_ida_y_vuelta_con_modos_aun_con_umask_0(dir_auth):
    antes = os.umask(0)
    try:
        guardar(dir_auth)
    finally:
        os.umask(antes)
    ruta = dir_auth / "admin1.cred"
    assert stat.S_IMODE(ruta.stat().st_mode) == 0o600
    assert stat.S_IMODE(dir_auth.stat().st_mode) == 0o700
    assert leer(dir_auth) == cred()
    assert os.listdir(dir_auth) == ["admin1.cred"]


def test_alta_numerica(dir_auth):
    guardar(dir_auth, c=cred(alta=1700000000))
    assert leer(dir_auth).alta == 1700000000


def test_existente_sin_reemplazar_falla_y_no_se_toca(dir_auth):
    guardar(dir_auth)
    antes = (dir_auth / "admin1.cred").read_bytes()
    with pytest.raises(ErrorCredenciales):
        guardar(dir_auth, c=cred(secreto="KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU"))
    assert (dir_auth / "admin1.cred").read_bytes() == antes
    assert os.listdir(dir_auth) == ["admin1.cred"]


def test_reemplazar_sustituye_sin_temporales(dir_auth):
    guardar(dir_auth)
    nuevo = cred(secreto="KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU", debe_cambiar=False)
    guardar(dir_auth, c=nuevo, reemplazar=True)
    assert leer(dir_auth) == nuevo
    assert os.listdir(dir_auth) == ["admin1.cred"]
    assert stat.S_IMODE((dir_auth / "admin1.cred").stat().st_mode) == 0o600


def test_fallo_a_mitad_no_deja_temporales(dir_auth, monkeypatch):
    def falla(fd):
        raise OSError("disco")

    monkeypatch.setattr(os, "fsync", falla)
    for reemplazar in (False, True):
        with pytest.raises(ErrorCredenciales):
            guardar(dir_auth, reemplazar=reemplazar)
    assert os.listdir(dir_auth) == []


def test_fallo_al_publicar_no_deja_temporales(dir_auth, monkeypatch):
    def falla(*a, **k):
        raise OSError("x")

    monkeypatch.setattr(os, "replace", falla)
    with pytest.raises(ErrorCredenciales):
        guardar(dir_auth, reemplazar=True)
    assert os.listdir(dir_auth) == []


def test_guardar_rechaza_credencial_invalida(dir_auth):
    for mala in (cred(secreto="abc"), cred(clave="scrypt$x"), cred(debe_cambiar="si"), "texto", None):
        with pytest.raises(ErrorCredenciales):
            credenciales.guardar(dir_auth, "admin1", mala, uid_esperado=UID)
    assert os.listdir(dir_auth) == []


def test_directorio_enlace_simbolico(tmp_path, dir_auth):
    guardar(dir_auth)
    enlace = tmp_path / "enlace"
    enlace.symlink_to(dir_auth)
    with pytest.raises(ErrorCredenciales):
        leer(enlace)
    with pytest.raises(ErrorCredenciales):
        guardar(enlace, usuario="otro")


@pytest.mark.parametrize("modo", [0o755, 0o750, 0o770, 0o500, 0o701])
def test_directorio_modo_distinto(dir_auth, modo):
    guardar(dir_auth)
    dir_auth.chmod(modo)
    try:
        with pytest.raises(ErrorCredenciales):
            leer(dir_auth)
        with pytest.raises(ErrorCredenciales):
            guardar(dir_auth, usuario="otro")
    finally:
        dir_auth.chmod(0o700)


def test_directorio_inexistente_o_no_directorio(tmp_path):
    with pytest.raises(ErrorCredenciales):
        leer(tmp_path / "no")
    f = tmp_path / "f"
    f.write_text("x")
    with pytest.raises(ErrorCredenciales):
        leer(f)


def test_dueno_distinto(dir_auth):
    guardar(dir_auth)
    otro = UID + 1
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth, uid=otro)
    with pytest.raises(ErrorCredenciales):
        credenciales.guardar(dir_auth, "otro", cred(), uid_esperado=otro)


def test_dueno_de_fichero_distinto_con_directorio_valido(dir_auth, monkeypatch):
    guardar(dir_auth)
    real = os.fstat

    class Falso:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, n):
            return UID + 5 if n == "st_uid" and stat.S_ISREG(self._st.st_mode) else getattr(self._st, n)

    monkeypatch.setattr(os, "fstat", lambda fd: Falso(real(fd)))
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


def test_fichero_enlace_simbolico(dir_auth):
    destino = escribir_crudo(dir_auth, datos_validos(), usuario="real")
    (dir_auth / "admin1.cred").symlink_to(destino)
    with pytest.raises(ErrorCredenciales) as e:
        leer(dir_auth)
    assert not e.value.no_existe
    (dir_auth / "colgante.cred").symlink_to(dir_auth / "nada")
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth, "colgante")


@pytest.mark.parametrize("modo", [0o640, 0o644, 0o400, 0o660, 0o700, 0o601])
def test_fichero_modo_distinto(dir_auth, modo):
    escribir_crudo(dir_auth, datos_validos(), modo=modo)
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


def test_fichero_con_enlace_duro(dir_auth):
    guardar(dir_auth)
    os.link(dir_auth / "admin1.cred", dir_auth / "copia.cred")
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


def test_fichero_no_regular(dir_auth):
    (dir_auth / "admin1.cred").mkdir()
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)
    os.mkfifo(dir_auth / "fifo.cred", 0o600)
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth, "fifo")  # no se cuelga: se abre sin bloquear y fstat lo rechaza


def test_fichero_demasiado_grande(dir_auth):
    relleno = datos_validos(alta="x")
    crudo = json.dumps(relleno).encode() + b" " * 5000
    escribir_crudo(dir_auth, crudo)
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


@pytest.mark.parametrize("contenido", [
    b"", b"{", b"no es json", b"\xff\xfe", b"[]", b"null", b"[" * 3000,
    json.dumps({"version": 1}).encode(),
])
def test_json_corrupto(dir_auth, contenido):
    escribir_crudo(dir_auth, contenido)
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


@pytest.mark.parametrize("cambios", [
    {"version": 2}, {"version": 0}, {"version": "1"}, {"version": True}, {"version": 1.0},
    {"clave": 5}, {"clave": None}, {"secreto": 5}, {"alta": None}, {"alta": [1]}, {"alta": True},
    {"alta": "a" * 65}, {"alta": chr(233)}, {"debe_cambiar": 1}, {"debe_cambiar": "true"},
    {"clave": "scrypt$1$2"}, {"clave": "bcrypt$" + "x" * 40}, {"clave": "x" * 600},
    {"secreto": "abc"}, {"secreto": "jbswy3dpehpk3pxpjbswy3dpehpk3pxp"}, {"secreto": SECRETO + "="},
    {"secreto": "A" * 15}, {"secreto": "1" * 32}, {"extra": 1},
])
def test_campos_invalidos(dir_auth, cambios):
    escribir_crudo(dir_auth, datos_validos(**cambios))
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


def test_falta_un_campo(dir_auth):
    d = datos_validos()
    del d["secreto"]
    escribir_crudo(dir_auth, d)
    with pytest.raises(ErrorCredenciales):
        leer(dir_auth)


def test_sin_fichero_es_distinguible(dir_auth):
    with pytest.raises(ErrorCredenciales) as e:
        leer(dir_auth)
    assert e.value.no_existe is True
    escribir_crudo(dir_auth, b"{", usuario="roto")
    with pytest.raises(ErrorCredenciales) as e2:
        leer(dir_auth, "roto")
    assert e2.value.no_existe is False


@pytest.mark.parametrize("nombre", [
    "", "..", ".", "a/b", "../x", "/etc/passwd", "a\x00b", "a.b", "Admin", "ADMIN1", "a" * 33,
    "1abc", "a b", "a\n", ".oculto", "a\\b", None, 5, b"admin1",
])
def test_nombres_rechazados_sin_tocar_disco(dir_auth, nombre, monkeypatch):
    def prohibido(*a, **k):
        raise AssertionError("toco el disco")

    for f in ("open", "lstat", "unlink", "link", "replace", "rename"):
        monkeypatch.setattr(os, f, prohibido)
    for fn in (lambda: credenciales.guardar(dir_auth, nombre, cred(), uid_esperado=UID),
               lambda: credenciales.leer(dir_auth, nombre, uid_esperado=UID),
               lambda: credenciales.existe(dir_auth, nombre),
               lambda: credenciales.borrar(dir_auth, nombre, uid_esperado=UID)):
        with pytest.raises(ErrorCredenciales):
            fn()


def test_nombres_validos(dir_auth):
    for n in ("admin1", "a", "_svc", "a-b_c", "a" * 32):
        guardar(dir_auth, usuario=n)
        assert leer(dir_auth, n) == cred()


def test_existe_y_borrar(dir_auth):
    assert credenciales.existe(dir_auth, "admin1") is False
    assert credenciales.borrar(dir_auth, "admin1", uid_esperado=UID) is False
    guardar(dir_auth)
    assert credenciales.existe(dir_auth, "admin1") is True
    assert credenciales.borrar(dir_auth, "admin1", uid_esperado=UID) is True
    assert credenciales.existe(dir_auth, "admin1") is False


def test_repr_y_str_no_muestran_secretos():
    c = cred()
    for texto in (repr(c), str(c), f"{c}", "%s" % (c,), repr([c])):
        assert hash_prueba() not in texto and "scrypt" not in texto
        assert SECRETO not in texto
        assert "2026-11-16" in texto or texto.startswith("[")


def test_excepciones_sin_datos(dir_auth, tmp_path):
    escribir_crudo(dir_auth, datos_validos(secreto="malo"))
    casos = []
    for fn in (lambda: leer(dir_auth), lambda: leer(dir_auth, "nadie"), lambda: leer(tmp_path / "no"),
               lambda: credenciales.leer(dir_auth, "../x"), lambda: guardar(dir_auth, c=cred(secreto="x"))):
        with pytest.raises(ErrorCredenciales) as e:
            fn()
        casos.append(e.value)
    guardar(dir_auth, usuario="b")
    with pytest.raises(ErrorCredenciales) as e:
        guardar(dir_auth, usuario="b")
    casos.append(e.value)
    for exc in casos:
        texto = str(exc) + repr(exc) + repr(exc.args)
        for prohibido in (hash_prueba(), SECRETO, "malo", str(dir_auth), str(tmp_path), "admin1.cred"):
            assert prohibido not in texto
        assert exc.__cause__ is None and (exc.__context__ is None or exc.__suppress_context__)
