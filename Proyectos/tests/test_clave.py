import base64
import hashlib

import pytest

from bastionlx.bastionado import clave
from bastionlx.bastionado.clave import ErrorClave

BUENA = "AAbb11!!xxyyzz"
necesita_scrypt = pytest.mark.skipif(
    not hasattr(hashlib, "scrypt"), reason="hashlib.scrypt no disponible"
)


def test_cumple():
    assert clave.validar_politica(BUENA) == []
    assert clave.validar_politica("A" * 2 + "a" * 2 + "1" * 2 + "!" * 2 + "x" * 4) == []


def test_limites_de_longitud_exactos():
    base = "AAbb11!!"
    assert clave.validar_politica(base + "x" * 4) == []  # 12
    assert clave.validar_politica(base + "x" * 120) == []  # 128


CASOS = [
    ("AAbb11!!xxy", "entre 12 y 128"),  # 11
    ("AAbb11!!" + "x" * 121, "entre 12 y 128"),  # 129
    ("Abb11!!xxyyzz", "al menos 2 mayusculas"),
    ("AABB11!!XXXXx", "al menos 2 minusculas"),
    ("AAbb1!!xxyyzzQ", "al menos 2 digitos"),
    ("AAbb11!xxyyzz", "al menos 2 caracteres especiales"),
    ("AAbb11!! xxyyzz", "ASCII imprimibles sin espacios"),
    ("AAbb11!!xxyyz" + chr(0xf1),"ASCII imprimibles sin espacios"),
    ("AAbb11!!xxyyz\x07", "ASCII imprimibles sin espacios"),
]


@pytest.mark.parametrize("pw,regla", CASOS)
def test_regla_incumplida(pw, regla):
    fallos = clave.validar_politica(pw)
    assert any(regla in f for f in fallos), fallos
    for f in fallos:
        assert pw not in f
    with pytest.raises(ErrorClave) as exc:
        clave.hashear(pw)
    assert regla in str(exc.value)
    assert pw not in str(exc.value) and pw not in repr(exc.value)


def test_casos_realmente_incumplen_solo_lo_esperado():
    # sanity de los casos construidos con replace
    assert clave.validar_politica(CASOS[3][0])
    assert clave.validar_politica(CASOS[4][0])
    assert len(clave.validar_politica("Abb11!!xxyyzz")) == 1
    assert len(clave.validar_politica("AAbb11!xxyyzz")) == 1


def test_mensajes_distintos_por_regla():
    fallos = clave.validar_politica("a")
    assert len(fallos) == len(set(fallos)) == 5


def test_no_texto():
    assert clave.validar_politica(None)
    assert clave.validar_politica(b"AAbb11!!xxyyzz")


@necesita_scrypt
def test_hash_correcta_e_incorrecta():
    h = clave.hashear(BUENA)
    assert h.startswith("scrypt$32768$8$1$")
    assert clave.verificar(BUENA, h) is True
    assert clave.verificar(BUENA + "x", h) is False
    assert clave.verificar("", h) is False


@necesita_scrypt
def test_sal_distinta_en_cada_llamada():
    assert clave.hashear(BUENA) != clave.hashear(BUENA)


@necesita_scrypt
def test_sal_inyectada_es_determinista():
    sal = b"0123456789abcdef"
    a, b = clave.hashear(BUENA, sal=sal), clave.hashear(BUENA, sal=sal)
    assert a == b
    assert base64.b64decode(a.split("$")[4]) == sal
    assert clave.verificar(BUENA, a)


@necesita_scrypt
def test_sal_inyectada_invalida():
    for sal in (b"", b"corta", b"x" * 65, "texto-de-16-bytes"):
        with pytest.raises(ErrorClave):
            clave.hashear(BUENA, sal=sal)


@necesita_scrypt
def test_hashear_valida_politica_antes_de_scrypt(monkeypatch):
    def falla(*a, **k):
        raise AssertionError("scrypt no debe llamarse")
    monkeypatch.setattr(hashlib, "scrypt", falla)
    with pytest.raises(ErrorClave):
        clave.hashear("corta")


def _cadena(pw, n, r, p, sal=b"salsalsal12345678", largo=32):
    h = hashlib.scrypt(pw.encode(), salt=sal, n=n, r=r, p=p, dklen=largo)
    return "$".join(["scrypt", str(n), str(r), str(p),
                     base64.b64encode(sal).decode(), base64.b64encode(h).decode()])


@necesita_scrypt
def test_parametros_se_leen_de_la_cadena():
    cadena = _cadena(BUENA, 1024, 2, 2, largo=20)
    assert (1024, 2, 2) != (clave.SCRYPT_N, clave.SCRYPT_R, clave.SCRYPT_P)
    assert clave.verificar(BUENA, cadena) is True
    assert clave.verificar(BUENA + "x", cadena) is False


@necesita_scrypt
def test_verificar_no_aplica_la_politica():
    vieja = "clave simple"  # incumple la politica
    assert clave.validar_politica(vieja)
    assert clave.verificar(vieja, _cadena(vieja, 1024, 8, 1)) is True


def _b64(n):
    return base64.b64encode(b"a" * n).decode()


MALAS = [
    "",
    "scrypt",
    "scrypt$1024$8$1$" + _b64(16),  # faltan partes
    "scrypt$1024$8$1$" + _b64(16) + "$" + _b64(32) + "$extra",
    "bcrypt$1024$8$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$8$1$@@@@$" + _b64(32),  # base64 invalido
    "scrypt$1024$8$1$" + _b64(16) + "$@@@@",
    "scrypt$abc$8$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$x$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$8$-1$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$8$" + chr(0x661) + "$" +_b64(16) + "$" + _b64(32),
    "scrypt$1000$8$1$" + _b64(16) + "$" + _b64(32),  # N no potencia de 2
    "scrypt$1$8$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$0$8$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$%d$8$1$%s$%s" % (2 ** 21, _b64(16), _b64(32)),  # N sobre el limite
    "scrypt$99999999999999999999$8$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$%d$16$1$%s$%s" % (2 ** 20, _b64(16), _b64(32)),  # memoria enorme
    "scrypt$1024$17$1$" + _b64(16) + "$" + _b64(32),  # r alto
    "scrypt$1024$0$1$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$8$5$" + _b64(16) + "$" + _b64(32),  # p alto
    "scrypt$1024$8$0$" + _b64(16) + "$" + _b64(32),
    "scrypt$1024$8$1$" + _b64(7) + "$" + _b64(32),  # sal corta
    "scrypt$1024$8$1$" + _b64(65) + "$" + _b64(32),  # sal enorme
    "scrypt$1024$8$1$" + _b64(16) + "$" + _b64(15),  # hash corto
    "scrypt$1024$8$1$" + _b64(16) + "$" + _b64(65),  # hash enorme
    "scrypt$1024$8$1$" + _b64(16) + "$" + _b64(32) + "A" * 100000,
    None,
    42,
]


@pytest.mark.parametrize("mala", MALAS)
def test_cadenas_malformadas_se_rechazan_antes_de_scrypt(mala, monkeypatch):
    def falla(*a, **k):
        raise AssertionError("scrypt no debe llamarse")
    monkeypatch.setattr(hashlib, "scrypt", falla)
    assert clave.verificar(BUENA, mala) is False


def test_clave_no_texto_en_verificar():
    assert clave.verificar(None, "scrypt$1024$8$1$" + _b64(16) + "$" + _b64(32)) is False


@necesita_scrypt
def test_clave_no_aparece_en_excepciones():
    secreto = "SoloMayus" + chr(0xf1) + "Mal99!!"
    with pytest.raises(ErrorClave) as exc:
        clave.hashear(secreto)
    assert secreto not in str(exc.value)
    assert secreto not in repr(exc.value)
    assert secreto not in repr(exc.value.args)
    with pytest.raises(ErrorClave) as exc:
        clave.hashear(BUENA, sal=b"x")
    assert BUENA not in str(exc.value) + repr(exc.value)
