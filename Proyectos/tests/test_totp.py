import base64
import time

import pytest

from bastionlx.bastionado import totp
from bastionlx.bastionado.totp import ErrorTotp

SECRETO = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"

ARABIGOS = "".join(chr(0x661 + i) for i in range(6))  # digitos arabigo-indicos

RFC6238 = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]
RFC4226 = [
    "755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489",
]


def test_secreto_rfc_es_el_ascii_esperado():
    assert base64.b32decode(SECRETO) == b"12345678901234567890"


@pytest.mark.parametrize("contador,esperado", list(enumerate(RFC4226)))
def test_vectores_hotp_rfc4226(contador, esperado):
    assert totp.codigo(SECRETO, contador) == esperado


@pytest.mark.parametrize("t,c8", RFC6238)
def test_vectores_totp_rfc6238(t, c8):
    contador = totp.contador_en(t)
    assert totp.codigo(SECRETO, contador, digitos=8) == c8
    assert totp.codigo(SECRETO, contador) == c8[-6:]
    assert totp.verificar(SECRETO, c8[-6:], t) == contador


def test_ventana_anterior_actual_siguiente():
    t = 1111111111
    c = totp.contador_en(t)
    for delta in (-1, 0, 1):
        assert totp.verificar(SECRETO, totp.codigo(SECRETO, c + delta), t) == c + delta


def test_ventana_rechaza_mas_dos_pasos():
    t = 1111111111
    c = totp.contador_en(t)
    for delta in (-2, 2):
        assert totp.verificar(SECRETO, totp.codigo(SECRETO, c + delta), t) is None


def test_ventana_configurable():
    t = 1111111111
    c = totp.contador_en(t)
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, c + 2), t, ventana=2) == c + 2
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, c), t, ventana=0) == c
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, c + 1), t, ventana=0) is None


def test_ultimo_contador_anti_reutilizacion():
    t = 1111111111
    c = totp.contador_en(t)
    cod = totp.codigo(SECRETO, c)
    assert totp.verificar(SECRETO, cod, t, ultimo_contador=c) is None
    assert totp.verificar(SECRETO, cod, t, ultimo_contador=c + 1) is None
    assert totp.verificar(SECRETO, cod, t, ultimo_contador=c - 1) == c
    assert totp.verificar(SECRETO, cod, t, ultimo_contador=None) == c
    siguiente = totp.codigo(SECRETO, c + 1)
    assert totp.verificar(SECRETO, siguiente, t, ultimo_contador=c) == c + 1


def test_cero_como_ultimo_contador_no_es_none():
    t = 59
    c = totp.contador_en(t)
    assert c == 1
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, 0), t, ultimo_contador=0) is None


def test_tiempo_cero_no_prueba_contadores_negativos():
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, 0), 0) == 0


@pytest.mark.parametrize("malo", [
    "abcdef", "12345a", "123 56", " 123456", "123456 ", "12345", "1234567",
    "", "+12345", "-12345", "12.456", ARABIGOS, "12345" + chr(0x663),
    "".join(chr(0xff11 + i) for i in range(6)), "123456\n", None, 123456,
])
def test_formato_de_codigo_rechazado(malo):
    # aunque el codigo valido estuviera en la ventana, el formato manda
    assert totp.verificar(SECRETO, malo, 1111111111) is None


def test_formato_invalido_no_calcula_nada(monkeypatch):
    def falla(*a, **k):
        raise AssertionError("no debe calcular")
    monkeypatch.setattr(totp, "_hotp", falla)
    assert totp.verificar(SECRETO, "12345", 59) is None
    assert totp.verificar(SECRETO, ARABIGOS, 59) is None


def test_verificar_evalua_todos_los_candidatos(monkeypatch):
    llamadas = []
    original = totp._hotp

    def espia(clave, contador, digitos):
        llamadas.append(contador)
        return original(clave, contador, digitos)

    monkeypatch.setattr(totp, "_hotp", espia)
    t = 1111111111
    c = totp.contador_en(t)
    # acierta en el primer candidato (c-1) y aun asi evalua los tres
    assert totp.verificar(SECRETO, totp.codigo(SECRETO, c - 1), t) == c - 1
    assert llamadas.count(c - 1) >= 2 and c in llamadas and c + 1 in llamadas


def test_generar_secreto():
    a, b = totp.generar_secreto(), totp.generar_secreto()
    assert a != b
    for s in (a, b):
        assert len(s) == 32 and "=" not in s and " " not in s
        assert len(base64.b32decode(s)) == 20
    assert totp.verificar(a, totp.codigo(a, 5), 5 * 30) == 5


def test_agrupar_secreto():
    assert totp.agrupar_secreto(SECRETO) == (
        "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"
    )


def test_uri_otpauth_basica():
    assert totp.uri_otpauth("admin1", SECRETO) == (
        "otpauth://totp/bastionlx:admin1?secret=" + SECRETO
        + "&issuer=bastionlx&algorithm=SHA1&digits=6&period=30"
    )


def test_uri_otpauth_codifica_usuario_y_emisor():
    uri = totp.uri_otpauth("a b/c:d@e&f=g", SECRETO, emisor="Mi Emisor&x")
    assert uri.startswith("otpauth://totp/Mi%20Emisor%26x:a%20b%2Fc%3Ad%40e%26f%3Dg?")
    assert "issuer=Mi%20Emisor%26x&" in uri
    assert uri.count("?") == 1


@pytest.mark.parametrize("malo", [
    "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",  # minusculas
    SECRETO + "====",  # relleno
    "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",  # espacios
    "GEZDGNBVGY3TQOJ1GEZDGNBVGY3TQOJQ",  # 1 no es base32
    "GEZDGNBV",  # demasiado corto
    "GEZDGNBVGY3TQOJQG",  # longitud imposible (17)
    "", None, b"GEZDGNBVGY3TQOJQ", 12345,
])
def test_secreto_invalido_lanza_sin_incluirlo(malo):
    llamadas = [
        lambda: totp.codigo(malo, 0),
        lambda: totp.verificar(malo, "123456", 59),
        lambda: totp.agrupar_secreto(malo),
        lambda: totp.uri_otpauth("u", malo),
    ]
    for f in llamadas:
        with pytest.raises(ErrorTotp) as exc:
            f()
        texto = str(exc.value) + repr(exc.value)
        if isinstance(malo, str) and malo:
            assert malo not in texto
            assert malo.strip() not in texto or not malo.strip()


def test_parametros_invalidos():
    with pytest.raises(ErrorTotp):
        totp.verificar(SECRETO, "123456", 59, ventana=-1)
    with pytest.raises(ErrorTotp):
        totp.verificar(SECRETO, "123456", -1)
    with pytest.raises(ErrorTotp):
        totp.codigo(SECRETO, -1)
    with pytest.raises(ErrorTotp):
        totp.codigo(SECRETO, 0, digitos=5)
    with pytest.raises(ErrorTotp):
        totp.contador_en(59, paso=0)


def test_no_usa_el_reloj(monkeypatch):
    def falla(*a, **k):
        raise AssertionError("time.time() no debe llamarse")
    monkeypatch.setattr(time, "time", falla)
    monkeypatch.setattr(time, "monotonic", falla)
    s = totp.generar_secreto()
    c = totp.contador_en(1234567890)
    assert totp.verificar(s, totp.codigo(s, c), 1234567890) == c
    totp.agrupar_secreto(s)
    totp.uri_otpauth("u", s)
