"""Cliente del nucleo de la GUI (Fase 5, 5.2): ejecutor falso, sin sudo real ni pantalla."""
import json
import subprocess

import pytest

from bastionlx.gui import cliente as c
from bastionlx.gui.cliente import ClienteNucleo

TOKEN = "T" * 20 + "abcdefghij_-0123456789"
CLAVE = "Clave-Secreta-77"
NUEVA = "Nueva-Secreta-88"
CODIGO = "123456"
UNICODE_DIGITO = chr(0xFF11)  # digito de ancho completo: str.isdigit() lo acepta, el cliente no


class Falso:
    """Ejecutor falso: registra (orden, entrada, timeout) y responde lo configurado."""

    def __init__(self, codigo=0, salida="", error=""):
        self.respuesta = (codigo, salida, error)
        self.llamadas = []
        self.lanzar = None

    def __call__(self, orden, entrada, timeout):
        self.llamadas.append((list(orden), entrada, timeout))
        if self.lanzar:
            raise self.lanzar
        return self.respuesta


def cli(codigo=0, salida="", error=""):
    f = Falso(codigo, salida, error)
    return ClienteNucleo(f), f


def sin_secretos(f, *secretos):
    for orden, _, _ in f.llamadas:
        for a in orden:
            for s in secretos:
                assert s not in a
    for s in secretos:
        assert s not in str(c.ENTORNO)


# ------------------------------------------------------------------ orden y entorno

def test_orden_exacta_y_token_por_stdin():
    k, f = cli(salida='{"usuario":"a","restringida":false}\n')
    k.sesion(TOKEN)
    orden, entrada, timeout = f.llamadas[0]
    assert orden == ["/usr/bin/sudo", "-n", "--", "/opt/bastionlx/bin/bastionlx-env", "sesion", "--json",
                     "--token-stdin"]
    assert entrada == TOKEN + "\n"
    assert timeout == 30.0
    sin_secretos(f, TOKEN)


def test_constantes_absolutas():
    assert c.SUDO == "/usr/bin/sudo" and c.ENVOLTORIO == "/opt/bastionlx/bin/bastionlx-env"
    assert c.ENTORNO == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def test_ejecutor_real_sin_shell_entorno_minimo(monkeypatch):
    capturado = {}

    def falso_run(orden, **kw):
        capturado["orden"], capturado["kw"] = orden, kw
        return subprocess.CompletedProcess(orden, 0, stdout="ok", stderr="")

    monkeypatch.setattr(c.subprocess, "run", falso_run)
    assert c.ejecutor_real(["x", "y"], "linea\n", 7.0) == (0, "ok", "")
    kw = capturado["kw"]
    assert capturado["orden"] == ["x", "y"] and isinstance(capturado["orden"], list)
    assert not kw.get("shell")
    assert kw["env"] == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    assert kw["input"] == "linea\n" and kw["capture_output"] is True and kw["text"] is True
    assert kw["errors"] == "replace" and kw["timeout"] == 7.0 and kw["cwd"] == "/"


def test_timeout_personalizado_y_validado():
    k, f = cli(salida='{"usuario":"a","restringida":true}\n')
    k.sesion(TOKEN, timeout=5)
    assert f.llamadas[0][2] == 5.0
    for malo in (0, -1, 10_000, True, "5", None):
        with pytest.raises(c.EntradaInvalida):
            k.sesion(TOKEN, timeout=malo)
    assert len(f.llamadas) == 1


# ------------------------------------------------------------------ lista blanca

@pytest.mark.parametrize("sub", ["bash", "rm", "../x", "-h", "", "Sesion", "admin-alta", "admin-reset", "login", "sudo"])
def test_subcomando_fuera_de_lista_blanca(sub):
    k, f = cli()
    with pytest.raises(c.EntradaInvalida):
        k.ejecutar(sub, (), TOKEN)
    assert f.llamadas == []


@pytest.mark.parametrize("args", [["abc"], ["0"], ["-1"], ["--otra"], ["-x"], ["1; rm"], ["1 2"], [None], [1.5],
                                  [True], ["--motivo"], ["--limite", "abc"], ["--limite", "1234567"],
                                  ["--motivo", ""], ["--motivo", "a\nb"], "1", ["--token"], ["--token-stdin"],
                                  [UNICODE_DIGITO]])
def test_argumentos_rechazados_antes_de_ejecutar(args):
    k, f = cli()
    with pytest.raises(c.EntradaInvalida):
        k.ejecutar("aprobar", args, TOKEN)
    assert f.llamadas == []


def test_argumentos_validos():
    k, f = cli(salida="x")
    k.ejecutar("rechazar", [7, "--motivo", "-no me gusta"], TOKEN)
    assert f.llamadas[0][0][4:] == ["rechazar", "7", "--motivo=-no me gusta", "--token-stdin"]
    k.ejecutar("auditoria", ["--json", "--limite", "50", "--regla", "LOGIN-FALLIDO"], TOKEN)
    assert f.llamadas[1][0][4:] == ["auditoria", "--json", "--limite=50", "--regla=LOGIN-FALLIDO", "--token-stdin"]
    k.ejecutar("logout", ["--todas"], TOKEN)
    assert "--todas" in f.llamadas[2][0]


def test_token_invalido_rechazado():
    k, f = cli()
    for malo in ("", "corto", "a" * 20 + "\n", "a" * 20 + " x", "a" * 129, 5):
        with pytest.raises(c.EntradaInvalida):
            k.ejecutar("sesion", ["--json"], malo)
    assert f.llamadas == []


def test_lineas_con_salto_rechazadas():
    k, f = cli()
    with pytest.raises(c.EntradaInvalida):
        k.cambiar_clave(TOKEN, "a\nb", NUEVA, NUEVA)
    with pytest.raises(c.EntradaInvalida):
        k.login(CLAVE, "1234\n56")
    assert f.llamadas == []


# ------------------------------------------------------------------ login

def test_login_correcto():
    k, f = cli(salida=TOKEN + "\n", error="Sesion abierta para x (modo token).")
    assert k.login(CLAVE, CODIGO) == TOKEN
    orden, entrada, _ = f.llamadas[0]
    assert orden == ["/usr/bin/sudo", "-n", "--", "/opt/bastionlx/bin/bastionlx-env", "login", "--token"]
    assert entrada == f"{CLAVE}\n{CODIGO}\n"
    sin_secretos(f, CLAVE, CODIGO, TOKEN)


@pytest.mark.parametrize("salida", ["", "\n", TOKEN + "\n" + TOKEN + "\n", "corto\n", "mal token con espacios!!!!!\n",
                                    "a" * 129 + "\n"])
def test_login_salida_invalida(salida):
    k, _ = cli(salida=salida)
    with pytest.raises(c.SalidaInvalida) as e:
        k.login(CLAVE, CODIGO)
    assert TOKEN not in str(e.value) and CLAVE not in str(e.value)


def test_login_credenciales_y_bloqueo():
    k, _ = cli(1, "", "credenciales incorrectas\n")
    with pytest.raises(c.CredencialesIncorrectas):
        k.login(CLAVE, CODIGO)
    k, _ = cli(1, "", "cuenta bloqueada hasta 10:35 UTC\n")
    with pytest.raises(c.CuentaBloqueada) as e:
        k.login(CLAVE, CODIGO)
    assert str(e.value) == "cuenta bloqueada hasta 10:35 UTC"


# ------------------------------------------------------------------ sesion y logout

def test_sesion_json_valido_e_invalido():
    doc = {"usuario": "admin1", "modo": "token", "terminal": None, "restringida": False,
           "segundos_inactividad_restantes": 900, "segundos_maximo_restantes": 14370}
    k, _ = cli(salida=json.dumps(doc) + "\n")
    assert k.sesion(TOKEN) == doc
    for salida in ("", "basura\n", "{}\n", "[1]\n", json.dumps(doc) + "\n" + json.dumps(doc) + "\n",
                   '{"usuario":1,"restringida":false}\n', '{"usuario":"a","restringida":"si"}\n'):
        k, _ = cli(salida=salida)
        with pytest.raises(c.SalidaInvalida):
            k.sesion(TOKEN)


def test_ejecutar_json_rechaza_vacia_no_json_y_varias_lineas():
    for salida in ("", "\n", "no json\n", "{}\n{}\n", "{\n}\n"):
        k, _ = cli(salida=salida)
        with pytest.raises(c.SalidaInvalida):
            k.ejecutar_json("pendientes", ["--json"], TOKEN)
    k, _ = cli(salida='{"a":1}\n')
    assert k.ejecutar_json("pendientes", ["--json"], TOKEN) == {"a": 1}


def test_ejecutar_json_codigos_ok():
    k, _ = cli(2, '{"codigo_salida":2}\n', "")
    assert k.ejecutar_json("scan", ["--json"], TOKEN, codigos_ok=(0, 2)) == {"codigo_salida": 2}
    with pytest.raises(c.ErrorNucleo):
        k.ejecutar_json("scan", ["--json"], TOKEN)


def test_logout():
    k, f = cli(0, "", "Sesion cerrada.")
    k.logout(TOKEN)
    assert f.llamadas[0][0][4:] == ["logout", "--token-stdin"]
    k.logout(TOKEN, todas=True)
    assert f.llamadas[1][0][4:] == ["logout", "--todas", "--token-stdin"]
    sin_secretos(f, TOKEN)
    k, _ = cli(1, "", "no hay sesion: haz login")
    with pytest.raises(c.SinSesion):
        k.logout(TOKEN)


# ------------------------------------------------------------------ cambiar_clave

def test_cambiar_clave_ok_y_protocolo():
    k, f = cli(0, '{"estado":"ok"}\n')
    assert k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA) == {"estado": "ok"}
    orden, entrada, _ = f.llamadas[0]
    assert orden[4:] == ["cambiar-clave", "--token-stdin"]
    assert entrada == f"{TOKEN}\n{CLAVE}\n{NUEVA}\n{NUEVA}\n"
    sin_secretos(f, TOKEN, CLAVE, NUEVA)


def test_cambiar_clave_error_con_motivo_saneado():
    k, _ = cli(1, json.dumps({"estado": "error", "motivo": "no coinciden\x1b[31m\ny\x00" + "z" * 500}) + "\n")
    r = k.cambiar_clave(TOKEN, CLAVE, NUEVA, "otra-cosa-1")
    assert r["estado"] == "error" and "\n" not in r["motivo"] and "\x1b" not in r["motivo"]
    assert len(r["motivo"]) <= c.MAX_MENSAJE


def test_cambiar_clave_no_repite_la_contrasena_en_el_motivo():
    k, _ = cli(1, json.dumps({"estado": "error", "motivo": f"la clave {NUEVA} es debil"}) + "\n")
    assert NUEVA not in k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA)["motivo"]


@pytest.mark.parametrize("codigo,salida", [(0, "no json\n"), (0, ""), (1, '{"estado":"ok"}\n'), (0, '{"estado":"x"}\n'),
                                            (0, '{"estado":"error"}\n'), (0, '{"estado":"ok"}\n{"estado":"ok"}\n'),
                                            (0, "[]\n")])
def test_cambiar_clave_salida_invalida(codigo, salida):
    k, _ = cli(codigo, salida)
    with pytest.raises(c.SalidaInvalida):
        k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA)


def test_cambiar_clave_sin_sesion():
    k, _ = cli(1, "", "no hay sesion: haz login\n")
    with pytest.raises(c.SinSesion):
        k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA)


# ------------------------------------------------------------------ clasificacion

@pytest.mark.parametrize("stderr", ["sudo: a password is required", "sudo: a terminal is required to read the password",
                                    "Sorry, user kali is not allowed to execute '/x' as root on h.",
                                    "kali is not in the sudoers file.", "User kali may not run sudo on h"])
def test_sudo_no_disponible(stderr):
    k, _ = cli(1, "", stderr)
    with pytest.raises(c.SudoNoDisponible) as e:
        k.ejecutar("sesion", ["--json"], TOKEN)
    assert "03-instalar-sudoers.sh" in str(e.value)


def test_sin_sesion_desde_ejecutar():
    k, _ = cli(1, "", "bastionlx: no hay sesion: haz login\n")
    with pytest.raises(c.SinSesion):
        k.ejecutar("pendientes", ["--json"], TOKEN)


def test_tiempo_agotado():
    k, f = cli()
    f.lanzar = subprocess.TimeoutExpired(["x"], 1)
    with pytest.raises(c.TiempoAgotado):
        k.sesion(TOKEN)
    with pytest.raises(c.TiempoAgotado):
        k.login(CLAVE, CODIGO)


def test_sudo_inexistente():
    k, f = cli()
    f.lanzar = FileNotFoundError("/usr/bin/sudo")
    with pytest.raises(c.ErrorNucleo) as e:
        k.sesion(TOKEN)
    assert "/usr/bin" not in str(e.value)


def test_codigo_generico_y_mensaje_saneado_y_recortado():
    k, _ = cli(1, "", "fallo\x07 raro\n\r\tsegunda\x00 linea " + "x" * 600 + "\n")
    with pytest.raises(c.ErrorNucleo) as e:
        k.logout(TOKEN)
    m = str(e.value)
    assert "\n" not in m and "\r" not in m and "\x07" not in m and "\x00" not in m and "\t" not in m
    assert m.startswith("fallo raro segunda linea") and len(m) <= c.MAX_MENSAJE and m.endswith("...")


def test_error_sin_mensaje():
    k, _ = cli(3, "", "")
    with pytest.raises(c.ErrorNucleo) as e:
        k.logout(TOKEN)
    assert "3" in str(e.value)


def test_sanear():
    assert c.sanear("a\nb\x1bc" + chr(0x2028) + "d") == "a b c d"
    assert len(c.sanear("y" * 1000)) == c.MAX_MENSAJE
    assert c.sanear("  \n ") == ""


# ------------------------------------------------------------------ secretos

def test_stderr_con_secretos_no_llega_al_mensaje():
    k, _ = cli(1, "", f"raro: {CLAVE} y {TOKEN}\n")
    with pytest.raises(c.ErrorNucleo) as e:
        k.cambiar_clave(TOKEN, CLAVE, NUEVA, NUEVA)
    assert CLAVE not in str(e.value) and TOKEN not in str(e.value)


def test_repr_y_str_sin_secretos():
    k, _ = cli(1, "", "credenciales incorrectas")
    with pytest.raises(c.CredencialesIncorrectas) as e:
        k.login(CLAVE, CODIGO)
    for texto in (repr(k), str(k), repr(e.value), str(e.value), repr(e.value.args)):
        assert CLAVE not in texto and CODIGO not in texto and TOKEN not in texto
