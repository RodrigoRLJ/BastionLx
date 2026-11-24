"""Fase 5, bloque 5.1: `cambiar-clave --token-stdin` y `totp-reiniciar --token-stdin` (dialogo por stdin/stdout para
la GUI) y la lectura de stdin con plazo. Todo con tmp_path, reloj inyectado, lector de stdin falso (sin dormir de
verdad) y entorno de roles simulado; la unica lectura real es de un os.pipe() propio del test."""
import json
import os
import re
from types import SimpleNamespace

import pytest

from bastionlx import cli
from bastionlx.bastionado import auth_cmd, clave, sesiones, totp
from test_auth_cmd import PW, PW2, SECRETO, TTY2, Sistema, env_sudo, hora
from test_puerta_sesion import MSG, MSG_RESTRINGIDA

MSG_GENERICO = f"Error: {auth_cmd.MSG_GENERICO}\n"
MALA = "Mala-Clave-77!!"  # una contrasena incorrecta (que no sea subcadena de textos normales del log)
EOF = object()  # elemento del guion del lector: stdin se cierra
RE_SECRETO = re.compile(r'"secreto_agrupado":"([A-Z2-7 ]+)"')


@pytest.fixture(autouse=True)
def _buffer_limpio():
    auth_cmd._PENDIENTE.clear()
    yield
    auth_cmd._PENDIENTE.clear()


@pytest.fixture
def s(tmp_path, monkeypatch, capsys, autenticador_real):
    """Con la puerta real de sesion: el token lo valida la puerta, como en produccion."""
    return Sistema(tmp_path, monkeypatch, capsys)


@pytest.fixture
def sp(tmp_path, monkeypatch, capsys):
    """Puerta permisiva (conftest): el comando valida la sesion el mismo."""
    return Sistema(tmp_path, monkeypatch, capsys)


class Reloj:
    """Reloj monotono falso del plazo de lectura."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Lector:
    """lector(restante) del modo token. Guion: una cadena, un callable (se evalua al leer), (segundos_que_tarda,
    elemento) o EOF. Un guion agotado es EOF. Si la linea tarda mas que `restante`, vence el plazo."""

    def __init__(self, reloj, guion):
        self.reloj, self.guion, self.restantes, self.entregadas = reloj, list(guion), [], 0

    def __call__(self, restante):
        self.restantes.append(restante)
        if not self.guion:
            raise EOFError
        item = self.guion.pop(0)
        tarda = 0
        if isinstance(item, tuple):
            tarda, item = item
        if item is EOF:
            raise EOFError
        if restante is not None and tarda > restante:
            self.reloj.t += restante
            raise TimeoutError
        self.reloj.t += tarda
        self.entregadas += 1
        return item() if callable(item) else item


def correr(s, *argv, guion, env=None):
    """cli.main con la Entrada de modo token (lector y reloj falsos) y sin terminal (SUDO_TTY ausente)."""
    reloj = Reloj()
    lector = Lector(reloj, guion)
    s.entrada = auth_cmd.EntradaToken(lector, reloj)
    s.entorno = env or env_sudo(None)
    s._drenar()
    s._out = s._err = ""
    codigo = cli.main(list(argv))
    s._drenar()
    lineas = [json.loads(l) for l in s._out.splitlines()]
    return SimpleNamespace(codigo=codigo, out=s._out, err=s._err, lineas=lineas, lector=lector, reloj=reloj)


def token_nuevo(s, **kw):
    s.crear(**kw)
    r = s.login_token()
    assert r.codigo == 0
    s.avanzar(30)  # el codigo del login ya esta consumido: el siguiente es de otro paso
    return r.out.strip()


def secreto_de(s):
    """El secreto nuevo, sin separadores, tal como lo mostro el programa por stdout."""
    s._drenar()
    m = RE_SECRETO.search(s._out)
    return m.group(1).replace(" ", "")


def codigo_nuevo(s):
    return lambda: totp.codigo(secreto_de(s), totp.contador_en(s.t))


def n_sesiones(s):
    return s.n_sesiones()


# ---------------------------------------------------------------- lectura de stdin (lector real, con un pipe)

@pytest.fixture
def pipe(monkeypatch):
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(fileno=lambda: r))
    yield SimpleNamespace(r=r, w=w)
    for fd in (r, w):
        try:
            os.close(fd)
        except OSError:
            pass


def test_las_lineas_que_llegan_juntas_no_se_pierden_entre_entradas(pipe):
    """La puerta lee el token con una Entrada y el comando las siguientes con otra: un buffer unico."""
    os.write(pipe.w, b"TOKEN\nactual\r\nnueva\nnueva\nresto sin salto")
    os.close(pipe.w)
    assert auth_cmd.EntradaToken().leer_linea() == "TOKEN"
    segunda = auth_cmd.EntradaToken()
    assert [segunda.leer_linea() for _ in range(3)] == ["actual", "nueva", "nueva"]
    assert auth_cmd.EntradaReal().leer_linea() == "resto sin salto"  # EOF tras datos parciales: es una linea
    with pytest.raises(auth_cmd.ErrorFinEntrada):
        segunda.leer_linea()


def test_lector_real_vence_el_plazo_con_select_sin_datos(pipe):
    e = auth_cmd.EntradaToken()
    e.empezar_plazo(0.05)
    with pytest.raises(auth_cmd.ErrorTiempoAgotado):
        e.leer_linea()


def test_lector_real_recalcula_el_plazo_en_cada_espera(pipe):
    esperas, reloj = [], Reloj()

    def esperar(fds, a, b, falta):
        esperas.append(falta)
        reloj.t += 40
        return fds, [], []  # "hay datos": llegan de a un byte, sin completar la linea

    with pytest.raises(auth_cmd.ErrorTiempoAgotado):
        auth_cmd.leer_linea_fd(pipe.r, 100.0, reloj=reloj, esperar=esperar, leer=lambda fd, n: b"x")
    assert esperas == [100.0, 60.0, 20.0]


def test_lector_real_linea_en_dos_trozos_antes_del_plazo(pipe):
    reloj, escritos = Reloj(), [b"12", b"3456\n"]

    def esperar(fds, a, b, falta):
        os.write(pipe.w, escritos.pop(0))
        reloj.t += 1
        return [pipe.r], [], []

    assert auth_cmd.leer_linea_fd(pipe.r, 10.0, reloj=reloj, esperar=esperar) == "123456"


def test_lector_real_linea_demasiado_larga_o_no_utf8(pipe):
    os.write(pipe.w, b"x" * (auth_cmd.MAX_LINEA + 5) + b"\n\xff\xfe\n")
    with pytest.raises(auth_cmd.ErrorEntrada):
        auth_cmd.EntradaToken().leer_linea()
    auth_cmd._PENDIENTE.clear()
    os.write(pipe.w, b"\xff\xfe\n")
    with pytest.raises(auth_cmd.ErrorEntrada):
        auth_cmd.EntradaToken().leer_linea()


def test_entrada_token_con_lector_falso_traduce_los_errores():
    reloj = Reloj()
    casos = [(TimeoutError(), auth_cmd.ErrorTiempoAgotado), (EOFError(), auth_cmd.ErrorFinEntrada),
             (OSError("x"), auth_cmd.ErrorEntrada), (ValueError("x"), auth_cmd.ErrorEntrada)]
    for exc, esperado in casos:
        def lector(restante, exc=exc):
            raise exc

        with pytest.raises(esperado):
            auth_cmd.EntradaToken(lector, reloj).leer_linea()
    with pytest.raises(auth_cmd.ErrorEntrada):
        auth_cmd.EntradaToken(lambda r: 5, reloj).leer_linea()
    assert auth_cmd.EntradaToken(lambda r: "abc\r\n", reloj).leer_linea() == "abc"


def test_el_plazo_total_se_recalcula_en_cada_lectura():
    reloj = Reloj()
    lector = Lector(reloj, ["a", (200, "b"), (150, "c")])
    e = auth_cmd.EntradaToken(lector, reloj)
    assert e.leer_linea() == "a"  # sin plazo todavia
    e.empezar_plazo(300)
    assert e.leer_linea() == "b"
    with pytest.raises(auth_cmd.ErrorTiempoAgotado):
        e.leer_linea()  # quedaban 100 s y la linea tardaba 150
    assert lector.restantes == [None, 300.0, 100.0]
    with pytest.raises(auth_cmd.ErrorTiempoAgotado):  # y ya no hay plazo: ni se llama al lector
        e.leer_linea()
    assert lector.restantes == [None, 300.0, 100.0]


# ---------------------------------------------------------------- cambiar-clave --token-stdin

def test_cambiar_clave_token_ok(s):
    token = token_nuevo(s)
    antes = s.cred().clave
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 0 and r.out == '{"estado":"ok"}\n' and r.lineas == [{"estado": "ok"}]
    assert "Contrasena cambiada" in r.err and r.lector.entregadas == 4
    cred = s.cred()
    assert cred.clave != antes and clave.verificar(PW2, cred.clave) and not clave.verificar(PW, cred.clave)
    assert cred.secreto == SECRETO and cred.debe_cambiar is False
    assert n_sesiones(s) == 0  # cierra TODAS las sesiones, tambien la actual
    ev = s.eventos("CLAVE-CAMBIADA")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and "1 sesion(es) cerrada(s)" in ev[0]["detalle"]
    assert len(s.alertas_de("CLAVE-CAMBIADA")) == 1
    s.assert_sin([PW, PW2, token])  # (el stdout acumulado trae el token de 'login --token': se mira el de este comando)
    assert all(x not in r.out for x in (PW, PW2, token))
    assert s.run("show").err == MSG  # el token ya no vale


def test_cambiar_clave_token_cierra_todas_las_sesiones(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login(tty=TTY2)
    s.avanzar(30)
    token = s.login_token().out.strip()
    s.avanzar(30)
    assert n_sesiones(s) == 3
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 0 and n_sesiones(s) == 0
    assert s.sesion_cli().estado == "inexistente" and s.sesion_cli(TTY2).estado == "inexistente"


def test_cambiar_clave_token_sesion_restringida_permitida(s):
    token = token_nuevo(s, debe_cambiar=True)
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 0 and r.lineas == [{"estado": "ok"}]
    assert s.cred().debe_cambiar is False and clave.verificar(PW2, s.cred().clave)


def test_cambiar_clave_token_politica_incumplida_mismo_motivo_que_el_terminal(s):
    token = token_nuevo(s)
    s.login()  # ademas, una sesion de terminal para comparar el texto
    s.avanzar(30)
    antes = s.cred().clave
    term = s.run("cambiar-clave", secretos=[PW, "corta", "corta"])
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, "corta", "corta"])
    assert term.codigo == r.codigo == 1 and term.out == ""
    assert r.err == term.err and r.err.startswith("Error: la contrasena no cumple la politica: ")
    motivo = r.err[len("Error: "):].strip()
    assert r.lineas == [{"estado": "error", "motivo": motivo}] and "corta" not in r.out + r.err
    assert s.cred().clave == antes and n_sesiones(s) == 2 and s.eventos("CLAVE-CAMBIADA") == []
    assert s.estado_auth()["fallos"] == 0  # no cuenta como fallo de login


def test_cambiar_clave_token_no_coincide(s):
    token = token_nuevo(s)
    antes = s.cred().clave
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2 + "x"])
    assert r.codigo == 1 and r.err == "Error: las contrasenas no coinciden\n"
    assert r.lineas == [{"estado": "error", "motivo": "las contrasenas no coinciden"}]
    assert s.cred().clave == antes and n_sesiones(s) == 1


def test_cambiar_clave_token_actual_mal_cuenta_para_el_bloqueo_escalonado(s):
    token = token_nuevo(s)
    antes = s.cred().clave
    for i in range(2):
        r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, MALA, PW2, PW2])
        assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": "credenciales incorrectas"}]
        assert r.err == "Error: credenciales incorrectas\n"
        assert s.estado_auth()["fallos"] == i + 1
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, MALA, PW2, PW2])
    esperado = f"cuenta bloqueada hasta {hora(s.t + 300)}"
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": esperado}]
    assert len(s.eventos("LOGIN-FALLIDO")) == 3 and len(s.eventos("LOGIN-BLOQUEO")) == 1
    assert len(s.alertas_de("LOGIN-BLOQUEO")) == 1
    # con el bloqueo activo ni la contrasena correcta vale, y no se cambia nada
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": esperado}]
    assert s.cred().clave == antes and s.eventos("CLAVE-CAMBIADA") == [] and n_sesiones(s) == 1
    assert len(s.eventos("LOGIN-FALLIDO")) == 3  # durante el bloqueo no se evalua ni se cuenta nada
    # pasado el bloqueo (y con sesion nueva: la anterior caduco) funciona
    s.avanzar(301)
    token = s.login_token().out.strip()
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 0 and clave.verificar(PW2, s.cred().clave)
    s.assert_sin([PW, PW2, MALA, token])
    assert all(x not in r.out + r.err for x in (PW, PW2, MALA, token))


@pytest.mark.parametrize("linea_token", ["x" * 43, "", "   "])
def test_cambiar_clave_token_sin_token_valido_se_niega_sin_leer_mas(s, linea_token):
    token_nuevo(s)
    antes = s.cred().clave
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[linea_token, PW, PW2, PW2])
    assert r.codigo == 1 and r.out == "" and r.err == MSG
    assert r.lector.entregadas == 1 and s.cred().clave == antes and n_sesiones(s) == 1
    assert s.eventos("CLAVE-CAMBIADA") == []


def test_cambiar_clave_token_con_la_puerta_permisiva_valida_el_mismo(sp):
    """Sin puerta (autenticador permisivo, o llamada directa) el comando lee el token y exige sesion el mismo."""
    token = token_nuevo(sp)
    r = correr(sp, "cambiar-clave", "--token-stdin", guion=["x" * 43, PW, PW2, PW2])
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": "no hay sesion: haz login"}]
    assert r.err == MSG and r.lector.entregadas == 1
    r = correr(sp, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2, PW2])
    assert r.codigo == 0 and r.lineas == [{"estado": "ok"}]


def test_cambiar_clave_token_eof_a_mitad_no_cambia_nada(s):
    token = token_nuevo(s)
    antes = s.cred().clave
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, PW2])  # falta la repeticion
    assert r.codigo == 1 and r.err == MSG_GENERICO
    assert r.lineas == [{"estado": "error", "motivo": auth_cmd.MSG_GENERICO}]
    assert s.cred().clave == antes and n_sesiones(s) == 1


def test_cambiar_clave_token_la_clave_nueva_no_se_repite_ni_se_guarda(s):
    token = token_nuevo(s)
    r = correr(s, "cambiar-clave", "--token-stdin", guion=[token, PW, "Corta1!", "Corta1!"])
    assert r.codigo == 1
    s.assert_sin(["Corta1!", PW, token])
    assert all(x not in r.out for x in ("Corta1!", PW, token))


def test_cambiar_clave_por_terminal_sigue_igual_que_antes(s):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 0 and r.out == ("Contrasena cambiada. Se han cerrado todas tus sesiones: haz login de nuevo.\n")
    assert r.err == "" and r.entrada.pedidos == 3


# ---------------------------------------------------------------- totp-reiniciar --token-stdin

def test_totp_reiniciar_token_flujo_completo(s):
    token = token_nuevo(s)
    r = correr(s, "totp-reiniciar", "--token-stdin",
               guion=[token, PW, s.codigo(), codigo_nuevo(s)])
    assert r.codigo == 0 and len(r.lineas) == 2
    primera, segunda = r.lineas
    assert list(primera) == ["estado", "secreto_agrupado"] and primera["estado"] == "secreto"
    assert re.fullmatch(r"(?:[A-Z2-7]{4} ){7}[A-Z2-7]{4}", primera["secreto_agrupado"])
    assert segunda == {"estado": "ok"}
    nuevo = primera["secreto_agrupado"].replace(" ", "")
    assert nuevo != SECRETO
    cred = s.cred()
    assert cred.secreto == nuevo and clave.verificar(PW, cred.clave) and cred.debe_cambiar is False
    assert s.estado_auth()["ultimo_paso_totp"] == totp.contador_en(s.t)  # el codigo de confirmacion queda gastado
    assert n_sesiones(s) == 0
    ev = s.eventos("TOTP-REINICIADO")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and "sesiones cerradas" in ev[0]["detalle"]
    assert len(s.alertas_de("TOTP-REINICIADO")) == 1
    assert "Secreto TOTP reiniciado" in r.err and "otpauth" not in r.out + r.err  # sin URI en este modo
    # el secreto nuevo aparece exactamente una vez en toda la salida y en ningun otro sitio
    assert r.out.count(primera["secreto_agrupado"]) == 1 and nuevo not in r.out
    s.assert_sin([nuevo, primera["secreto_agrupado"], SECRETO, PW, token, s.codigo(secreto=nuevo)])


def test_totp_reiniciar_token_el_codigo_de_confirmacion_no_se_reutiliza(s):
    token = token_nuevo(s)
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), codigo_nuevo(s)])
    assert r.codigo == 0
    nuevo = r.lineas[0]["secreto_agrupado"].replace(" ", "")
    gastado = s.codigo(secreto=nuevo)
    r = s.login(codigo=gastado, secreto=nuevo)
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n"
    s.avanzar(30)
    assert s.login(secreto=nuevo).codigo == 0  # el del paso siguiente, si
    # y el secreto viejo ya no sirve
    s.avanzar(30)
    assert s.login(codigo=s.codigo()).codigo == 1


def test_totp_reiniciar_token_codigo_incorrecto_cuenta_intentos(s):
    token = token_nuevo(s)
    malo = lambda: next(c for c in ("000000", "111111", "222222")
                        if c not in {totp.codigo(secreto_de(s), totp.contador_en(s.t) + d) for d in (-2, -1, 0, 1, 2)})
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), malo, malo, codigo_nuevo(s)])
    assert r.codigo == 0
    assert [l["estado"] for l in r.lineas] == ["secreto", "codigo_incorrecto", "codigo_incorrecto", "ok"]
    assert r.lineas[1] == {"estado": "codigo_incorrecto", "intentos_restantes": 2}
    assert r.lineas[2] == {"estado": "codigo_incorrecto", "intentos_restantes": 1}
    assert r.err.count("Error: codigo incorrecto") == 2
    assert s.cred().secreto == r.lineas[0]["secreto_agrupado"].replace(" ", "")


def test_totp_reiniciar_token_tres_fallos_abortan_sin_cambiar_nada(s):
    token = token_nuevo(s)
    antes_cred = (s.dir / "admin1.cred").read_bytes()
    malo = lambda: next(c for c in ("000000", "111111", "222222")
                        if c not in {totp.codigo(secreto_de(s), totp.contador_en(s.t) + d) for d in (-2, -1, 0, 1, 2)})
    r = correr(s, "totp-reiniciar", "--token-stdin",
               guion=[token, PW, s.codigo(), malo, malo, malo, codigo_nuevo(s)])
    assert r.codigo == 1 and r.lector.entregadas == 6 and r.lector.guion  # la 4a linea no se lee
    assert [l["estado"] for l in r.lineas] == ["secreto", "codigo_incorrecto", "codigo_incorrecto",
                                               "codigo_incorrecto", "abortado"]
    assert r.lineas[3]["intentos_restantes"] == 0
    assert r.lineas[4] == {"estado": "abortado",
                           "motivo": "no se confirmo el codigo: no se ha guardado ni cambiado nada"}
    assert (s.dir / "admin1.cred").read_bytes() == antes_cred and s.cred().secreto == SECRETO
    assert n_sesiones(s) == 1 and s.eventos("TOTP-REINICIADO") == []
    assert s.estado_auth()["ultimo_paso_totp"] == totp.contador_en(s.t)  # solo el del codigo actual de la fase 1
    assert sesiones.validar_sesion_token(s.con(), token, s.t).estado == "valida"


def test_totp_reiniciar_token_vence_el_plazo_de_300_segundos_en_total(s):
    token = token_nuevo(s)
    antes = (s.dir / "admin1.cred").read_bytes()
    r = correr(s, "totp-reiniciar", "--token-stdin",
               guion=[token, PW, s.codigo(), (200, "000000"), (150, "000000")])
    assert r.codigo == 1 and [l["estado"] for l in r.lineas] == ["secreto", "codigo_incorrecto", "abortado"]
    assert r.lineas[2]["motivo"] == "tiempo agotado: no se ha guardado ni cambiado nada"
    assert r.lector.restantes[-2:] == [300.0, 100.0]  # el plazo restante se recalcula en cada lectura
    assert r.lector.restantes[:3] == [None, None, None]  # token, contrasena y codigo actual: sin plazo
    assert r.reloj.t == 1000 + 200 + 100  # no se durmio: el reloj es el falso
    assert (s.dir / "admin1.cred").read_bytes() == antes and n_sesiones(s) == 1
    assert s.eventos("TOTP-REINICIADO") == []


def test_totp_reiniciar_token_primera_linea_fuera_de_plazo(s):
    token = token_nuevo(s)
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), (301, codigo_nuevo(s))])
    assert r.codigo == 1 and r.lineas[-1]["estado"] == "abortado" and "tiempo agotado" in r.lineas[-1]["motivo"]
    assert s.cred().secreto == SECRETO


def test_totp_reiniciar_token_eof_aborta_sin_cambiar_nada(s):
    token = token_nuevo(s)
    antes = (s.dir / "admin1.cred").read_bytes()
    for guion_final in ([], [EOF], ["000000", EOF]):
        r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), *guion_final])
        assert r.codigo == 1 and r.lineas[0]["estado"] == "secreto" and r.lineas[-1]["estado"] == "abortado"
        assert r.lineas[-1]["motivo"] == "entrada cerrada sin confirmar: no se ha guardado ni cambiado nada"
        assert (s.dir / "admin1.cred").read_bytes() == antes and n_sesiones(s) == 1
        s.avanzar(30)  # (el codigo actual de la fase 1 se gasta en cada pasada)
    assert s.eventos("TOTP-REINICIADO") == []


def test_totp_reiniciar_token_eof_antes_del_secreto_es_un_error_generico(s):
    token = token_nuevo(s)
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW])  # falta el codigo actual
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": auth_cmd.MSG_GENERICO}]
    assert s.cred().secreto == SECRETO


def test_totp_reiniciar_token_sesion_restringida_rechazada(s):
    token = token_nuevo(s, debe_cambiar=True)
    antes = (s.dir / "admin1.cred").read_bytes()
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), codigo_nuevo(s)])
    assert r.codigo == 1 and r.out == "" and r.err == MSG_RESTRINGIDA and r.lector.entregadas == 1
    assert (s.dir / "admin1.cred").read_bytes() == antes and n_sesiones(s) == 1


def test_totp_reiniciar_token_sesion_restringida_rechazada_por_el_propio_comando(sp):
    token = token_nuevo(sp, debe_cambiar=True)
    r = correr(sp, "totp-reiniciar", "--token-stdin", guion=[token, PW, sp.codigo()])
    assert r.codigo == 1 and r.err == "Error: sesion restringida: solo puedes ejecutar 'cambiar-clave'\n"
    assert r.lineas == [{"estado": "error", "motivo": "sesion restringida: solo puedes ejecutar 'cambiar-clave'"}]
    assert r.lector.entregadas == 1 and sp.cred().secreto == SECRETO


def test_totp_reiniciar_token_sin_token_valido(s):
    token_nuevo(s)
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=["x" * 43, PW, s.codigo()])
    assert r.codigo == 1 and r.out == "" and r.err == MSG and r.lector.entregadas == 1
    assert s.cred().secreto == SECRETO


def test_totp_reiniciar_token_credenciales_mal_y_bloqueo_del_login(s):
    token = token_nuevo(s)
    for i in range(2):
        r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, MALA, s.codigo()])
        assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": "credenciales incorrectas"}]
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, "000000"])  # codigo mal con clave bien
    esperado = f"cuenta bloqueada hasta {hora(s.t + 300)}"
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": esperado}]
    assert len(s.eventos("LOGIN-BLOQUEO")) == 1
    # bloqueado: ni con todo correcto se emite el secreto
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, s.codigo(), codigo_nuevo(s)])
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": esperado}]
    assert "secreto" not in r.out and r.lector.entregadas == 3
    assert s.cred().secreto == SECRETO and s.eventos("TOTP-REINICIADO") == []


def test_totp_reiniciar_token_anti_reutilizacion_del_codigo_actual(s):
    """El codigo TOTP actual se verifica con login.verificar_login: uno ya usado se rechaza."""
    s.crear()
    ultimo = s.codigo()
    r = s.run("login", "--token", lineas=[PW, ultimo])
    token = r.out.strip()
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, ultimo])  # el mismo del login
    assert r.codigo == 1 and r.lineas == [{"estado": "error", "motivo": "credenciales incorrectas"}]
    assert s.cred().secreto == SECRETO


def test_totp_reiniciar_token_el_reloj_se_lee_despues_de_recibir_cada_linea(s):
    """Cada linea tarda 2 minutos en llegar: los codigos son validos a la hora de la entrega, no a la del prompt."""
    token = token_nuevo(s)

    def tras_espera(f):
        def leer():
            s.avanzar(120)
            return f()
        return leer

    r = correr(s, "totp-reiniciar", "--token-stdin",
               guion=[token, tras_espera(lambda: PW), tras_espera(lambda: s.codigo()),
                      tras_espera(codigo_nuevo(s))])
    assert r.codigo == 0 and [l["estado"] for l in r.lineas] == ["secreto", "ok"]


def test_totp_reiniciar_token_nada_secreto_fuera_de_lo_permitido(s):
    token = token_nuevo(s)
    actual = s.codigo()
    r = correr(s, "totp-reiniciar", "--token-stdin", guion=[token, PW, actual, codigo_nuevo(s)])
    assert r.codigo == 0
    nuevo = r.lineas[0]["secreto_agrupado"].replace(" ", "")
    confirmacion = s.codigo(secreto=nuevo)
    for texto in (r.err, json.dumps(s.alertas), open(s.tmp / "auditoria.log").read()):
        for prohibido in (token, PW, actual, confirmacion, nuevo, r.lineas[0]["secreto_agrupado"], SECRETO):
            assert prohibido not in texto
    assert PW not in r.out and token not in r.out and actual not in r.out and SECRETO not in r.out
    con = s.con()
    volcado = "".join(str(f) for t in ("sesiones", "auth_estado", "snapshots", "hallazgos")
                      for f in con.execute(f"SELECT * FROM {t}"))
    for prohibido in (nuevo, PW, SECRETO, token):
        assert prohibido not in volcado


def test_totp_reiniciar_token_mismo_flujo_por_un_pipe_real(s, monkeypatch):
    """De punta a punta con lectura real de stdin (un os.pipe): token y datos llegan juntos, con dos Entradas."""
    token = token_nuevo(s)
    r_fd, w_fd = os.pipe()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(fileno=lambda: r_fd))
    monkeypatch.setattr(cli, "_entrada", lambda: auth_cmd.EntradaToken())  # una Entrada distinta por contexto
    try:
        os.write(w_fd, f"{token}\n{PW}\n{s.codigo()}\n".encode())
        os.write(w_fd, b"000000\n")  # un intento fallido y despues EOF: aborta
        os.close(w_fd)
        s.entorno = env_sudo(None)
        s._drenar()
        s._out = s._err = ""
        codigo = cli.main(["totp-reiniciar", "--token-stdin"])
        s._drenar()
    finally:
        os.close(r_fd)
    estados = [json.loads(l)["estado"] for l in s._out.splitlines()]
    assert codigo == 1 and estados == ["secreto", "codigo_incorrecto", "abortado"]
    assert s.cred().secreto == SECRETO


def test_cambiar_clave_token_por_un_pipe_real_todo_junto(s, monkeypatch):
    token = token_nuevo(s)
    r_fd, w_fd = os.pipe()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(fileno=lambda: r_fd))
    monkeypatch.setattr(cli, "_entrada", lambda: auth_cmd.EntradaToken())
    try:
        os.write(w_fd, f"{token}\n{PW}\n{PW2}\n{PW2}\n".encode())
        os.close(w_fd)
        s.entorno = env_sudo(None)
        s._drenar()
        s._out = s._err = ""
        codigo = cli.main(["cambiar-clave", "--token-stdin"])
        s._drenar()
    finally:
        os.close(r_fd)
    assert codigo == 0 and s._out == '{"estado":"ok"}\n' and clave.verificar(PW2, s.cred().clave)


def test_el_parser_acepta_token_stdin_en_los_dos_comandos():
    subs = cli._subcomandos(cli._crear_parser())
    for cmd in ("cambiar-clave", "totp-reiniciar"):
        assert "--token-stdin" in subs[cmd]._option_string_actions


def test_ningun_otro_comando_de_administracion_lee_stdin_para_otra_cosa():
    """El token es la primera linea de stdin: solo los comandos de autenticacion leen lineas de stdin."""
    from pathlib import Path
    raiz = Path(__file__).resolve().parent.parent / "src" / "bastionlx"
    lectores = sorted(str(p.relative_to(raiz)) for p in raiz.rglob("*.py")
                      if re.search(r"sys\.stdin|\binput\(", p.read_text()))
    assert lectores == ["bastionado/auth_cmd.py"]
