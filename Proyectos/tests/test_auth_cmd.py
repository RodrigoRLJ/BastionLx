"""Comandos de autenticacion (bloque 4.4): login, logout, sesion, cambiar-clave, totp-reiniciar y los comandos
de root directo. Todo con tmp_path, reloj inyectado, Entrada falsa y entorno de roles simulado: no se toca el
sistema real ni /dev/tty (las terminales de las sesiones son /dev/null y /dev/zero, solo se hace stat)."""
import functools
import hashlib
import json
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.baseline import store
from bastionlx.bastionado import auth_cmd, clave, credenciales, roles, sesiones, totp

PW = "AAbb11!!xxyyzz"
PW2 = "ZZyy99##qqwwee"
SECRETO = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
UID = os.getuid()
T0 = 1_700_000_010
TTY = "/dev/null"
TTY2 = "/dev/zero"
USUARIOS = [("admin1", 1500, 1500), ("ana", 1001, 1001), ("juan", 1000, 1000)]


@functools.cache
def hash_pw(pw):
    return clave.hashear(pw)


def env_sudo(tty=TTY, miembros=("admin1",), extra=None, uid=0, euid=0):
    environ = {"SUDO_UID": "1500", "SUDO_USER": "admin1"}
    if tty:
        environ["SUDO_TTY"] = tty
    environ.update(extra or {})
    return roles.entorno_falso(uid=uid, euid=euid, environ=environ, usuarios=USUARIOS,
                               grupos=[("bastionlx", 990, list(miembros))])


def env_root(miembros=("admin1",), environ=None, uid=0, euid=0):
    return roles.entorno_falso(uid=uid, euid=euid, environ=environ or {}, usuarios=USUARIOS,
                               grupos=[("bastionlx", 990, list(miembros))])


class EntradaFalsa(auth_cmd.Entrada):
    """Respuestas guionizadas; un elemento puede ser un callable (respuesta que depende de lo ya mostrado)."""

    def __init__(self, secretos=(), lineas=()):
        self.secretos, self.lineas, self.prompts = list(secretos), list(lineas), []

    @property
    def pedidos(self):
        return len(self.prompts)

    def leer_secreto(self, prompt):
        self.prompts.append(prompt)
        if not self.secretos:
            raise auth_cmd.ErrorEntrada("agotada")
        v = self.secretos.pop(0)
        return v() if callable(v) else v

    def leer_linea(self):
        self.prompts.append("<linea>")
        if not self.lineas:
            raise auth_cmd.ErrorEntrada("agotada")
        return self.lineas.pop(0)


class Notif:
    def __init__(self, destino):
        self.destino = destino

    def enviar_lote(self, hallazgos):
        self.destino.extend(hallazgos)


class Sistema:
    def __init__(self, tmp_path, monkeypatch, capsys):
        self.tmp, self.capsys, self.t = tmp_path, capsys, T0
        self.dir = tmp_path / "auth"
        self.dir.mkdir()
        self.dir.chmod(0o700)
        self.alertas, self.out, self.err = [], "", ""
        self._out = self._err = ""
        self.entrada = EntradaFalsa()
        self.entorno = env_sudo()
        monkeypatch.setattr(rutas, "AUTH", str(self.dir))
        monkeypatch.setattr(cli, "_uid_credenciales", lambda: UID)
        monkeypatch.setattr(cli, "_reloj", lambda: self.t)
        monkeypatch.setattr(cli, "_entrada", lambda: self.entrada)
        monkeypatch.setattr(cli, "_entorno_roles", lambda: self.entorno)
        monkeypatch.setattr(cli, "_crear_notificadores", lambda cfg, syslog: [("falso", Notif(self.alertas))])

    # --- ejecucion ---
    def _drenar(self):
        o, e = self.capsys.readouterr()
        self._out += o
        self._err += e
        self.out += o
        self.err += e

    def run(self, *argv, secretos=(), lineas=(), env=None):
        self.entrada = EntradaFalsa(secretos, lineas)
        self.entorno = env if env is not None else env_sudo()
        self._out = self._err = ""
        self._drenar()
        self._out = self._err = ""
        codigo = cli.main(list(argv))
        self._drenar()
        return SimpleNamespace(codigo=codigo, out=self._out, err=self._err, entrada=self.entrada)

    def avanzar(self, seg):
        self.t += seg

    def secreto_mostrado(self):
        self._drenar()
        return re.search(r"secret=([A-Z2-7]+)", self._out).group(1)

    def codigo_nuevo(self):
        """Respuesta guionizada: codigo valido ahora del secreto que se acaba de mostrar."""
        return lambda: totp.codigo(self.secreto_mostrado(), totp.contador_en(self.t))

    # --- datos ---
    def crear(self, usuario="admin1", pw=PW, debe_cambiar=False, secreto=SECRETO):
        credenciales.guardar(self.dir, usuario, credenciales.Credencial(hash_pw(pw), secreto, "2026", debe_cambiar),
                             uid_esperado=UID)

    def codigo(self, delta=0, secreto=SECRETO):
        return totp.codigo(secreto, totp.contador_en(self.t) + delta)

    def cod_malo(self):
        buenos = {self.codigo(d) for d in (-2, -1, 0, 1, 2)}
        return next(c for c in ("000000", "111111", "222222") if c not in buenos)

    def login(self, pw=PW, codigo=None, tty=TTY, secreto=SECRETO):
        return self.run("login", secretos=[pw, codigo or self.codigo(secreto=secreto)], env=env_sudo(tty))

    def login_token(self, pw=PW, codigo=None):
        return self.run("login", "--token", lineas=[pw, codigo or self.codigo()])

    def con(self):
        return store.abrir(rutas.DB)

    def n_sesiones(self, usuario="admin1"):
        return self.con().execute("SELECT COUNT(*) FROM sesiones WHERE usuario = ?", (usuario,)).fetchone()[0]

    def estado_auth(self, usuario="admin1"):
        return store.leer_auth(self.con(), usuario)

    def sesion_cli(self, tty=TTY):
        t, c = sesiones.identidad_terminal(tty)
        return sesiones.validar_sesion_cli(self.con(), "admin1", 1500, t, c, self.t)

    def cred(self, usuario="admin1"):
        return credenciales.leer(self.dir, usuario, UID)

    def eventos(self, regla=None):
        ruta = self.tmp / "auditoria.log"
        if not ruta.exists():
            return []
        todos = [json.loads(l)["hallazgo"] for l in ruta.read_text().splitlines() if l.strip()]
        return [h for h in todos if regla is None or h["regla"] == regla]

    def alertas_de(self, regla):
        return [h for h in self.alertas if h["regla"] == regla]

    def assert_sin(self, prohibidos, con_stdout=False):
        """Ninguna cadena aparece en ficheros (salvo las credenciales), stderr, alertas ni (opcional) stdout."""
        textos = {"stderr": self.err, "alertas": json.dumps(self.alertas)}
        if con_stdout:
            textos["stdout"] = self.out
        for p in self.tmp.rglob("*"):
            if p.is_file() and self.dir not in p.parents:
                textos[str(p)] = p.read_bytes().decode("latin-1")
        for nombre, texto in textos.items():
            for x in prohibidos:
                assert x not in texto, f"{nombre} contiene un dato sensible"


@pytest.fixture
def s(tmp_path, monkeypatch, capsys):
    return Sistema(tmp_path, monkeypatch, capsys)


def hora(epoch):
    return datetime.fromtimestamp(math.ceil(epoch / 60) * 60, timezone.utc).strftime("%H:%M UTC")


# ---------------------------------------------------------------- Entrada real

def test_entrada_real_usa_getpass_y_sin_tty_falla(monkeypatch):
    llamadas = []
    monkeypatch.setattr(auth_cmd, "_abrir_tty", lambda: None)
    monkeypatch.setattr(auth_cmd.getpass, "getpass", lambda prompt: llamadas.append(prompt) or "valor")
    assert auth_cmd.EntradaReal().leer_secreto("P: ") == "valor"
    assert llamadas == ["P: "]

    def sin_tty():
        raise OSError("sin tty")

    monkeypatch.setattr(auth_cmd, "_abrir_tty", sin_tty)
    with pytest.raises(auth_cmd.ErrorEntrada):
        auth_cmd.EntradaReal().leer_secreto("P: ")
    assert llamadas == ["P: "]  # no cae a leer de stdin


def test_entrada_real_lineas_de_stdin(monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("uno\r\ndos\n"))
    e = auth_cmd.EntradaReal()
    assert (e.leer_linea(), e.leer_linea()) == ("uno", "dos")
    with pytest.raises(auth_cmd.ErrorEntrada):
        e.leer_linea()


# ---------------------------------------------------------------- login

def test_login_ok_abre_sesion_y_audita(s):
    s.crear()
    r = s.login()
    assert r.codigo == 0 and "Sesion abierta" in r.out
    assert s.sesion_cli().estado == "valida"
    ev = s.eventos("LOGIN-OK")
    assert len(ev) == 1 and ev[0]["severidad"] == "normal" and "uid=1500" in ev[0]["detalle"]
    assert TTY in ev[0]["detalle"] and "usuario=admin1" in ev[0]["detalle"]
    assert s.alertas == []  # normal: no se notifica
    assert r.entrada.prompts == ["Contrasena: ", "Codigo TOTP: "]


@pytest.mark.parametrize("pw,cod", [("mal", None), (PW, "000000"), ("mal", "000000")])
def test_login_fallo_mismo_mensaje(s, pw, cod):
    s.crear()
    r = s.login(pw=pw if pw != PW else PW, codigo=cod if cod else s.codigo())
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n" and r.out == ""
    assert s.sesion_cli().estado == "inexistente"
    ev = s.eventos("LOGIN-FALLIDO")
    assert len(ev) == 1 and ev[0]["severidad"] == "sospechoso"
    assert len(s.alertas_de("LOGIN-FALLIDO")) == 1


def test_login_fallo_con_codigo_valido_o_invalido_da_lo_mismo(s):
    s.crear()
    a = s.login(pw="mal")
    b = s.login(codigo=s.cod_malo())
    assert a.err == b.err == "Error: credenciales incorrectas\n" and a.out == b.out == ""


def test_login_tres_fallos_bloquean_y_alertan(s):
    s.crear()
    for _ in range(2):
        assert s.login(pw="mal").err == "Error: credenciales incorrectas\n"
    r = s.login(pw="mal")
    assert r.codigo == 1 and r.err == f"Error: cuenta bloqueada hasta {hora(T0 + 300)}\n"
    assert len(s.eventos("LOGIN-FALLIDO")) == 3
    bl = s.eventos("LOGIN-BLOQUEO")
    assert len(bl) == 1 and bl[0]["severidad"] == "critico"
    assert sorted(h["severidad"] for h in s.alertas) == ["critico", "sospechoso", "sospechoso", "sospechoso"]
    assert len(s.alertas_de("LOGIN-BLOQUEO")) == 1
    # durante el bloqueo un acierto se rechaza, sin evaluar nada ni auditar mas fallos
    r = s.login()
    assert r.codigo == 1 and "cuenta bloqueada" in r.err
    assert s.sesion_cli().estado == "inexistente" and len(s.eventos("LOGIN-FALLIDO")) == 3
    # pasado el bloqueo vuelve a funcionar
    s.avanzar(301)
    assert s.login().codigo == 0


def test_login_bloqueo_escalonado_segundo_es_de_una_hora(s):
    s.crear()
    for _ in range(3):
        s.login(pw="mal")
    s.avanzar(301)
    for _ in range(2):
        s.login(pw="mal")
    r = s.login(pw="mal")
    assert r.err == f"Error: cuenta bloqueada hasta {hora(s.t + 3600)}\n"
    assert len(s.eventos("LOGIN-BLOQUEO")) == 2


def test_login_sin_terminal_se_rechaza_antes_de_pedir(s):
    s.crear()
    for tty in (None, "/dev/no-existe-xyz", "/tmp/nada"):
        r = s.run("login", secretos=[PW, s.codigo()], env=env_sudo(tty))
        assert r.codigo == 1 and "terminal" in r.err and r.entrada.pedidos == 0
    assert s.eventos() == []


def test_login_anti_reutilizacion(s):
    s.crear()
    c = s.codigo()
    assert s.login(codigo=c).codigo == 0
    assert s.run("logout").codigo == 0
    r = s.login(codigo=c)
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n"
    s.avanzar(30)
    assert s.login().codigo == 0


def test_login_no_miembro_y_root_directo_rechazados(s):
    s.crear()
    r = s.run("login", secretos=[PW, s.codigo()], env=env_sudo(miembros=()))
    assert r.codigo == 1 and "no estas autorizado" in r.err and r.entrada.pedidos == 0
    r = s.run("login", secretos=[PW, s.codigo()], env=env_root())
    assert r.codigo == 1 and "no estas autorizado" in r.err and r.entrada.pedidos == 0
    assert s.sesion_cli().estado == "inexistente"


def test_login_debe_cambiar_da_sesion_restringida_y_avisa(s):
    s.crear(debe_cambiar=True)
    r = s.login()
    assert r.codigo == 0 and "cambiar-clave" in r.out
    assert s.sesion_cli().sesion.restringida is True
    assert "restringida" in s.eventos("LOGIN-OK")[0]["detalle"]


def test_login_sustituye_la_sesion_de_la_misma_terminal(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login()
    assert s.n_sesiones() == 1


def test_login_sin_credenciales_o_fichero_ilegible_niega_igual(s):
    r = s.login()
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n"
    assert s.estado_auth() is None  # no se crean filas por usuarios sin credenciales
    s.crear()
    (s.dir / "admin1.cred").chmod(0o644)
    r = s.login()
    assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n" and s.n_sesiones() == 0


# ---------------------------------------------------------------- login --token

def test_login_token_imprime_solo_el_token(s):
    s.crear()
    r = s.login_token()
    assert r.codigo == 0 and r.entrada.prompts == ["<linea>", "<linea>"]
    token = r.out.strip()
    assert r.out == token + "\n" and re.fullmatch(r"[A-Za-z0-9_-]{20,128}", token)
    assert sesiones.validar_sesion_token(s.con(), token, s.t).estado == "valida"
    fila = s.con().execute("SELECT token_hash, tty FROM sesiones").fetchone()
    assert fila == (hashlib.sha256(token.encode()).hexdigest(), "")
    assert "modo token" in s.eventos("LOGIN-OK")[0]["detalle"]
    assert "Sesion abierta" in r.err
    s.assert_sin([token])


def test_login_token_fallos_y_bloqueo_mismos_mensajes(s):
    s.crear()
    r = s.run("login", "--token", lineas=["mal", s.codigo()])
    assert r.codigo == 1 and r.out == "" and r.err == "Error: credenciales incorrectas\n"
    s.run("login", "--token", lineas=[PW, "000000"])
    r = s.run("login", "--token", lineas=["mal", "000000"])
    assert r.out == "" and r.err == f"Error: cuenta bloqueada hasta {hora(T0 + 300)}\n"
    r = s.login_token()
    assert r.codigo == 1 and r.out == "" and "cuenta bloqueada" in r.err
    assert len(s.eventos("LOGIN-BLOQUEO")) == 1 and s.n_sesiones() == 0


def test_login_token_funciona_sin_terminal(s):
    s.crear()
    r = s.run("login", "--token", lineas=[PW, s.codigo()], env=env_sudo(None))
    assert r.codigo == 0 and re.fullmatch(r"\S+\n", r.out)


def test_login_token_con_debe_cambiar_es_restringida(s):
    s.crear(debe_cambiar=True)
    token = s.login_token().out.strip()
    assert sesiones.validar_sesion_token(s.con(), token, s.t).sesion.restringida is True


# ---------------------------------------------------------------- logout y sesion

def test_logout_cierra_solo_la_de_esta_terminal(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login(tty=TTY2)
    r = s.run("logout")
    assert r.codigo == 0 and "Sesion cerrada" in r.out
    assert s.sesion_cli().estado == "inexistente" and s.sesion_cli(TTY2).estado == "valida"
    ev = s.eventos("LOGOUT")
    assert len(ev) == 1 and ev[0]["severidad"] == "normal"


def test_logout_todas_cierra_todas_e_indica_solo_el_numero(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login(tty=TTY2)
    s.avanzar(30)
    s.login_token()
    r = s.run("logout", "--todas")
    assert r.codigo == 0 and s.n_sesiones() == 0 and "3 sesion(es)" in r.out
    assert "cierra 3 sesion(es)" in s.eventos("LOGOUT")[0]["detalle"]


def test_logout_con_token_stdin(s):
    s.crear()
    token = s.login_token().out.strip()
    r = s.run("logout", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and s.n_sesiones() == 0
    assert "token" in s.eventos("LOGOUT")[0]["detalle"]
    assert token not in r.out + r.err
    s.assert_sin([token])


def test_sesion_muestra_tiempos_sin_token_ni_hash(s):
    s.crear()
    s.login()
    s.avanzar(100)
    r = s.run("sesion")
    assert r.codigo == 0
    assert "usuario: admin1" in r.out and f"terminal {TTY}" in r.out and "restringida: no" in r.out
    assert "caduca por inactividad en: 15m 00s" in r.out
    assert "caduca por maximo absoluto en: 3h 58m 20s" in r.out
    assert not re.search(r"[0-9a-f]{32}", r.out) and "token" not in r.out.lower()


def test_sesion_renueva_la_inactividad(s):
    s.crear()
    s.login()
    s.avanzar(800)
    assert s.run("sesion").codigo == 0
    s.avanzar(800)  # 1600 s desde el login pero solo 800 desde el ultimo uso
    assert s.run("sesion").codigo == 0


def test_sesion_con_token_stdin(s):
    s.crear()
    token = s.login_token().out.strip()
    r = s.run("sesion", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and "modo: token" in r.out and token not in r.out
    r = s.run("sesion", "--token-stdin", lineas=["x" * 43], env=env_sudo(None))
    assert r.codigo == 1 and r.err == "Error: no hay sesion: haz login\n"


def test_token_de_otro_usuario_no_vale(s):
    s.crear()
    s.crear("ana")
    tok, _ = sesiones.crear_sesion_token(s.con(), "ana", 1001, s.t)
    r = s.run("sesion", "--token-stdin", lineas=[tok])
    assert r.codigo == 1 and r.err == "Error: no hay sesion: haz login\n"


@pytest.mark.parametrize("cmd", [["logout"], ["logout", "--todas"], ["sesion"], ["cambiar-clave"], ["totp-reiniciar"]])
def test_comandos_con_sesion_se_niegan_sin_sesion(s, cmd):
    s.crear()
    r = s.run(*cmd, secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == "Error: no hay sesion: haz login\n" and r.entrada.pedidos == 0
    assert s.eventos() == []


@pytest.mark.parametrize("cmd", [["logout"], ["sesion"], ["cambiar-clave"], ["totp-reiniciar"]])
def test_sesion_caducada_se_niega_y_audita(s, cmd):
    s.crear()
    s.login()
    s.avanzar(901)
    r = s.run(*cmd, secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == "Error: no hay sesion: haz login\n" and r.entrada.pedidos == 0
    ev = s.eventos("SESION-EXPIRADA")
    assert len(ev) == 1 and ev[0]["severidad"] == "normal"
    assert s.alertas == []


@pytest.mark.parametrize("cmd", [["logout"], ["sesion"], ["cambiar-clave"], ["totp-reiniciar"]])
def test_sesion_de_otra_terminal_no_vale(s, cmd):
    s.crear()
    s.login()
    r = s.run(*cmd, secretos=[PW, PW2, PW2], env=env_sudo(TTY2))
    assert r.codigo == 1 and r.err == "Error: no hay sesion: haz login\n" and r.entrada.pedidos == 0
    assert s.sesion_cli().estado == "valida"


def test_cambiar_clave_y_totp_reiniciar_no_admiten_token(s):
    s.crear()
    s.login_token()
    for cmd in ("cambiar-clave", "totp-reiniciar"):
        r = s.run(cmd, secretos=[PW, PW2, PW2], env=env_sudo(None))
        assert r.codigo == 1 and "terminal" in r.err and r.entrada.pedidos == 0


# ---------------------------------------------------------------- cambiar-clave

def test_cambiar_clave_ok_cierra_todas_las_sesiones(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login(tty=TTY2)
    s.avanzar(30)
    s.login_token()
    antes = s.cred()
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 0 and "haz login de nuevo" in r.out
    assert r.entrada.prompts == ["Contrasena actual: ", "Contrasena nueva: ", "Repite la contrasena nueva: "]
    assert s.n_sesiones() == 0
    c = s.cred()
    assert clave.verificar(PW2, c.clave) and not clave.verificar(PW, c.clave)
    assert c.secreto == SECRETO and c.debe_cambiar is False and c.alta == antes.alta
    ev = s.eventos("CLAVE-CAMBIADA")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and "3 sesion(es)" in ev[0]["detalle"]
    assert len(s.alertas_de("CLAVE-CAMBIADA")) == 1
    s.assert_sin([PW, PW2, c.clave, antes.clave], con_stdout=True)


def test_cambiar_clave_politica_y_coincidencia_sin_repetir_la_clave(s):
    s.crear()
    s.login()
    antes = (s.dir / "admin1.cred").read_bytes()
    debil = "qwertyuiopasdfghjk"
    r = s.run("cambiar-clave", secretos=[PW, debil, debil])
    assert r.codigo == 1 and "politica" in r.err and "mayusculas" in r.err and debil not in r.err + r.out
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2 + "x"])
    assert r.codigo == 1 and "no coinciden" in r.err and PW2 not in r.err + r.out
    assert (s.dir / "admin1.cred").read_bytes() == antes and s.sesion_cli().estado == "valida"
    assert s.eventos("CLAVE-CAMBIADA") == [] and s.eventos("LOGIN-FALLIDO") == []


def test_cambiar_clave_actual_incorrecta_cuenta_como_fallo_y_bloquea(s):
    s.crear()
    s.login()
    antes = (s.dir / "admin1.cred").read_bytes()
    for _ in range(2):
        r = s.run("cambiar-clave", secretos=["mal", PW2, PW2])
        assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n"
    r = s.run("cambiar-clave", secretos=["mal", PW2, PW2])
    assert r.err == f"Error: cuenta bloqueada hasta {hora(T0 + 300)}\n"
    assert len(s.eventos("LOGIN-FALLIDO")) == 3 and len(s.eventos("LOGIN-BLOQUEO")) == 1
    assert (s.dir / "admin1.cred").read_bytes() == antes and s.sesion_cli().estado == "valida"
    # el bloqueo es el mismo del login, y tampoco deja cambiar la clave aunque se acierte
    s.avanzar(30)
    assert "cuenta bloqueada" in s.login().err
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and "cuenta bloqueada" in r.err and (s.dir / "admin1.cred").read_bytes() == antes


def test_cambiar_clave_acierto_pone_a_cero_los_fallos(s):
    s.crear()
    s.login()
    s.run("cambiar-clave", secretos=["mal", PW2, PW2])
    assert s.estado_auth()["fallos"] == 1
    assert s.run("cambiar-clave", secretos=[PW, PW2, PW2]).codigo == 0
    assert s.estado_auth()["fallos"] == 0


def test_cambiar_clave_desde_sesion_restringida_y_luego_login_normal(s):
    s.crear(debe_cambiar=True)
    s.login()
    assert s.run("totp-reiniciar", secretos=[PW, s.codigo()]).err.startswith("Error: sesion restringida")
    assert s.run("cambiar-clave", secretos=[PW, PW2, PW2]).codigo == 0
    assert s.cred().debe_cambiar is False
    s.avanzar(30)
    assert s.login(pw=PW2).codigo == 0 and s.sesion_cli().sesion.restringida is False


def test_cambiar_clave_fallo_al_guardar_no_revoca_ni_audita(s, monkeypatch):
    s.crear()
    s.login()
    antes = (s.dir / "admin1.cred").read_bytes()

    def falla(*a, **k):
        raise credenciales.ErrorCredenciales("no se pudo guardar la credencial")

    monkeypatch.setattr(credenciales, "guardar", falla)
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n"
    assert s.sesion_cli().estado == "valida" and (s.dir / "admin1.cred").read_bytes() == antes
    assert s.eventos("CLAVE-CAMBIADA") == []


def test_cambiar_clave_fallo_al_revocar_informa_y_sale_con_1(s, monkeypatch):
    s.crear()
    s.login()

    def falla(*a, **k):
        raise store.ErrorEstadoAuth("x")

    monkeypatch.setattr(sesiones, "revocar_todas", falla)
    r = s.run("cambiar-clave", secretos=[PW, PW2, PW2])
    assert r.codigo == 1 and "ya vale" in r.err and "logout --todas" in r.err
    assert clave.verificar(PW2, s.cred().clave)  # la credencial nueva ya vale
    assert "FALLO" in s.eventos("CLAVE-CAMBIADA")[0]["detalle"]


# ---------------------------------------------------------------- totp-reiniciar

def test_totp_reiniciar_ok(s):
    s.crear()
    s.login()
    s.avanzar(30)
    s.login_token()
    s.avanzar(30)
    antes = s.cred()
    r = s.run("totp-reiniciar", secretos=[PW, s.codigo(), s.codigo_nuevo()])
    assert r.codigo == 0 and "haz login de nuevo" in r.out
    nuevo = s.cred().secreto
    assert nuevo != SECRETO and clave.verificar(PW, s.cred().clave) and s.cred().alta == antes.alta
    assert r.out.count(nuevo) == 1 and r.out.count(totp.agrupar_secreto(nuevo)) == 1  # URI y grupos de 4
    assert f"secret={nuevo}" in r.out and "otpauth://totp/bastionlx:admin1" in r.out
    assert s.n_sesiones() == 0
    ev = s.eventos("TOTP-REINICIADO")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and len(s.alertas_de("TOTP-REINICIADO")) == 1
    s.assert_sin([PW, nuevo, SECRETO, s.codigo(secreto=nuevo), antes.clave, totp.agrupar_secreto(nuevo)])
    # el codigo de confirmacion no se puede reutilizar; uno posterior del secreto nuevo si sirve
    assert s.login(secreto=nuevo).err == "Error: credenciales incorrectas\n"
    s.avanzar(30)
    assert s.login(secreto=nuevo).codigo == 0
    s.avanzar(30)
    s.run("logout")
    assert s.login(codigo=s.codigo()).codigo == 1  # el secreto viejo ya no vale


def test_totp_reiniciar_exige_contrasena_y_codigo(s):
    s.crear()
    s.login()
    s.avanzar(30)
    antes = (s.dir / "admin1.cred").read_bytes()
    for secretos in ([PW, "000000"], ["mal", s.codigo()]):
        r = s.run("totp-reiniciar", secretos=secretos)
        assert r.codigo == 1 and r.err == "Error: credenciales incorrectas\n" and "secret=" not in r.out
    assert (s.dir / "admin1.cred").read_bytes() == antes and len(s.eventos("LOGIN-FALLIDO")) == 2
    assert s.sesion_cli().estado == "valida"


def test_totp_reiniciar_tres_confirmaciones_falladas_no_cambia_nada(s):
    s.crear()
    s.login()
    s.avanzar(30)
    antes = (s.dir / "admin1.cred").read_bytes()
    estado = s.estado_auth()
    r = s.run("totp-reiniciar", secretos=[PW, s.codigo(), "abcdef", "12345", "000x00"])
    assert r.codigo == 1 and r.err.count("codigo incorrecto") == 3 and "no se ha guardado ni cambiado nada" in r.err
    assert (s.dir / "admin1.cred").read_bytes() == antes and s.sesion_cli().estado == "valida"
    assert s.eventos("TOTP-REINICIADO") == []
    assert s.estado_auth()["ultimo_paso_totp"] == totp.contador_en(s.t) and estado is not None


def test_totp_reiniciar_acepta_confirmacion_al_tercer_intento(s):
    s.crear()
    s.login()
    s.avanzar(30)
    r = s.run("totp-reiniciar", secretos=[PW, s.codigo(), "abcdef", "123", s.codigo_nuevo()])
    assert r.codigo == 0 and s.cred().secreto != SECRETO


def test_totp_reiniciar_sesion_restringida_no_puede(s):
    s.crear(debe_cambiar=True)
    s.login()
    s.avanzar(30)
    r = s.run("totp-reiniciar", secretos=[PW, s.codigo()])
    assert r.codigo == 1 and "restringida" in r.err and r.entrada.pedidos == 0


# ---------------------------------------------------------------- root directo

CMDS_ROOT = [("admin-alta", "admin1"), ("admin-reset", "admin1"), ("admin-desbloquear", "admin1"), ("admin-estado",)]
ENTORNOS_NO_ROOT = [
    env_root(environ={"SUDO_UID": "1500"}),
    env_root(environ={"SUDO_USER": "admin1"}),
    env_root(environ={"SUDO_COMMAND": "/opt/bastionlx/bin/bastionlx-env"}),
    env_root(environ={"SUDO_COMMAND": ""}),
    env_root(uid=1500, euid=1500),
    env_root(uid=1500, euid=0),
    env_sudo(),
]


@pytest.mark.parametrize("cmd", CMDS_ROOT, ids=lambda c: c[0])
@pytest.mark.parametrize("env", ENTORNOS_NO_ROOT, ids=range(len(ENTORNOS_NO_ROOT)))
def test_comandos_de_root_directo_rechazan_sudo_y_no_root(s, cmd, env):
    r = s.run(*cmd, secretos=[PW2, PW2, "123456"], env=env)
    assert r.codigo == 1 and "root directa" in r.err and r.entrada.pedidos == 0 and r.out == ""
    assert not (s.dir / "admin1.cred").exists() and s.eventos("ADMIN-ALTA") == []


def test_admin_alta_ok(s):
    r = s.run("admin-alta", "admin1", secretos=[PW, PW, s.codigo_nuevo()], env=env_root())
    assert r.codigo == 0
    c = s.cred()
    assert c.debe_cambiar is True and clave.verificar(PW, c.clave) and totp.agrupar_secreto(c.secreto) in r.out
    assert r.out.count(c.secreto) == 1 and r.out.count(totp.agrupar_secreto(c.secreto)) == 1
    assert f"secret={c.secreto}" in r.out and "otpauth://totp/bastionlx:admin1" in r.out
    assert (s.dir / "admin1.cred").stat().st_mode & 0o777 == 0o600
    assert s.estado_auth()["ultimo_paso_totp"] == totp.contador_en(s.t)
    ev = s.eventos("ADMIN-ALTA")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and "uid=0" in ev[0]["detalle"]
    assert "objetivo=admin1" in ev[0]["detalle"] and len(s.alertas_de("ADMIN-ALTA")) == 1
    s.assert_sin([PW, c.secreto, c.clave, totp.agrupar_secreto(c.secreto), s.codigo(secreto=c.secreto)])
    # el codigo de la confirmacion no se reutiliza; despues el primer login abre sesion restringida
    assert s.login(pw=PW, secreto=c.secreto).codigo == 1
    s.avanzar(30)
    r = s.login(pw=PW, secreto=c.secreto)
    assert r.codigo == 0 and s.sesion_cli().sesion.restringida is True


def test_admin_alta_rechaza_usuarios_no_validos(s):
    for nombre, texto in (("ana", "no pertenece"), ("nadie", "no existe"), ("Ana", "invalido")):
        r = s.run("admin-alta", nombre, secretos=[PW, PW, "000000"], env=env_root())
        assert r.codigo == 1 and texto in r.err and r.entrada.pedidos == 0
        assert not (s.dir / f"{nombre}.cred").exists()


def test_alta_rechaza_si_ya_tiene_y_reset_si_no_tiene(s):
    s.crear()
    r = s.run("admin-alta", "admin1", secretos=[PW, PW], env=env_root())
    assert r.codigo == 1 and "admin-reset" in r.err and r.entrada.pedidos == 0
    r = s.run("admin-reset", "ana", secretos=[PW, PW], env=env_root(miembros=("admin1", "ana")))
    assert r.codigo == 1 and "admin-alta" in r.err and r.entrada.pedidos == 0


def test_alta_directorio_no_utilizable_falla_antes_de_pedir(s):
    s.dir.chmod(0o755)
    r = s.run("admin-alta", "admin1", secretos=[PW, PW], env=env_root())
    assert r.codigo == 1 and r.entrada.pedidos == 0 and r.out == ""


def test_alta_tres_confirmaciones_falladas_no_guardan_nada(s):
    r = s.run("admin-alta", "admin1", secretos=[PW, PW, "abcdef", "000x00", "1"], env=env_root())
    assert r.codigo == 1 and "no se ha guardado ni cambiado nada" in r.err
    assert not (s.dir / "admin1.cred").exists() and s.estado_auth() is None and s.eventos() == []
    assert not [p for p in s.dir.iterdir()]  # ni temporales


@pytest.mark.parametrize("secretos,texto", [(["qwertyuiopasdfghjk", "qwertyuiopasdfghjk"], "politica"),
                                              ([PW, PW2], "no coinciden")])
def test_alta_valida_la_contrasena_inicial(s, secretos, texto):
    r = s.run("admin-alta", "admin1", secretos=secretos, env=env_root())
    assert r.codigo == 1 and texto in r.err and r.out == "" and r.entrada.pedidos == 2
    assert not (s.dir / "admin1.cred").exists()
    for x in secretos:
        assert x not in r.err


def test_admin_reset_cierra_sesiones_y_pone_a_cero(s):
    s.crear()
    s.login()
    for _ in range(3):
        s.login(pw="mal", tty=TTY2)
    assert s.estado_auth()["bloqueos"] == 1
    antes = s.cred()
    r = s.run("admin-reset", "admin1", secretos=[PW2, PW2, s.codigo_nuevo()], env=env_root())
    assert r.codigo == 0
    c = s.cred()
    assert c.debe_cambiar is True and clave.verificar(PW2, c.clave) and c.secreto not in (SECRETO, "")
    assert c.secreto != antes.secreto and r.out.count(c.secreto) == 1
    a = s.estado_auth()
    assert (a["fallos"], a["bloqueos"], a["bloqueado_hasta"]) == (0, 0, 0.0)
    assert a["ultimo_paso_totp"] == totp.contador_en(s.t) and s.n_sesiones() == 0
    ev = s.eventos("ADMIN-RESET")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and len(s.alertas_de("ADMIN-RESET")) == 1
    s.assert_sin([PW2, c.secreto, c.clave, totp.agrupar_secreto(c.secreto)])
    assert s.login(pw=PW, secreto=c.secreto).codigo == 1  # la clave vieja ya no vale
    s.avanzar(30)
    assert s.login(pw=PW2, secreto=c.secreto).codigo == 0


def test_admin_desbloquear(s):
    s.crear()
    for _ in range(3):
        s.login(pw="mal")
    assert "cuenta bloqueada" in s.login().err
    r = s.run("admin-desbloquear", "admin1", env=env_root())
    assert r.codigo == 0 and r.entrada.pedidos == 0
    ev = s.eventos("ADMIN-DESBLOQUEO")
    assert len(ev) == 1 and ev[0]["severidad"] == "critico" and "uid=0" in ev[0]["detalle"]
    assert len(s.alertas_de("ADMIN-DESBLOQUEO")) == 1
    assert s.login().codigo == 0


def test_admin_desbloquear_errores_claros(s):
    r = s.run("admin-desbloquear", "nadie", env=env_root())
    assert r.codigo == 1 and "no existe" in r.err
    r = s.run("admin-desbloquear", "ana", env=env_root())
    assert r.codigo == 1 and "no pertenece" in r.err
    r = s.run("admin-desbloquear", "ana", env=env_root(miembros=("admin1", "ana")))
    assert r.codigo == 1 and "no tiene credenciales" in r.err
    assert s.eventos("ADMIN-DESBLOQUEO") == []


def test_admin_estado_muestra_marcas_y_nunca_secretos(s):
    s.crear(debe_cambiar=True)
    s.crear("ana")
    s.login()
    for _ in range(3):
        s.login(pw="mal", tty=TTY2)
    c = s.cred()
    r = s.run("admin-estado", "admin1", env=env_root())
    assert r.codigo == 0
    for linea in ("admin1:", "credenciales: si", "debe_cambiar: si", "fallos: 0", "bloqueos: 1",
                  f"bloqueado hasta: {hora(T0 + 300)}", "sesiones abiertas: 1"):
        assert linea in r.out
    r2 = s.run("admin-estado", env=env_root())
    assert r2.codigo == 0 and "admin1:" in r2.out and "ana:" in r2.out
    for x in (SECRETO, c.clave, PW):
        assert x not in r.out + r2.out + r.err
    assert s.eventos("ADMIN-ALTA") == []  # lectura: sin auditoria
    r = s.run("admin-estado", "ana", env=env_root())
    assert r.codigo == 1 and "no pertenece" in r.err


def test_admin_estado_sin_usuarios_y_sin_credenciales(s):
    assert "No hay usuarios" in s.run("admin-estado", env=env_root()).out
    r = s.run("admin-estado", "admin1", env=env_root())
    assert r.codigo == 0 and "credenciales: no" in r.out and "debe_cambiar: -" in r.out


# ---------------------------------------------------------------- fail-closed y robustez

def test_base_no_disponible_niega_sin_pedir_nada(s, monkeypatch):
    s.crear()

    def rota(ruta):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, "abrir", rota)
    r = s.login()
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n" and r.entrada.pedidos == 0


def test_base_corrupta_niega(s):
    s.crear()
    (s.tmp / "t.db").write_bytes(b"esto no es sqlite" * 50)
    r = s.login()
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n"


def test_reloj_incoherente_niega(s):
    s.crear()
    cod = s.codigo()
    s.t = -5
    r = s.login(codigo=cod)
    assert r.codigo == 1 and "cuenta bloqueada" in r.err and s.n_sesiones() == 0


def test_error_de_estado_en_login_es_generico(s, monkeypatch):
    s.crear()

    def falla(*a, **k):
        raise store.ErrorEstadoAuth("detalle interno")

    monkeypatch.setattr(auth_cmd.modulo_login, "verificar_login", falla)
    r = s.login()
    assert r.codigo == 1 and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n" and "detalle" not in r.err


def test_entrada_agotada_y_ctrl_c_dan_codigo_1_sin_traceback(s):
    s.crear()
    r = s.run("login", secretos=[PW])
    assert r.codigo == 1 and "Traceback" not in r.err and r.err == f"Error: {auth_cmd.MSG_GENERICO}\n"

    def ctrl_c():
        raise KeyboardInterrupt

    r = s.run("login", secretos=[ctrl_c])
    assert r.codigo == 1 and "Cancelado" in r.err


def test_fallo_de_auditoria_en_login_ok_no_deja_sesion(s, monkeypatch):
    s.crear()

    def falla(self, h):
        raise OSError("disco lleno")

    monkeypatch.setattr(auditlog.LogAuditoria, "registrar", falla)
    r = s.login()
    assert r.codigo == 1 and "Aviso: no se pudo escribir el log de auditoria" in r.err
    assert "no se abre la sesion" in r.err and s.n_sesiones() == 0
    s.assert_sin([PW])


def test_fallo_de_auditoria_o_alerta_en_fallos_solo_avisa(s, monkeypatch):
    s.crear()

    def falla(self, h):
        raise OSError("disco lleno")

    monkeypatch.setattr(auditlog.LogAuditoria, "registrar", falla)
    r = s.login(pw="mal")
    assert r.codigo == 1 and "Aviso" in r.err and "credenciales incorrectas" in r.err
    assert len(s.alertas_de("LOGIN-FALLIDO")) == 1  # la alerta sale aunque el log falle


def test_fallo_del_notificador_solo_avisa(s, monkeypatch):
    s.crear()

    class Roto:
        def enviar_lote(self, hs):
            raise RuntimeError("smtp caido")

    monkeypatch.setattr(cli, "_crear_notificadores", lambda cfg, syslog: [("roto", Roto())])
    r = s.login(pw="mal")
    assert r.codigo == 1 and "Aviso: el notificador roto fallo" in r.err
    assert len(s.eventos("LOGIN-FALLIDO")) == 1


# ---------------------------------------------------------------- secretos y compatibilidad

def test_ningun_secreto_en_ficheros_ni_salidas_en_un_recorrido_completo(s):
    s.crear()
    s.login()
    s.avanzar(30)
    token = s.login_token().out.strip()
    s.avanzar(30)
    s.login(pw="MalaClave99!!zz", tty=TTY2)
    s.run("sesion")
    s.run("cambiar-clave", secretos=["MalaClave99!!zz", PW2, PW2])
    s.run("totp-reiniciar", secretos=[PW, s.codigo(), s.codigo_nuevo()])
    nuevo = s.cred().secreto
    prohibidos = [PW, PW2, "MalaClave99!!zz", SECRETO, nuevo, totp.agrupar_secreto(nuevo), token, s.cred().clave,
                  s.codigo(), s.codigo(-1), s.codigo(1), s.codigo(secreto=nuevo), s.codigo(1, nuevo)]
    # unica aparicion permitida: el secreto nuevo y el token en stdout (por eso no se mira stdout)
    s.assert_sin(prohibidos)
    assert s.out.count(token) == 1
    assert "otpauth://totp/bastionlx:admin1" in s.out


def test_con_el_autenticador_falso_los_comandos_existentes_no_exigen_sesion(s):  # la puerta real: test_puerta_sesion
    r = s.run("show", "hallazgos")
    assert r.codigo == 0 and "Sin hallazgos" in r.out


def test_ayuda_lista_los_comandos_nuevos(s, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    for nombre in ("login", "logout", "sesion", "cambiar-clave", "totp-reiniciar", "admin-alta", "admin-reset",
                   "admin-desbloquear", "admin-estado"):
        assert nombre in out


def test_asegurar_directorio(tmp_path):
    d = tmp_path / "nuevo"
    assert credenciales.asegurar_directorio(d, uid_esperado=12345) is False and not d.exists()
    anterior = os.umask(0o777)  # el umask no debe recortar el modo
    try:
        assert credenciales.asegurar_directorio(d, uid_esperado=0) is True
    finally:
        os.umask(anterior)
    assert d.stat().st_mode & 0o777 == 0o700
    assert credenciales.asegurar_directorio(d, uid_esperado=0) is False
