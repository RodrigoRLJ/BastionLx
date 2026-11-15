"""Ejecutor (bloque 4): aprobar y ejecutar, rechazar, resolver y revisar. subprocess, log, catalogo,
notificacion y estado publico simulados; nada toca el sistema real."""
import json
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from bastionlx.alertas import auditlog
from bastionlx.bastionado import catalogo, ejecutor
from bastionlx.bastionado.aprobacion import Aprobador, AprobadorDirecto
from bastionlx.bastionado.roles import Admin
from bastionlx.bastionado.solicitudes import Solicitudes

USERMOD = "/usr/sbin/usermod"
ADMIN = Admin(1500, "admin1")


class Reloj:
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def avanzar(self, **kw):
        self.t += timedelta(**kw)


class Ejecutor:
    """subprocess.run simulado: registra la llamada y devuelve `codigo` o lanza `excepcion`."""

    def __init__(self, codigo=0, stdout=b"", stderr=b"", excepcion=None):
        self.llamadas, self.codigo, self.stdout, self.stderr, self.excepcion = [], codigo, stdout, stderr, excepcion

    def __call__(self, argv, **opciones):
        self.llamadas.append((argv, opciones))
        if self.excepcion:
            raise self.excepcion
        return SimpleNamespace(returncode=self.codigo, stdout=self.stdout, stderr=self.stderr)


class LogRoto:
    def registrar(self, hallazgo):
        raise OSError(28, "No space left on device")


def _entorno():
    usuarios = [{"nombre": "juan", "uid": 1000, "gid": 1000, "home": "/home/juan", "shell": "/bin/bash"},
                {"nombre": "admin1", "uid": 1500, "gid": 1500, "home": "/home/admin1", "shell": "/bin/bash"}]
    grupos = [{"nombre": "devs", "gid": 2000, "miembros": []}, {"nombre": "sudo", "gid": 27, "miembros": []},
              {"nombre": "bastionlx", "gid": 990, "miembros": ["admin1"]}]
    return catalogo.entorno_falso(usuarios, grupos)


ARGV = catalogo.validar([USERMOD, "-aG", "devs", "juan"], _entorno())["argv_normalizado"]


@pytest.fixture
def d(tmp_path):
    reloj = Reloj()
    sol = Solicitudes(str(tmp_path / "s.db"), reloj=reloj)
    notificados, estados = [], []
    dep = ejecutor.Dependencias(
        sol=sol, log=auditlog.LogAuditoria(str(tmp_path / "a.log")), entorno=_entorno(),
        notificar=notificados.extend, escribir_estado=estados.append, ejecutor=Ejecutor())
    return SimpleNamespace(dep=dep, sol=sol, reloj=reloj, notificados=notificados, estados=estados,
                           log=str(tmp_path / "a.log"))


def nueva(d, uid=1000, nombre="juan", argv=ARGV):
    return d.sol.crear("operacion", uid, nombre, "sospechoso", argv=list(argv))  # la del catalogo


def reglas(d):
    try:
        return [json.loads(l)["hallazgo"]["regla"] for l in open(d.log)]
    except FileNotFoundError:
        return []


# --- aprobar -------------------------------------------------------------------------------------

def test_ejecuta_sin_shell_con_entorno_limpio_y_argv_exacto(d):
    i = nueva(d)
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 0 and r.estado == "ejecutada"
    [(argv, op)] = d.dep.ejecutor.llamadas
    assert argv == ARGV
    assert op["shell"] is False and op["close_fds"] is True
    assert op["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    assert op["timeout"] == ejecutor.TIMEOUT_EJECUCION and op["stdin"] is subprocess.DEVNULL
    s = d.sol.obtener(i)
    assert s["estado"] == "ejecutada" and s["decidida_por"] == "admin1"
    assert json.loads(s["resultado"])["codigo"] == 0
    assert reglas(d) == ["SOLICITUD-EJECUTANDO", "SOLICITUD-EJECUTADA"]
    assert auditlog.verificar(d.log)[0]
    assert d.estados == [1000]
    assert [h["regla"] for h in d.notificados] == ["SOLICITUD-EJECUTANDO", "SOLICITUD-EJECUTADA"]


def test_codigo_distinto_de_0_fallida(d):
    d.dep.ejecutor = Ejecutor(codigo=1, stderr=b"usermod: fallo")
    i = nueva(d)
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 7 and r.estado == "fallida"
    res = json.loads(d.sol.obtener(i)["resultado"])
    assert res["codigo"] == 1 and res["stderr"] == "usermod: fallo"
    assert reglas(d)[-1] == "SOLICITUD-FALLIDA"


@pytest.mark.parametrize("excepcion", [subprocess.TimeoutExpired(ARGV, 120, output=b"a medias"), OSError("boom")])
def test_timeout_o_excepcion_incierta(d, excepcion):
    d.dep.ejecutor = Ejecutor(excepcion=excepcion)
    i = nueva(d)
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 8 and d.sol.obtener(i)["estado"] == "incierta"
    assert reglas(d)[-1] == "SOLICITUD-INCIERTA" and d.estados == [1000]


def test_salida_acotada_y_saneada(d):
    d.dep.ejecutor = Ejecutor(stdout=b"\x1b[31mrojo\x1b[0m\x07 ok\n" + b"x" * 5000, stderr=b"\x00e\x1b]0;titulo\x07rr")
    i = nueva(d)
    ejecutor.aprobar(d.dep, i, ADMIN)
    res = json.loads(d.sol.obtener(i)["resultado"])
    assert res["stdout"].startswith("rojo ok x") and res["stdout"].endswith(ejecutor.MARCA_RECORTE)
    assert len(res["stdout"].encode()) <= ejecutor.MAX_SALIDA
    assert res["stderr"] == "err"
    for texto in (res["stdout"], res["stderr"]):
        assert not any(ord(c) < 32 or ord(c) == 127 for c in texto)


def test_acotar_no_pasa_de_2_kib_con_utf8():
    assert len(ejecutor.acotar(chr(0xF1).encode() * 3000).encode()) <= ejecutor.MAX_SALIDA
    assert ejecutor.acotar(None) == "" and ejecutor.acotar("a\tb\r\nc") == "a b c"


def test_hash_distinto_rechazado(d):
    i = nueva(d)
    con = sqlite3.connect(d.sol.ruta)
    con.execute("UPDATE solicitudes SET argv = ? WHERE id = ?", (json.dumps([USERMOD, "-aG", "sudo", "--", "juan"]), i))
    con.commit()
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 1 and "hash" in r.mensaje
    assert d.dep.ejecutor.llamadas == [] and d.sol.obtener(i)["estado"] == "pendiente"


def test_revalida_con_el_catalogo(d):
    i = nueva(d)
    d.dep.entorno = catalogo.entorno_falso(  # el grupo devs ya no existe
        [{"nombre": "juan", "uid": 1000, "gid": 1000, "home": "/home/juan", "shell": "/bin/bash"}], [])
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 1 and "catalogo" in r.mensaje and d.dep.ejecutor.llamadas == []


def test_auditoria_fallida_no_ejecuta_y_sigue_pendiente(d):
    d.dep.log = LogRoto()
    i = nueva(d)
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 1 and "auditoria" in r.mensaje and "no se ejecuta" in r.mensaje
    assert d.dep.ejecutor.llamadas == []
    s = d.sol.obtener(i)
    assert s["estado"] == "pendiente" and s["decidida_por"] is None


def test_pendiente_de_mas_de_7_dias_no_se_aprueba(d):
    i = nueva(d)
    d.reloj.avanzar(days=7, seconds=1)
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 1 and d.dep.ejecutor.llamadas == []
    assert d.sol.obtener(i)["estado"] == "rechazada"


def test_solo_desde_pendiente_y_un_solo_uso(d):
    i = nueva(d)
    assert ejecutor.aprobar(d.dep, i, ADMIN).codigo == 0
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 1 and "ejecutada" in r.mensaje and len(d.dep.ejecutor.llamadas) == 1
    assert ejecutor.aprobar(d.dep, 999, ADMIN).codigo == 1


def test_exige_admin(d):
    i = nueva(d)
    assert ejecutor.aprobar(d.dep, i, ("admin1", 1500)).codigo == 1
    assert d.dep.ejecutor.llamadas == []


def test_aprobador_que_niega_no_ejecuta(d):
    class Niega(Aprobador):
        def aprobar(self, solicitud, admin):
            return False

    d.dep.aprobador = Niega()
    i = nueva(d)
    assert ejecutor.aprobar(d.dep, i, ADMIN).codigo == 1
    assert d.dep.ejecutor.llamadas == [] and d.sol.obtener(i)["estado"] == "pendiente"
    assert AprobadorDirecto().aprobar({}, ADMIN) is True
    with pytest.raises(NotImplementedError):
        Aprobador().aprobar({}, ADMIN)


def test_autoaprobada_marcada_y_notificada(d):
    i = nueva(d, uid=1500, nombre="admin1")
    r = ejecutor.aprobar(d.dep, i, ADMIN)
    assert r.codigo == 0 and "autoaprobada" in r.mensaje
    assert reglas(d)[0] == "AUTOAPROBADA"
    auto = [h for h in d.notificados if h["regla"] == "AUTOAPROBADA"]
    assert len(auto) == 1 and auto[0]["severidad"] == "critico" and "admin1" in auto[0]["detalle"]


def test_no_autoaprobada_si_es_otro(d):
    ejecutor.aprobar(d.dep, nueva(d), ADMIN)
    assert "AUTOAPROBADA" not in reglas(d)


# --- rechazar ------------------------------------------------------------------------------------

def test_rechazar(d):
    i = nueva(d)
    r = ejecutor.rechazar(d.dep, i, ADMIN, "no procede\x1b[2J" + "x" * 500)
    assert r.codigo == 0
    s = d.sol.obtener(i)
    assert s["estado"] == "rechazada" and s["decidida_por"] == "admin1"
    assert s["resultado"].startswith("rechazada por admin1: no procede") and "\x1b" not in s["resultado"]
    assert len(s["resultado"]) <= len("rechazada por admin1: ") + ejecutor.MAX_MOTIVO
    assert reglas(d) == ["SOLICITUD-RECHAZADA"] and d.estados == [1000]
    assert ejecutor.rechazar(d.dep, i, ADMIN).codigo == 1  # ya no esta pendiente


def test_rechazar_sin_auditoria_no_rechaza(d):
    d.dep.log = LogRoto()
    i = nueva(d)
    assert ejecutor.rechazar(d.dep, i, ADMIN).codigo == 1
    assert d.sol.obtener(i)["estado"] == "pendiente"


# --- resolver y revisar --------------------------------------------------------------------------

def _incierta(d):
    i = nueva(d)
    d.sol.pasar_a_ejecutando(i, "admin1")
    d.reloj.avanzar(minutes=11)
    assert d.sol.marcar_inciertas() == [i]
    return i


@pytest.mark.parametrize("ejecutada,estado", [(True, "ejecutada"), (False, "fallida")])
def test_resolver_desde_incierta(d, ejecutada, estado):
    i = _incierta(d)
    r = ejecutor.resolver(d.dep, i, ADMIN, ejecutada)
    assert r.codigo == 0 and d.sol.obtener(i)["estado"] == estado
    assert reglas(d) == ["SOLICITUD-RESUELTA"] and d.estados == [1000]


def test_resolver_solo_desde_incierta(d):
    i = nueva(d)
    assert ejecutor.resolver(d.dep, i, ADMIN, True).codigo == 1
    assert d.sol.obtener(i)["estado"] == "pendiente"
    d.sol.pasar_a_ejecutando(i, "admin1")
    assert ejecutor.resolver(d.dep, i, ADMIN, True).codigo == 1
    assert d.sol.obtener(i)["estado"] == "ejecutando" and reglas(d) == []


def test_revisar_pasa_a_incierta_lo_vencido_y_audita(d):
    vieja, reciente, pendiente = nueva(d), nueva(d, uid=1001, nombre="ana"), nueva(d)
    d.sol.pasar_a_ejecutando(vieja, "admin1")
    d.reloj.avanzar(minutes=8)
    d.sol.pasar_a_ejecutando(reciente, "admin1")
    d.reloj.avanzar(minutes=3)
    r = ejecutor.revisar(d.dep, ADMIN, timedelta(minutes=10))
    assert r.codigo == 0
    assert [d.sol.obtener(x)["estado"] for x in (vieja, reciente, pendiente)] == ["incierta", "ejecutando", "pendiente"]
    assert reglas(d) == ["SOLICITUD-INCIERTA"]
    [h] = d.notificados
    assert h["severidad"] == "sospechoso" and h["huella"] == f"SOLICITUD-INCIERTA:{vieja}:incierta"
    assert d.estados == [1000]
    assert "Pasadas a incierta: 1" in r.mensaje and f"#{vieja}" in r.mensaje
    # una segunda revision no repite, pero sigue listando la incierta sin resolver
    r2 = ejecutor.revisar(d.dep, ADMIN, timedelta(minutes=10))
    assert "Pasadas a incierta: 0" in r2.mensaje and f"#{vieja}" in r2.mensaje and reglas(d) == ["SOLICITUD-INCIERTA"]
