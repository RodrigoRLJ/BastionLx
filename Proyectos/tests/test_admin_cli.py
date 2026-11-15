"""Zona de administracion del CLI (bloque 4): control de admin en todos los subcomandos, intentos no
autorizados, ver, aprobar, rechazar, resolver y revisar con rutas fijas en tmp_path y ejecucion simulada."""
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from bastionlx import cli, rutas
from bastionlx.bastionado import catalogo
from bastionlx.bastionado.solicitudes import Solicitudes
from conftest import entorno_admin
from test_ejecutor import ARGV, Ejecutor, _entorno

COMANDOS_ADMIN = [["init-baseline"], ["scan"], ["show"], ["verificar-auditoria"], ["pendientes"], ["ver", "1"],
                  ["aprobar", "1"], ["rechazar", "1"], ["resolver", "1", "--ejecutada"], ["revisar"]]
NO_ADMIN = {
    "sin root": dict(uid=1000, euid=1000, sudo_uid=None, sudo_user=None),
    "root directo": dict(sudo_uid=None, sudo_user=None),
    "fuera del grupo": dict(sudo_uid=1000, sudo_user="juan"),
}


@pytest.fixture
def entorno(monkeypatch):
    """Catalogo, notificadores y ejecutor simulados; devuelve los objetos para inspeccionarlos."""
    lotes, estados = [], []
    ej = Ejecutor()
    monkeypatch.setattr(cli.catalogo, "entorno_real", lambda grupo: _entorno())
    monkeypatch.setattr(cli, "_crear_notificadores",
                        lambda cfg, syslog: [("fake", SimpleNamespace(enviar_lote=lotes.extend))])
    monkeypatch.setattr(cli, "_ejecutar", ej)
    monkeypatch.setattr(cli.buzon, "escribir_estado", lambda uid, regs, chown=None: estados.append(uid))
    return SimpleNamespace(lotes=lotes, estados=estados, ej=ej)


def nueva(uid=1000, nombre="juan", argv=ARGV, reloj=None):
    sol = Solicitudes(rutas.DB, **({"reloj": reloj} if reloj else {}))
    return sol.crear("operacion", uid, nombre, "sospechoso", argv=list(argv))  # la del catalogo


def estado(i):
    return Solicitudes(rutas.DB).obtener(i)


def reglas():
    try:
        return [json.loads(l)["hallazgo"]["regla"] for l in open(rutas.LOG)]
    except FileNotFoundError:
        return []


# --- control de admin ----------------------------------------------------------------------------

@pytest.mark.parametrize("caso", NO_ADMIN, ids=list(NO_ADMIN))
@pytest.mark.parametrize("argv", COMANDOS_ADMIN, ids=lambda a: a[0])
def test_cada_subcomando_de_administracion_se_niega(monkeypatch, capsys, entorno, argv, caso):
    i = nueva()
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(**NO_ADMIN[caso]))
    assert cli.main(argv) == 1
    err = capsys.readouterr().err
    assert "no estas autorizado" in err and "Traceback" not in err
    assert estado(i)["estado"] == "pendiente" and entorno.ej.llamadas == []
    assert reglas() == ["INTENTO-NO-AUTORIZADO"]


def test_intento_no_autorizado_se_registra_en_log_y_syslog(monkeypatch, capsys):
    enviados = []
    monkeypatch.setattr(cli, "_crear_syslog", lambda cfg: SimpleNamespace(enviar=enviados.append, anclar=lambda h: None))
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(sudo_uid=1000, sudo_user="juan"))
    assert cli.main(["aprobar", "3"]) == 1
    [linea] = open(rutas.LOG).readlines()
    h = json.loads(linea)["hallazgo"]
    assert h["regla"] == "INTENTO-NO-AUTORIZADO" and h["severidad"] == "sospechoso"
    assert "'aprobar'" in h["detalle"] and "SUDO_UID 1000" in h["detalle"] and "SUDO_USER juan" in h["detalle"]
    assert enviados == [h]


def test_intento_sin_poder_escribir_el_log_no_falla(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "no-existe" / "auditoria.log"))
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(uid=1000, euid=1000, sudo_uid=None))
    assert cli.main(["scan"]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_sin_grupo_admin_en_la_config_se_niega(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[bastionlx]\ngrupo_admin = ""\n')
    monkeypatch.setattr(rutas, "CONFIG", str(cfg))
    assert cli.main(["show"]) == 1
    assert "grupo_admin" in capsys.readouterr().err


def test_grupo_admin_configurado_inexistente_se_niega(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "c.toml"
    cfg.write_text('[bastionlx]\ngrupo_admin = "seguridad"\n')
    monkeypatch.setattr(rutas, "CONFIG", str(cfg))
    assert cli.main(["show"]) == 1
    assert "no existe" in capsys.readouterr().err


def test_estado_y_solicitar_no_exigen_admin(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_entorno_roles", lambda: entorno_admin(uid=1000, euid=1000, sudo_uid=None))
    assert cli.main(["estado"]) == 0
    assert reglas() == []


@pytest.mark.parametrize("argv", [["ver"], ["ver", "abc"], ["aprobar", "0"], ["rechazar", "-1"], ["aprobar", "1", "--db", "x"]])
def test_errores_de_uso_salen_1(argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 1


# --- ver, aprobar, rechazar, resolver, revisar ---------------------------------------------------

def test_ver(entorno, capsys):
    i = nueva(nombre="ju\x1b[31man")
    assert cli.main(["ver", str(i)]) == 0
    out = capsys.readouterr().out
    s = estado(i)
    for campo in (f"id:          {i}", "tipo:        operacion", "solicitante: juan (uid 1000)", "severidad:   sospechoso",
                  "estado:      pendiente", f"creada:      {s['creada']}", "/usr/sbin/usermod -aG devs -- juan",
                  f"hash_argv:   {s['hash_argv']}"):
        assert campo in out
    assert "\x1b" not in out


def test_ver_inexistente(entorno, capsys):
    assert cli.main(["ver", "42"]) == 1
    assert "no existe" in capsys.readouterr().err


def test_aprobar_ejecuta_y_sale_0(entorno, capsys):
    i = nueva()
    assert cli.main(["aprobar", str(i)]) == 0
    [(argv, op)] = entorno.ej.llamadas
    assert argv == ARGV and op["shell"] is False
    s = estado(i)
    assert s["estado"] == "ejecutada" and s["decidida_por"] == "admin1"
    assert reglas() == ["SOLICITUD-EJECUTANDO", "SOLICITUD-EJECUTADA"] and entorno.estados == [1000]


@pytest.mark.parametrize("ej,codigo,final", [
    (Ejecutor(codigo=3), 7, "fallida"),
    (Ejecutor(excepcion=__import__("subprocess").TimeoutExpired(ARGV, 1)), 8, "incierta"),
])
def test_aprobar_codigos_7_y_8(entorno, monkeypatch, ej, codigo, final):
    monkeypatch.setattr(cli, "_ejecutar", ej)
    i = nueva()
    assert cli.main(["aprobar", str(i)]) == codigo
    assert estado(i)["estado"] == final


def test_aprobar_con_log_roto_no_ejecuta(entorno, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(rutas, "LOG", str(tmp_path / "no-existe" / "auditoria.log"))
    i = nueva()
    assert cli.main(["aprobar", str(i)]) == 1
    assert "no se ejecuta" in capsys.readouterr().err
    assert entorno.ej.llamadas == [] and estado(i)["estado"] == "pendiente"


def test_aprobar_pendiente_de_mas_de_7_dias_falla(entorno, capsys):
    hace = datetime.now(timezone.utc) - timedelta(days=8)
    i = nueva(reloj=lambda: hace)
    assert cli.main(["aprobar", str(i)]) == 1
    assert entorno.ej.llamadas == [] and estado(i)["estado"] == "rechazada"
    assert "SOLICITUD-RECHAZADA-AUTO" in reglas()


def test_autoaprobada_desde_el_cli_notifica_critico(entorno, capsys):
    i = nueva(uid=1500, nombre="admin1")
    assert cli.main(["aprobar", str(i)]) == 0
    assert "autoaprobada" in capsys.readouterr().out
    assert reglas()[0] == "AUTOAPROBADA"
    assert any(h["regla"] == "AUTOAPROBADA" and h["severidad"] == "critico" for h in entorno.lotes)


def test_rechazar_con_motivo(entorno, capsys):
    i = nueva()
    assert cli.main(["rechazar", str(i), "--motivo", "sin ticket"]) == 0
    s = estado(i)
    assert s["estado"] == "rechazada" and s["decidida_por"] == "admin1" and "sin ticket" in s["resultado"]
    assert reglas() == ["SOLICITUD-RECHAZADA"] and entorno.estados == [1000]
    assert cli.main(["rechazar", str(i)]) == 1


def _a_incierta(i):
    hace = datetime.now(timezone.utc) - timedelta(minutes=30)
    sol = Solicitudes(rutas.DB, reloj=lambda: hace)
    assert sol.pasar_a_ejecutando(i, "admin1")


def test_resolver_exige_exactamente_una_opcion(entorno, capsys):
    i = nueva()
    assert cli.main(["resolver", str(i)]) == 1
    assert cli.main(["resolver", str(i), "--ejecutada", "--no-ejecutada"]) == 1
    assert "exactamente una" in capsys.readouterr().err


def test_revisar_y_resolver(entorno, capsys):
    i = nueva()
    assert cli.main(["resolver", str(i), "--ejecutada"]) == 1  # pendiente: no se resuelve
    _a_incierta(i)
    assert cli.main(["revisar"]) == 0
    out = capsys.readouterr().out
    assert "Pasadas a incierta: 1" in out and f"#{i}" in out
    assert estado(i)["estado"] == "incierta" and reglas() == ["SOLICITUD-INCIERTA"]
    assert any(h["regla"] == "SOLICITUD-INCIERTA" for h in entorno.lotes)
    assert cli.main(["resolver", str(i), "--no-ejecutada"]) == 0
    assert estado(i)["estado"] == "fallida" and reglas()[-1] == "SOLICITUD-RESUELTA"


def test_revisar_respeta_el_plazo_configurado(entorno, monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "c.toml"
    cfg.write_text("[bastionlx]\nplazo_incierta_minutos = 60\n")
    monkeypatch.setattr(rutas, "CONFIG", str(cfg))
    i = nueva()
    _a_incierta(i)  # hace 30 minutos
    assert cli.main(["revisar"]) == 0
    assert estado(i)["estado"] == "ejecutando"


@pytest.mark.parametrize("valor", ["2", "true", '"10"'])
def test_plazo_incierta_invalido(tmp_path, valor):
    from bastionlx import config
    cfg = tmp_path / "c.toml"
    cfg.write_text(f"[bastionlx]\nplazo_incierta_minutos = {valor}\n")
    with pytest.raises(config.ConfigError, match="plazo_incierta_minutos"):
        config.cargar(str(cfg))
