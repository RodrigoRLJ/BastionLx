"""Fase 5, bloque 5.1: comando `auditoria [--desde] [--regla] [--limite] [--json]`. Todo con tmp_path, reloj
inyectado, Entrada falsa y entorno de roles simulado; los logs se generan en tmp_path (nunca el real)."""
import json
import os
import tracemalloc
from datetime import datetime, timedelta, timezone

import pytest

from bastionlx import cli, rutas
from bastionlx.alertas import auditlog
from bastionlx.bastionado import autenticador
from test_auth_cmd import PW, SECRETO, Sistema, env_sudo
from test_puerta_sesion import MSG

BASE = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
CLAVES_ENTRADA = ["marca", "regla", "severidad", "detalle", "huella", "hash", "hash_previo"]


@pytest.fixture
def s(tmp_path, monkeypatch, capsys):
    """Puerta permisiva (conftest): sin sesion, para probar el comando en si."""
    return Sistema(tmp_path, monkeypatch, capsys)


@pytest.fixture
def sr(tmp_path, monkeypatch, capsys, autenticador_real):
    """Con la puerta real de sesion."""
    return Sistema(tmp_path, monkeypatch, capsys)


def marca(i):
    return (BASE + timedelta(minutes=i)).isoformat()


def escribir_log(entradas, ruta=None):
    """Log con cadena valida. entradas: (marca, regla, severidad, detalle)."""
    previo = auditlog.HASH_INICIAL
    with open(ruta or rutas.LOG, "w", encoding="utf-8") as f:
        for m, regla, sev, detalle in entradas:
            h = {"severidad": sev, "regla": regla, "huella": f"{regla}:{m}", "detalle": detalle}
            actual = auditlog._hash(previo, m, h)
            f.write(json.dumps({"marca": m, "hallazgo": h, "hash_previo": previo, "hash": actual},
                               sort_keys=True, ensure_ascii=False) + "\n")
            previo = actual


def entradas_n(n, regla="PRUEBA"):
    return [(marca(i), regla, "normal", f"detalle {i}") for i in range(n)]


def lista(r):
    d = json.loads(r.out)
    assert r.out.endswith("\n") and r.out.count("\n") == 1 and r.out.isascii()
    return d


def detalles(r):
    return [e["detalle"] for e in lista(r)["entradas"]]


# ---------------------------------------------------------------- clasificacion y parser

def test_auditoria_es_con_sesion_y_no_sin_sesion():
    assert "auditoria" in autenticador.CON_SESION and "auditoria" not in autenticador.SIN_SESION
    assert autenticador.clasificar("auditoria") == "con-sesion"
    assert "auditoria" in cli.ZONA_ADMIN and "auditoria" not in cli.ZONA_ROOT
    subs = cli._subcomandos(cli._crear_parser())
    listas = [set(autenticador.SIN_SESION), set(autenticador.CON_SESION), set(cli.ZONA_ROOT)]
    assert set(subs) == set().union(*listas)  # el parser real sigue totalmente clasificado
    assert "--token-stdin" in subs["auditoria"]._option_string_actions


# ---------------------------------------------------------------- sesion

def test_sin_sesion_se_niega_con_el_mensaje_unico_y_se_audita(sr):
    sr.crear()
    escribir_log(entradas_n(2))
    r = sr.run("auditoria")
    assert r.codigo == 1 and r.err == MSG and r.out == ""
    ev = sr.eventos("SESION-RECHAZADA")
    assert len(ev) == 1 and "comando=auditoria" in ev[0]["detalle"] and ev[0]["severidad"] == "sospechoso"
    r = sr.run("auditoria", "--json")
    assert r.codigo == 1 and r.out == ""  # nada de JSON en un rechazo


def test_con_sesion_funciona_y_no_audita_su_uso(sr):
    sr.crear()
    sr.login()
    sr.avanzar(30)
    antes = open(rutas.LOG, "rb").read()
    r = sr.run("auditoria")
    assert r.codigo == 0 and r.err == "" and "LOGIN-OK" in r.out
    assert open(rutas.LOG, "rb").read() == antes  # lectura: no escribe nada en el log (ni siquiera revela mas)
    assert sr.eventos("SESION-RECHAZADA") == []


def test_con_token_stdin_funciona_y_sin_token_valido_se_niega(sr):
    sr.crear()
    token = sr.login_token().out.strip()
    sr.avanzar(30)
    r = sr.run("auditoria", "--json", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0 and lista(r)["devueltas"] == 1 and token not in r.out + r.err
    r = sr.run("auditoria", "--json", "--token-stdin", lineas=["x" * 43], env=env_sudo(None))
    assert r.codigo == 1 and r.out == "" and r.err == MSG


def test_sesion_restringida_no_puede(sr):
    sr.crear(debe_cambiar=True)
    sr.login()
    r = sr.run("auditoria")
    assert r.codigo == 1 and r.out == "" and "cambiar-clave" in r.err


# ---------------------------------------------------------------- filtros

def test_orden_mas_reciente_primero(s):
    escribir_log(entradas_n(5))
    assert detalles(s.run("auditoria", "--json")) == [f"detalle {i}" for i in (4, 3, 2, 1, 0)]
    texto = s.run("auditoria").out.splitlines()
    assert [l.split("  ")[-1] for l in texto] == [f"detalle {i}" for i in (4, 3, 2, 1, 0)]


def test_limite_por_defecto_y_valores_validos(s):
    escribir_log(entradas_n(150))
    assert lista(s.run("auditoria", "--json"))["devueltas"] == 100
    d = lista(s.run("auditoria", "--limite", "7", "--json"))
    assert d["devueltas"] == 7 and d["entradas"][0]["detalle"] == "detalle 149"
    assert lista(s.run("auditoria", "--limite", "1", "--json"))["devueltas"] == 1
    assert lista(s.run("auditoria", "--limite", "1000", "--json"))["devueltas"] == 150


@pytest.mark.parametrize("valor", ["0", "1001", "-3", "abc", "1.5", "", " 5", "99999999999999999999", chr(0x663)])
def test_limite_fuera_de_rango_o_mal_formado_se_rechaza(s, capsys, valor):
    escribir_log(entradas_n(3))
    with pytest.raises(SystemExit) as e:
        cli.main(["auditoria", "--limite", valor])
    assert e.value.code == 1
    c = capsys.readouterr()
    assert "--limite" in c.err and "entre 1 y 1000" in c.err and "Traceback" not in c.err and c.out == ""


@pytest.mark.parametrize("valor", ["ayer", "2026-13-01", "2026-02-30", "2026-01-01 10:00:00", "2026-01-01T10:00",
                                   "01-01-2026", "2026-1-1", "2026-01-01T10:00:00Z", "2026-01-01T25:00:00", ""])
def test_desde_mal_formado_se_rechaza(s, capsys, valor):
    with pytest.raises(SystemExit) as e:
        cli.main(["auditoria", "--desde", valor])
    assert e.value.code == 1
    c = capsys.readouterr()
    assert "--desde" in c.err and "ISO 8601" in c.err and "Traceback" not in c.err and c.out == ""


@pytest.mark.parametrize("valor", ["login-fallido", "A;B", "A" * 65, "-X", "", "A--B", "A B", "LOGIN\n", "A-"])
def test_regla_mal_formada_se_rechaza(s, capsys, valor):
    with pytest.raises(SystemExit) as e:
        cli.main(["auditoria", "--regla", valor])
    assert e.value.code == 1
    c = capsys.readouterr()
    assert "--regla" in c.err and "Traceback" not in c.err and c.out == ""


def test_filtro_desde_fecha_y_fecha_hora(s):
    escribir_log([(marca(i * 720), "R", "normal", f"d{i}") for i in range(6)])  # cada 12 h desde 2026-01-01
    assert detalles(s.run("auditoria", "--desde", "2026-01-02", "--json")) == ["d5", "d4", "d3", "d2"]
    assert detalles(s.run("auditoria", "--desde", "2026-01-02T12:00:00", "--json")) == ["d5", "d4", "d3"]
    assert detalles(s.run("auditoria", "--desde", "2026-01-02T12:00:01", "--json")) == ["d5", "d4"]
    assert detalles(s.run("auditoria", "--desde", "2027-01-01", "--json")) == []


def test_desde_compara_el_instante_y_no_el_texto(s):
    escribir_log([("2026-03-01T01:00:00+02:00", "R", "normal", "una_de_la_madrugada_local"),  # = 2026-02-28T23:00Z
                  ("2026-03-01T00:30:00", "R", "normal", "sin_zona_es_utc"),
                  ("2026-03-01T00:10:00.5+00:00", "R", "normal", "con_fraccion")])
    assert detalles(s.run("auditoria", "--desde", "2026-03-01", "--json")) == ["con_fraccion", "sin_zona_es_utc"]


def test_filtro_regla_es_igualdad_exacta(s):
    escribir_log([(marca(0), "LOGIN-OK", "normal", "a"), (marca(1), "LOGIN-FALLIDO", "sospechoso", "b"),
                  (marca(2), "LOGIN", "normal", "c"), (marca(3), "LOGIN-OK", "normal", "d")])
    assert detalles(s.run("auditoria", "--regla", "LOGIN-OK", "--json")) == ["d", "a"]
    assert detalles(s.run("auditoria", "--regla", "LOGIN", "--json")) == ["c"]
    assert detalles(s.run("auditoria", "--regla", "NADA", "--json")) == []


def test_filtros_combinados_y_el_limite_se_aplica_a_las_coincidencias(s):
    escribir_log([(marca(i), "A" if i % 2 else "B", "normal", f"d{i}") for i in range(20)])
    assert detalles(s.run("auditoria", "--regla", "A", "--desde", "2026-01-01T00:05:00", "--limite", "3",
                          "--json")) == ["d19", "d17", "d15"]


# ---------------------------------------------------------------- tamano y memoria

def test_solo_devuelve_hasta_el_limite_con_miles_de_lineas(s):
    escribir_log(entradas_n(5000))
    d = lista(s.run("auditoria", "--limite", "10", "--json"))
    assert d["devueltas"] == 10 == len(d["entradas"]) and d["entradas"][0]["detalle"] == "detalle 4999"
    d = lista(s.run("auditoria", "--limite", "1000", "--json"))
    assert d["devueltas"] == 1000 == len(d["entradas"])
    assert len(s.run("auditoria", "--limite", "1000").out.splitlines()) == 1000


class LectorEspia:
    """Envuelve el fichero real: solo expone readline con tamano (no read, no readlines, no iterar)."""
    llamadas = []

    def __init__(self, f):
        self._f = f

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self._f.close()

    def readline(self, n=-1):
        LectorEspia.llamadas.append(n)
        return self._f.readline(n)


def test_lee_en_streaming_sin_cargar_el_fichero(s, monkeypatch):
    escribir_log(entradas_n(3000))
    LectorEspia.llamadas = []
    monkeypatch.setattr(auditlog, "open", lambda ruta, modo: LectorEspia(open(ruta, modo)), raising=False)
    d = lista(s.run("auditoria", "--limite", "2", "--json"))
    assert [e["detalle"] for e in d["entradas"]] == ["detalle 2999", "detalle 2998"]
    assert len(LectorEspia.llamadas) >= 3000  # leyo linea a linea
    assert all(0 < n <= auditlog.MAX_LINEA_LECTURA + 1 for n in LectorEspia.llamadas)  # siempre con tope


def test_memoria_acotada_con_un_fichero_grande(tmp_path):
    escribir_log([(marca(i), "R", "normal", "x" * 300) for i in range(20000)])
    tam = os.path.getsize(rutas.LOG)
    assert tam > 6_000_000
    tracemalloc.start()
    try:
        entradas, ilegibles = auditlog.leer_recientes(rutas.LOG, 3)
        _, pico = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(entradas) == 3 and ilegibles == 0
    assert pico < 300_000 < tam  # una fraccion del fichero: nunca lo carga entero


def test_una_linea_gigante_no_se_guarda_entera(s, monkeypatch):
    escribir_log(entradas_n(2))
    with open(rutas.LOG, "ab") as f:
        f.write(b"y" * (auditlog.MAX_LINEA_LECTURA * 3) + b"\n")
    LectorEspia.llamadas = []
    monkeypatch.setattr(auditlog, "open", lambda ruta, modo: LectorEspia(open(ruta, modo)), raising=False)
    d = lista(s.run("auditoria", "--json"))
    assert d["devueltas"] == 2 and d["lineas_ilegibles"] == 1
    assert max(LectorEspia.llamadas) <= auditlog.MAX_LINEA_LECTURA + 1


# ---------------------------------------------------------------- lineas ilegibles

def test_lineas_ilegibles_se_cuentan_y_no_se_muestran(s):
    escribir_log(entradas_n(3))
    sucias = [b"esto no es json\n", b"\xff\xfe\x00 binario\n", b"[1, 2, 3]\n", b'"texto"\n', b"{}\n",
              b'{"marca": "no-es-fecha", "hallazgo": {"regla": "R", "severidad": "s", "detalle": "d"},'
              b' "hash_previo": "a", "hash": "b"}\n',
              b'{"marca": "2026-01-01T00:00:00+00:00", "hallazgo": {"regla": 5, "severidad": "s", "detalle": "d"},'
              b' "hash_previo": "a", "hash": "b"}\n',
              b'{"marca": "2026-01-01T00:00:00+00:00", "hallazgo": "x", "hash_previo": "a", "hash": "b"}\n',
              b"[" * 100000 + b"\n", b"\n", b"   \n"]
    with open(rutas.LOG, "ab") as f:
        f.write(b"".join(sucias))
    r = s.run("auditoria", "--json")
    d = lista(r)
    assert d["devueltas"] == 3 and d["lineas_ilegibles"] == len(sucias) - 2  # las lineas en blanco no cuentan
    assert "esto no es json" not in r.out and "binario" not in r.out
    t = s.run("auditoria")
    assert t.codigo == 0 and "esto no es json" not in t.out + t.err and "binario" not in t.out + t.err
    assert len(t.out.splitlines()) == 3 and f"{len(sucias) - 2} linea(s) ilegible(s)" in t.err
    assert "Traceback" not in t.err


def test_entrada_sin_huella_se_acepta_con_huella_vacia(s):
    h = {"severidad": "normal", "regla": "R", "detalle": "d"}
    previo = auditlog.HASH_INICIAL
    actual = auditlog._hash(previo, marca(0), h)
    open(rutas.LOG, "w").write(json.dumps({"marca": marca(0), "hallazgo": h, "hash_previo": previo, "hash": actual}) + "\n")
    d = lista(s.run("auditoria", "--json"))
    assert d["entradas"][0]["huella"] == "" and d["lineas_ilegibles"] == 0


def test_no_verifica_la_cadena(s):
    """Un log con la cadena rota se lista igual (para eso esta verificar-auditoria)."""
    escribir_log(entradas_n(3))
    texto = open(rutas.LOG).read().replace("detalle 1", "detalle X")
    open(rutas.LOG, "w").write(texto)
    assert s.run("verificar-auditoria").codigo == 5
    assert detalles(s.run("auditoria", "--json")) == ["detalle 2", "detalle X", "detalle 0"]


# ---------------------------------------------------------------- log inexistente o ilegible

def test_log_inexistente_se_niega(s):
    for extra in ([], ["--json"]):
        r = s.run("auditoria", *extra)
        assert r.codigo == 1 and r.out == "" and r.err == "Error: no se pudo leer el log de auditoria\n"
        assert "Traceback" not in r.err and rutas.LOG not in r.err


def test_log_ilegible_se_niega(s, tmp_path):
    os.mkdir(rutas.LOG)  # abrirlo como fichero falla (EISDIR) aunque se ejecute como root
    r = s.run("auditoria")
    assert r.codigo == 1 and r.out == "" and r.err == "Error: no se pudo leer el log de auditoria\n"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignora los permisos")
def test_log_sin_permiso_de_lectura_se_niega(s):
    escribir_log(entradas_n(2))
    os.chmod(rutas.LOG, 0)
    try:
        r = s.run("auditoria", "--json")
    finally:
        os.chmod(rutas.LOG, 0o600)
    assert r.codigo == 1 and r.out == "" and "Traceback" not in r.err


def test_log_vacio_no_es_un_error(s):
    open(rutas.LOG, "w").close()
    r = s.run("auditoria")
    assert r.codigo == 0 and r.out == "Sin entradas.\n"
    assert lista(s.run("auditoria", "--json")) == {"entradas": [], "devueltas": 0, "lineas_ilegibles": 0}


# ---------------------------------------------------------------- formato

def test_json_claves_y_campos_de_la_cadena(s):
    escribir_log([(marca(0), "LOGIN-OK", "normal", "primero"), (marca(1), "LOGIN-FALLIDO", "sospechoso", "segundo")])
    lineas = [json.loads(l) for l in open(rutas.LOG)]
    d = lista(s.run("auditoria", "--json"))
    assert list(d) == ["entradas", "devueltas", "lineas_ilegibles"] and d["devueltas"] == 2
    e = d["entradas"][0]
    assert list(e) == CLAVES_ENTRADA
    assert e == {"marca": marca(1), "regla": "LOGIN-FALLIDO", "severidad": "sospechoso", "detalle": "segundo",
                 "huella": f"LOGIN-FALLIDO:{marca(1)}", "hash": lineas[1]["hash"], "hash_previo": lineas[1]["hash_previo"]}
    assert d["entradas"][1]["hash"] == lineas[1]["hash_previo"]  # la cadena se ve


def test_detalle_saneado_en_texto_y_escapado_en_json(s):
    bidi = chr(0x202E)  # control de direccion de texto (categoria Cf)
    malo = "linea1\nlinea2\r\x1b[31mrojo\x1b[0m\x07\x00fin" + bidi + "txt " + "z" * 5000
    escribir_log([(marca(0), "R", "normal", malo), (marca(1), "R", "normal", "ok")])
    t = s.run("auditoria")
    assert t.codigo == 0 and len(t.out.splitlines()) == 2
    for c in t.out:
        assert c == "\n" or (c >= " " and c != "\x7f"), repr(c)  # sin control (el salto es el separador de entradas)
    assert "\x1b" not in t.out and bidi not in t.out
    linea_larga = t.out.splitlines()[1]  # la mas antigua va al final
    assert len(linea_larga) < 400 and linea_larga.endswith("...") and "linea1linea2" in linea_larga
    r = s.run("auditoria", "--json")
    d = lista(r)  # una sola linea ASCII
    assert d["entradas"][1]["detalle"] == malo  # el JSON lleva el valor original, escapado
    assert "\\n" in r.out and "\\u001b" in r.out and "\x1b" not in r.out


def test_texto_una_linea_por_entrada_con_marca_regla_y_severidad(s):
    escribir_log([(marca(0), "LOGIN-OK", "normal", "usuario=admin1 uid=1500 login")])
    assert s.run("auditoria").out == f"{marca(0)}  LOGIN-OK  [normal]  usuario=admin1 uid=1500 login\n"


def test_con_un_log_real_escrito_por_el_programa(s):
    log = auditlog.LogAuditoria(rutas.LOG)
    log.registrar({"severidad": "critico", "regla": "TOTP-REINICIADO", "huella": "h", "detalle": "d"})
    log.registrar({"severidad": "normal", "regla": "LOGOUT", "huella": "h2", "detalle": "d2"})
    d = lista(s.run("auditoria", "--regla", "TOTP-REINICIADO", "--desde", "2000-01-01", "--json"))
    assert d["devueltas"] == 1 and d["entradas"][0]["severidad"] == "critico"
    assert d["entradas"][0]["marca"].endswith("+00:00")


def test_no_hay_secretos_en_la_salida(sr):
    sr.crear()
    token = sr.login_token().out.strip()
    sr.run("login", secretos=["mal", "000000"])
    sr.avanzar(30)
    r = sr.run("auditoria", "--json", "--token-stdin", lineas=[token], env=env_sudo(None))
    assert r.codigo == 0
    for prohibido in (token, PW, SECRETO, sr.cred().clave):
        assert prohibido not in r.out + r.err
