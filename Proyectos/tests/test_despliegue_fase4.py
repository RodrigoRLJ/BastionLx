"""Bloque 4.6: despliegue y documentacion de la Fase 4. Solo tests de texto y de sintaxis: no se ejecuta
ningun guion ni se toca el sistema (bash -n solo lee los ficheros del repo)."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from bastionlx import cli

RAIZ = Path(__file__).resolve().parent.parent
DESP = RAIZ / "despliegue"
PLAN = RAIZ / "docs" / "plan-fase4-v2.md"
README = RAIZ / "README.md"
README_DESP = DESP / "README.md"
E2E = DESP / "PRUEBA-E2E.md"
SUDOERS = DESP / "sudoers-bastionlx.example"
S02 = DESP / "02-instalar.sh"
S03 = DESP / "03-instalar-sudoers.sh"

DOCUMENTOS = [README, README_DESP, E2E, PLAN]
FICHEROS = [SUDOERS, S02, S03, *DOCUMENTOS]
REGLA = "%bastionlx ALL=(root) NOPASSWD: /opt/bastionlx/bin/bastionlx-env"
EVENTOS = ["LOGIN-OK", "LOGIN-FALLIDO", "LOGIN-BLOQUEO", "LOGOUT", "SESION-EXPIRADA", "SESION-RECHAZADA",
           "CLAVE-CAMBIADA", "TOTP-REINICIADO", "ADMIN-ALTA", "ADMIN-RESET", "ADMIN-DESBLOQUEO"]
SUBCOMANDOS_NUEVOS = ["login", "logout", "sesion", "cambiar-clave", "totp-reiniciar", "admin-alta", "admin-reset",
                      "admin-desbloquear", "admin-estado"]


def _t(ruta: Path) -> str:
    return ruta.read_text(encoding="ascii")


def _codigo(ruta: Path) -> str:
    """El guion sin lineas de comentario ni en blanco."""
    return "\n".join(l for l in _t(ruta).splitlines() if l.strip() and not l.lstrip().startswith("#"))


def _desde(ruta: Path, titulo: str) -> str:
    texto = _t(ruta)
    assert titulo in texto, f"{ruta.name}: falta {titulo!r}"
    return texto[texto.index(titulo):]


def _secciones_fase4() -> dict[Path, str]:
    return {README: _desde(README, "## Fase 4: autenticacion propia"),
            README_DESP: _desde(README_DESP, "## Fase 4: autenticacion propia"),
            E2E: _desde(E2E, "## 12. Fase 4: autenticacion propia")}


# --- (a) ASCII ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("ruta", FICHEROS, ids=lambda r: r.name)
def test_ascii_puro(ruta):
    assert ruta.is_file(), ruta
    for n, linea in enumerate(ruta.read_bytes().splitlines(), 1):
        assert all(b <= 0x7F for b in linea), f"{ruta.name}:{n}: caracter no ASCII"


# --- (b) sintaxis -------------------------------------------------------------------------------------

@pytest.mark.parametrize("ruta", [S02, S03], ids=lambda r: r.name)
def test_set_euo_pipefail(ruta):
    texto = _t(ruta)
    assert texto.startswith("#!/bin/bash")
    # 02-instalar.sh conserva "set -eu" (lo exige tests/test_despliegue.py) y anade pipefail aparte
    assert re.search(r"^set -euo pipefail$", texto, re.M) or (
        re.search(r"^set -eu$", texto, re.M) and re.search(r"^set -o pipefail$", texto, re.M)), ruta.name


@pytest.mark.parametrize("ruta", [S02, S03], ids=lambda r: r.name)
def test_sintaxis_bash(ruta):
    if shutil.which("bash") is None:
        pytest.skip("bash no esta disponible")
    r = subprocess.run(["bash", "-n", str(ruta)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# --- (c) sudoers de ejemplo ---------------------------------------------------------------------------

def test_sudoers_una_unica_regla_exacta():
    reglas = [l.strip() for l in _t(SUDOERS).splitlines() if l.strip() and not l.lstrip().startswith("#")]
    assert reglas == [REGLA]
    efectivo = "\n".join(reglas)
    for prohibido in ("SETENV", "env_keep", "*", "?", "[", "ALL=(ALL", "Defaults", "include"):
        assert prohibido not in efectivo, prohibido


def test_sudoers_cabecera_explica_lo_necesario():
    c = _t(SUDOERS)
    cab = c[:c.index(REGLA)]
    assert cab.count("\n") > 3 and all(l.startswith("#") for l in cab.splitlines() if l.strip())
    for clave in ("admin-alta", "visudo -cf", "sudo general", "root:root", "0440"):
        assert clave in cab, clave


# --- (d) 03-instalar-sudoers.sh -----------------------------------------------------------------------

def test_03_valida_antes_de_mover_y_usa_0440():
    c = _codigo(S03)
    assert "visudo -cf" in c
    mover = c.index('mv -f -- "$TEMPORAL" "$DESTINO"')
    assert c.index("visudo -cf") < mover
    assert c.rindex("visudo -cf", 0, mover) > c.index("install -m 0440")
    assert "install -m 0440 -o root -g root" in c
    assert "DESTINO=$DIR_SUDOERS/bastionlx" in c and "DIR_SUDOERS=/etc/sudoers.d" in c


def test_03_exige_root_grupo_y_credenciales():
    c = _codigo(S03)
    assert re.search(r'id -u\)" -ne 0', c)
    assert 'getent group "$GRUPO"' in c and "GRUPO=bastionlx" in c
    assert "DIR_AUTH=/etc/bastionlx/auth" in c and '"$DIR_AUTH"/*.cred' in c
    assert "admin-alta" in c  # el mensaje de negativa explica que hay que hacerlo antes
    assert c.index("admin-alta") < c.index('visudo -cf "$EJEMPLO"')  # la negativa es previa a toda instalacion


def test_03_no_sobrescribe_sin_reemplazar():
    c = _codigo(S03)
    assert "--reemplazar" in c and 'REEMPLAZAR" -ne 1' in c
    assert "diff -u" in c and "cmp -s" in c
    assert c.index('REEMPLAZAR" -ne 1') < c.index("install -m 0440")
    assert "--dry-run" in c
    # nunca borra el sudoers existente ni escribe con redireccion en /etc/sudoers*
    assert not re.search(r"\brm\b[^\n]*(/etc/sudoers|DESTINO)", c)
    assert not re.search(r">\s*/etc/sudoers", c)


def test_02_no_llama_al_sudoers():
    c = _codigo(S02)
    assert "visudo" not in c and "/etc/sudoers" not in c
    # solo lo menciona en el texto de pasos siguientes, nunca como orden ejecutada
    for linea in c.splitlines():
        if "03-instalar-sudoers" in linea:
            assert linea.lstrip().startswith("echo"), linea


# --- (e) 02-instalar.sh -------------------------------------------------------------------------------

def test_02_crea_auth_0700_solo_si_no_existe():
    c = _codigo(S02)
    assert "DIR_AUTH=/etc/bastionlx/auth" in c
    crear = c.index('ejecutar install -d -m 0700 -o root -g root "$DIR_AUTH"')
    assert c[:crear].rstrip().endswith('if [ ! -e "$DIR_AUTH" ] && [ ! -L "$DIR_AUTH" ]; then')
    # si existe, solo avisa: ni chmod ni chown sobre el directorio de credenciales
    assert "aviso:" in c[crear:crear + 900]
    assert not re.search(r"(chmod|chown)[^\n]*(DIR_AUTH|/etc/bastionlx/auth)", c)
    assert not re.search(r"(chmod|chown)\s+-R[^\n]*/etc/bastionlx", c)


def test_02_no_borra_credenciales():
    c = _codigo(S02)
    for linea in c.splitlines():
        if re.search(r"\b(rm|rmdir|shred|unlink|truncate)\b", linea):
            assert "auth" not in linea and ".cred" not in linea and "/etc/bastionlx" not in linea, linea
    assert ".cred" not in c  # ni siquiera los toca
    assert not re.search(r"\bfind\b[^\n]*/etc/bastionlx", c)


def test_02_conserva_el_resto_y_el_shebang_con_i():
    c = _codigo(S02)
    assert '#!$DESTINO/bin/python3 -I' in c and "sed -i" in c and "1s|" in c
    assert c.index('pip" install') < c.index("1s|") < c.index("PRIMERA=$(head -1")
    assert "directorio /etc/bastionlx 755" in c and 'ejecutar install -m 755 -o root -g root "$DESPLIEGUE/bastionlx-env"' in c
    assert c.index("directorio /etc/bastionlx 755") < c.index("DIR_AUTH=/etc/bastionlx/auth")


def test_02_pasos_siguientes_en_orden_de_la_seccion_6():
    c = _t(S02)
    resumen = c[c.index("Fase 4 (autenticacion propia)"):]
    assert resumen.index("admin-alta") < resumen.index("login") < resumen.index("03-instalar-sudoers.sh")
    assert "root directo" in resumen


# --- (f) orden de pasos en los documentos -------------------------------------------------------------

def _en_orden(texto: str, claves: list[str]):
    bajo = texto.lower()
    pos = -1
    for k in claves:
        nuevo = bajo.find(k.lower(), pos + 1)
        assert nuevo != -1, f"{k!r} no aparece (en orden) tras la posicion {pos}"
        pos = nuevo


def test_readmes_orden_de_despliegue():
    for ruta in (README, README_DESP):
        s = _desde(ruta, "### Orden de despliegue seguro")
        _en_orden(s, ["snapshot", "root directo", "02-instalar.sh", "admin-alta", "login", "03-instalar-sudoers.sh"])
        sec = _secciones_fase4()[ruta]
        assert sec.index("admin-alta") < sec.index("03-instalar-sudoers.sh"), ruta.name


def test_e2e_orden_de_preparacion_y_pasos():
    s = _secciones_fase4()[E2E]
    _en_orden(s, ["snapshot", "hora sincronizada", "root directo", "admin1", "F4-1.", "02-instalar.sh", "F4-2.",
                  "admin-alta", "F4-3.", "03-instalar-sudoers.sh", "F4-4.", "login", "F4-15."])
    assert s.index("admin-alta") < s.index("03-instalar-sudoers.sh")
    for n in range(1, 16):
        assert f"**F4-{n}." in s and f"| F4-{n} |" in s, n
    assert s.count("[ ]") >= 30  # casillas OK y Fallo por paso
    for clave in ("timedatectl", "sudo cat /etc/bastionlx/auth/admin1.cred", "sudo ls /etc/bastionlx/auth",
                  "/opt/bastionlx/bin/bastionlx admin-alta admin1", "--token-stdin", "login --token",
                  "provisional", "Fase 5", "NO los pegues"):
        assert clave in s, clave


# --- (g) eventos y subcomandos en PRUEBA-E2E.md -------------------------------------------------------

def test_e2e_menciona_todos_los_eventos_y_subcomandos():
    s = _secciones_fase4()[E2E]
    for ev in EVENTOS:
        assert ev in s, ev
    for sub in SUBCOMANDOS_NUEVOS:
        assert sub in s, sub
    assert "logout --todas" in s


def test_eventos_existen_en_el_codigo():
    from bastionlx.bastionado import auth_cmd

    reales = {getattr(auth_cmd, n) for n in dir(auth_cmd) if n.isupper() and isinstance(getattr(auth_cmd, n), str)}
    assert set(EVENTOS) <= reales


# --- (h) sin secretos ---------------------------------------------------------------------------------

@pytest.mark.parametrize("ruta", FICHEROS, ids=lambda r: r.name)
def test_sin_secretos(ruta):
    t = _t(ruta)
    assert not re.search(r"(?m)^\s*[A-Z2-7]{32}\s*$", t), "secreto base32 de 32 caracteres suelto"
    assert not re.search(r"\b(?:[A-Z2-7]{4}[ -]){7}[A-Z2-7]{4}\b", t), "secreto base32 en grupos de 4"
    assert not re.search(r"\b[A-Z2-7]{32}\b", t), "cadena base32 de 32 caracteres"
    assert not re.search(r"otpauth://totp/\S*secret=[A-Za-z2-7]{8,}", t), "URI otpauth con secreto"
    assert not re.search(r"(?i)\b(password|passwd|contrasena|clave|secreto|secret|totp|token)\w*\s*=\s*[A-Za-z0-9+/!@#%^&*]{6,}", t), \
        "asignacion de un secreto con valor"
    assert not re.search(r"(?i)(contrasena|password|clave)\s*:\s*\S*[0-9]\S*[A-Z]\S*[^\s\w]", t), "contrasena de ejemplo"


# --- (i) los nombres citados existen en el parser real ------------------------------------------------

def _parser_info():
    subs = cli._subcomandos(cli._crear_parser())
    opciones = {"-h", "--help"}
    for p in subs.values():
        opciones |= {o for o in p._option_string_actions}
    return set(subs), opciones


def test_subcomandos_nuevos_existen_en_el_parser():
    subs, _ = _parser_info()
    assert set(SUBCOMANDOS_NUEVOS) <= subs


def test_documentos_citan_solo_subcomandos_y_opciones_reales():
    subs, opciones = _parser_info()
    de_guiones = {"--dry-run", "--reemplazar"}  # opciones de 02/03, no del parser
    cmd = re.compile(r"(?:\$BE|\$B|/opt/bastionlx/bin/bastionlx(?:-env)?)\s+([a-z]+(?:-[a-z]+)*)(?![\w.-])")
    for ruta, sec in _secciones_fase4().items():
        for m in cmd.finditer(sec):
            nombre = m.group(1)
            assert nombre in subs, f"{ruta.name}: subcomando inexistente {nombre!r}"
        # tabla de comandos nuevos: `nombre [opciones]` en la primera columna
        for m in re.finditer(r"(?m)^\| `([a-z]+(?:-[a-z]+)*)[ `]", sec):
            assert m.group(1) in subs, f"{ruta.name}: subcomando inexistente {m.group(1)!r}"
        for m in re.finditer(r"(?<![\w-])(--[a-z]+(?:-[a-z]+)*)", sec):
            assert m.group(1) in opciones | de_guiones, f"{ruta.name}: opcion inexistente {m.group(1)!r}"


def test_opciones_del_modo_token_son_las_del_parser():
    subs = cli._subcomandos(cli._crear_parser())
    assert "--token" in subs["login"]._option_string_actions
    assert "--todas" in subs["logout"]._option_string_actions
    for nombre in ("sesion", "logout", "cambiar-clave", "totp-reiniciar"):  # los dos ultimos, desde la Fase 5 (5.1)
        assert "--token-stdin" in subs[nombre]._option_string_actions


# --- contenido de los README y del plan ---------------------------------------------------------------

@pytest.mark.parametrize("ruta", [README, README_DESP], ids=lambda r: str(r.relative_to(RAIZ)))
def test_readmes_cubren_la_fase4(ruta):
    s = _secciones_fase4()[ruta]
    for clave in ("15 minutos", "4 horas", "TOTP", "modo token", "12 a 128", "2 mayusculas", "2 minusculas",
                  "2 numeros", "2 especiales" if "2 especiales" in s else "2 caracteres especiales",
                  "5 minutos", "1 hora", "solicitar", "estado", "login", "admin-reset", "admin-desbloquear",
                  "sudo su -", "sudo` general", "scan", "30 s", "grabacion de pantalla", "denegacion de servicio",
                  "cambiar-clave", "totp-reiniciar", "terminal", "visudo -cf", "no se instala automaticamente"):
        assert clave in s, f"{ruta.name}: falta {clave!r}"
    for sub in SUBCOMANDOS_NUEVOS:
        assert f"`{sub}" in s, sub


def test_readme_desp_documenta_los_dos_ficheros_nuevos():
    s = _t(README_DESP)
    assert "sudoers-bastionlx.example" in s and "03-instalar-sudoers.sh" in s and "--reemplazar" in s
    assert REGLA in s


def test_plan_estado_y_resultado():
    t = _t(PLAN)
    linea = next(l for l in t.splitlines() if l.startswith("ESTADO:"))
    assert "4.1 a 4.6 implementados" in linea and "revision de seguridad" in linea and "regresion completa" in linea
    res = _desde(PLAN, "## 11. Resultado de la implementacion")
    for clave in ("restringida", "rechazos_sesion", "verificar_clave_actual", "login.py", "credenciales.py",
                  "128*N*r", "64 MiB", "token", "no renueva la inactividad", "reloj"):
        assert clave in res, clave
    for f in ("totp.py", "clave.py", "credenciales.py", "login.py", "sesiones.py", "auth_cmd.py", "autenticador.py"):
        assert (RAIZ / "src" / "bastionlx" / "bastionado" / f).is_file(), f
        assert f in res, f
    assert "test_despliegue_fase4.py" in res


# --- bloque 5.7: el lanzador de escritorio no toca sudoers ni el orden de la Fase 4 ---------------------

def test_57_la_regla_de_sudoers_y_el_instalador_no_cambian_con_el_lanzador():
    reglas = [l.strip() for l in _t(SUDOERS).splitlines() if l.strip() and not l.lstrip().startswith("#")]
    assert reglas == [REGLA] and "bastionlx-gui" not in _t(SUDOERS)
    c = _codigo(S02)
    assert "visudo" not in c and "/etc/sudoers" not in c
    assert not re.search(r"(chmod|chown)[^\n]*(DIR_AUTH|/etc/bastionlx/auth)", c)


def test_57_readme_desp_explica_como_quitar_el_lanzador():
    s = _t(README_DESP)
    fila = next(l for l in s.splitlines() if l.startswith("| 02 lanzador de escritorio"))
    assert "/usr/share/applications/bastionlx-gui.desktop" in fila and "bastionlx.svg" in fila
    assert "update-desktop-database" in fila and "gtk-update-icon-cache" in fila
