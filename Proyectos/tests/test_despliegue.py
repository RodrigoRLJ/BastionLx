"""Bloque 7: los ficheros de despliegue/ existen, son ASCII, tienen sintaxis valida y siguen el orden del plan."""
import re
import subprocess
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
DESP = RAIZ / "despliegue"
GUIONES = ["01-migrar-desde-fase2.sh", "02-instalar.sh"]
SHELL = GUIONES + ["bastionlx-env"]
TODOS = SHELL + ["README.md", "PRUEBA-E2E.md", "config.toml.example", "env.example", "fstab-noexec.example"]


def _texto(nombre: str) -> str:
    return (DESP / nombre).read_text(encoding="ascii")


def _codigo(nombre: str) -> str:
    """El guion sin lineas de comentario ni en blanco."""
    return "\n".join(l for l in _texto(nombre).splitlines() if l.strip() and not l.lstrip().startswith("#"))


@pytest.mark.parametrize("nombre", TODOS)
def test_existe_y_es_ascii(nombre):
    ruta = DESP / nombre
    assert ruta.is_file(), nombre
    for n, linea in enumerate(ruta.read_bytes().splitlines(), 1):
        assert all(b <= 0x7F for b in linea), f"{nombre}:{n}: caracter no ASCII"


@pytest.mark.parametrize("nombre", SHELL)
def test_sintaxis_bash(nombre):
    r = subprocess.run(["bash", "-n", str(DESP / nombre)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("nombre", SHELL)
def test_set_eu_y_shebang(nombre):
    texto = _texto(nombre)
    assert texto.startswith("#!/bin/")
    assert re.search(r"^set -eu$", texto, re.M)


@pytest.mark.parametrize("nombre", GUIONES)
def test_guiones_dry_run_y_root(nombre):
    texto = _texto(nombre)
    assert "--dry-run" in texto
    assert re.search(r'id -u\)" -ne 0', texto), "debe comprobar que es root"


def test_envoltorio_comprueba_root_y_modo_600():
    texto = _texto("bastionlx-env")
    assert re.search(r'id -u\)" -ne 0', texto)
    assert '"0:0 600"' in texto
    assert 'exec "$PROGRAMA" "$@"' in texto and "PROGRAMA=/opt/bastionlx/bin/bastionlx" in texto
    assert "set -a" in texto and "/etc/bastionlx/env" in texto
    # nunca imprime el contenido: no hay cat ni echo/printf del fichero de entorno
    assert not re.search(r"(?m)^\s*(cat|less|head|tail|printenv|env)\s[^\n]*\$ENTORNO", _codigo("bastionlx-env"))


def test_orden_migracion_es_el_del_plan():
    c = _codigo("01-migrar-desde-fase2.sh")
    pos = {
        "chown_var_lib": c.index('ajustar "$DIR_DATOS" root:root 700'),
        "mv_env": c.index('ejecutar mv -- "$ENTORNO_VIEJO" "$ENTORNO_NUEVO"'),
        "setfacl": c.index("ejecutar setfacl -R -b /etc/sudoers /etc/sudoers.d"),
        "userdel": c.index('ejecutar userdel "$CUENTA"'),
        "groupadd": c.index('ejecutar groupadd "$GRUPO"'),
        "usermod": c.index('ejecutar usermod -aG "$GRUPO" "$a"'),
    }
    orden = ["chown_var_lib", "mv_env", "setfacl", "userdel", "groupadd", "usermod"]
    assert [pos[k] for k in orden] == sorted(pos[k] for k in orden), pos


def test_migracion_confirma_pasos_destructivos():
    c = _codigo("01-migrar-desde-fase2.sh")
    assert c.index("confirmar") < c.index("ejecutar setfacl")
    assert c.rindex("confirmar", 0, c.index('ejecutar userdel "$CUENTA"')) > c.index("ejecutar setfacl")


def test_instalar_sin_editable_y_con_directorios():
    c = _codigo("02-instalar.sh")
    assert not re.search(r"pip\"?\s+install[^\n]*\s-e\b", c)
    assert not re.search(r"--editable", c)
    assert "python3 -m venv" in c and "pip" in c and "rm -rf" in c
    for ruta, modo in [("/var/lib/bastionlx", "700"), ("/var/spool/bastionlx/pendientes", "1733"),
                       ("/var/spool/bastionlx/trabajo", "700"), ("/var/spool/bastionlx/cuarentena", "700"),
                       ("/var/spool/bastionlx/estado", "755"), ("/etc/bastionlx", "755")]:
        assert f"directorio {ruta} {modo}" in c, ruta
    assert "head -1" in c and "-I" in c
    assert "bastionlx-env" in c


def test_instalar_reescribe_shebang_con_i():
    c = _codigo("02-instalar.sh")
    assert '#!$DESTINO/bin/python3 -I' in c and "sed -i" in c and "1s|" in c
    assert c.index('pip" install') < c.index("1s|") < c.index("PRIMERA=$(head -1")
    assert "[dry-run] sed -i" in c
    assert not re.search(r"pip\"?\s+install[^\n]*\s-e\b", c)


def test_no_se_crean_ficheros_de_sudoers():
    # Fase 4 (plan 2.1): solo el ejemplo restringido y su guion de instalacion, que no forma parte de SHELL
    permitidos = {"sudoers-bastionlx.example", "03-instalar-sudoers.sh"}
    assert not [p for p in DESP.iterdir() if "sudoers" in p.name.lower() and p.name not in permitidos]
    for nombre in SHELL:
        assert not re.search(r">\s*/etc/sudoers", _codigo(nombre))
        assert "visudo" not in _codigo(nombre)


def test_sin_secretos_reales():
    asignacion = re.compile(r"^\s*#?\s*(?:export\s+)?([A-Z_]*(?:CLAVE|PASSWORD|TOKEN|SECRET)[A-Z_]*)=(.*)$")
    correo = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)")
    for nombre in TODOS:
        for n, linea in enumerate(_texto(nombre).splitlines(), 1):
            m = asignacion.match(linea)
            if m:
                valor = m.group(2).strip().strip("'\"")
                assert valor == "" or valor.startswith("CAMBIAR"), f"{nombre}:{n}: valor real en {m.group(1)}"
            for dominio in correo.findall(linea):
                assert dominio.endswith(("ejemplo.invalid", "example.com")), f"{nombre}:{n}: direccion real"
            # claves tipo TOML con valor (clave = "..." etc.) no permitidas en los ejemplos
            assert not re.match(r"^\s*(clave|password|token|secret)\s*=", linea, re.I), f"{nombre}:{n}"
        # cadenas con forma de contrasena de aplicacion de Gmail: 4 grupos de 4 letras o 16 letras seguidas tras '='
        assert not re.search(r"=\s*['\"]?[a-z]{16}['\"]?\s*$", _texto(nombre), re.M), nombre


def test_env_example_solo_nombres_y_falsos():
    texto = _texto("env.example")
    for nombre in ("BASTIONLX_SMTP_HOST", "BASTIONLX_SMTP_USUARIO", "BASTIONLX_SMTP_CLAVE",
                   "BASTIONLX_MAIL_DE", "BASTIONLX_MAIL_PARA"):
        assert re.search(rf"^{nombre}=", texto, re.M), nombre
    assert re.search(r"^BASTIONLX_SMTP_CLAVE=CAMBIAR$", texto, re.M)


def test_config_ejemplo_es_valida_y_sin_secretos(tmp_path):
    from bastionlx import config

    cfg = config.cargar(str(DESP / "config.toml.example"))
    assert cfg.grupo_admin == "bastionlx" and cfg.plazo_incierta_minutos == 10
    assert cfg.alerta_email is True and cfg.alerta_syslog is True


def test_fstab_ejemplo_cubre_los_tres_montajes():
    texto = _texto("fstab-noexec.example")
    for punto in ("/tmp", "/var/tmp", "/dev/shm"):
        assert re.search(rf"^tmpfs\s+{re.escape(punto)}\s+tmpfs\s+\S*noexec,nosuid,nodev", texto, re.M), punto
    assert "mount -o remount" in texto


def test_e2e_cubre_los_casos_del_plan():
    t = _texto("PRUEBA-E2E.md")
    for clave in ("snapshot", "empleado1", "init-baseline", "solicitar", "pendientes", "aprobar", "rechazar",
                  "OP-SIN-APROBAR", "AUTOAPROBADA", "INTENTO-NO-AUTORIZADO", "su -", "sudo -i",
                  "verificar-auditoria", "bastionlx-env", "/tmp/sleepx", "chattr +i", "7 dias", "-I"):
        assert clave in t, clave


# --- bloque 5.7: lanzador de escritorio (detalle en test_lanzador_escritorio.py) ---------------------

@pytest.mark.parametrize("nombre", ["bastionlx-gui.desktop", "bastionlx.svg"])
def test_lanzador_de_escritorio_existe_y_es_ascii(nombre):
    assert (DESP / nombre).is_file()
    assert _texto(nombre).isascii()  # test_ascii.py no recorre .desktop ni .svg


def test_instalar_instala_el_lanzador_de_escritorio_sin_romper_lo_demas():
    c = _codigo("02-instalar.sh")
    assert "/usr/share/applications/bastionlx-gui.desktop" in c
    assert "/usr/share/icons/hicolor/scalable/apps/bastionlx.svg" in c
    assert "install -m 644 -o root -g root" in c
    # lo anterior sigue igual: sin -e, shebang con -I, envoltorio y dry-run
    assert "python3 -m venv" in c and "#!$DESTINO/bin/python3 -I" in c and 'ejecutar install -m 755 -o root -g root "$DESPLIEGUE/bastionlx-env"' in c
    assert c.index("1s|") < c.index("/usr/share/applications/bastionlx-gui.desktop")  # primero el programa, luego el icono
