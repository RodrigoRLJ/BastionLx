"""Bloque 5.7, parte A: lanzador de escritorio (.desktop e icono SVG), su instalacion y el aviso de arranque.

Solo tests de texto y de sintaxis: no se ejecuta ningun guion, no se toca el sistema y no se abre ninguna ventana.
"""
import configparser
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from bastionlx.gui import app, estilo

RAIZ = Path(__file__).resolve().parent.parent
DESP = RAIZ / "despliegue"
DESKTOP = DESP / "bastionlx-gui.desktop"
SVG = DESP / "bastionlx.svg"
S02 = DESP / "02-instalar.sh"
README_DESP = DESP / "README.md"
SUDOERS = DESP / "sudoers-bastionlx.example"
EXEC = "/opt/bastionlx/bin/bastionlx-gui"
DESTINO_DESKTOP = "/usr/share/applications/bastionlx-gui.desktop"
DESTINO_SVG = "/usr/share/icons/hicolor/scalable/apps/bastionlx.svg"


def _entrada() -> dict:
    cp = configparser.RawConfigParser(interpolation=None, strict=True)
    cp.optionxform = str  # las claves de un .desktop distinguen mayusculas
    cp.read_string(DESKTOP.read_text(encoding="ascii"))
    assert cp.sections() == ["Desktop Entry"]
    return dict(cp["Desktop Entry"])


def _codigo() -> str:
    """El guion sin lineas de comentario ni en blanco."""
    return "\n".join(l for l in S02.read_text(encoding="ascii").splitlines()
                     if l.strip() and not l.lstrip().startswith("#"))


# ------------------------------------------------------------------ .desktop

@pytest.mark.parametrize("ruta", [DESKTOP, SVG], ids=lambda r: r.name)
def test_ficheros_nuevos_existen_y_son_ascii(ruta):
    assert ruta.is_file()
    for n, linea in enumerate(ruta.read_bytes().splitlines(), 1):
        assert all(b <= 0x7F for b in linea), f"{ruta.name}:{n}: caracter no ASCII"
    assert b"\r" not in ruta.read_bytes()  # saltos de linea de Unix


def test_desktop_claves_obligatorias():
    e = _entrada()
    assert e["Type"] == "Application"
    assert e["Name"] == "bastionlx"
    assert e["Comment"].strip() and len(e["Comment"]) <= 80
    assert e["Terminal"] == "false"
    assert e["Categories"] == "System;Security;"
    assert e["StartupNotify"] == "true"
    assert e["Version"] == "1.0"


def test_desktop_exec_es_la_ruta_absoluta_sin_shell_ni_argumentos():
    e = _entrada()
    assert e["Exec"] == EXEC
    assert not re.search(r"[\s;|&$`<>()\"'\\%*?{}~]", e["Exec"])  # ni shell, ni argumentos, ni codigos de campo
    assert e["Exec"].startswith("/")


def test_desktop_sin_ordenes_de_shell_ni_secretos():
    texto = DESKTOP.read_text(encoding="ascii")
    for prohibido in ("sh -c", "bash", "sudo", "env ", "TryExec=sudo", "pkexec", "token", "clave", "password"):
        assert prohibido not in texto.lower(), prohibido
    assert not re.search(r"(?m)^(Exec|TryExec|Path)=.*[;|&$`<>]", texto)
    assert not re.search(r"(?m)^Exec\w*=", texto.replace("Exec=" + EXEC, ""))  # una unica orden Exec


def test_desktop_keywords_solo_ascii():
    e = _entrada()
    for clave, valor in e.items():
        assert valor.isascii(), clave
    assert e.get("Keywords", "").isascii()


def test_desktop_icono_coincide_con_el_svg_instalado():
    assert _entrada()["Icon"] == "bastionlx"
    assert Path(DESTINO_SVG).stem == "bastionlx" and SVG.stem == "bastionlx"
    assert Path(DESTINO_SVG).suffix == ".svg" and DESTINO_SVG.startswith("/usr/share/icons/hicolor/scalable/apps/")


def test_desktop_wmclass_coincide_con_la_ventana():
    assert _entrada()["StartupWMClass"] == app.WM_CLASS == "Bastionlx"


def test_exec_apunta_al_lanzador_que_instala_pip():
    assert (RAIZ / "scripts" / "bastionlx-gui").is_file()
    assert "scripts/bastionlx-gui" in (RAIZ / "pyproject.toml").read_text(encoding="ascii")
    assert "DESTINO=/opt/bastionlx" in S02.read_text(encoding="ascii")
    assert EXEC == "/opt/bastionlx/bin/bastionlx-gui"


@pytest.mark.skipif(shutil.which("desktop-file-validate") is None, reason="desktop-file-validate no esta instalado")
def test_desktop_valida_con_desktop_file_validate():
    r = subprocess.run(["desktop-file-validate", str(DESKTOP)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


# ------------------------------------------------------------------ SVG

def test_svg_es_xml_bien_formado_y_sencillo():
    arbol = ET.parse(SVG)
    raiz = arbol.getroot()
    assert raiz.tag == "{http://www.w3.org/2000/svg}svg"
    assert raiz.get("viewBox") == "0 0 64 64"
    etiquetas = {e.tag.split("}")[-1] for e in raiz.iter()}
    assert etiquetas <= {"svg", "title", "path", "rect", "circle"}  # sin script, image, use, foreignObject, style


def test_svg_sin_scripts_ni_referencias_externas():
    texto = SVG.read_text(encoding="ascii")
    bajo = texto.lower()
    for prohibido in ("<script", "javascript:", "<!doctype", "<!entity", "<image", "<use", "<foreignobject", "<style",
                      "<a ", "http://www.w3.org/1999/xlink", "xlink:"):
        assert prohibido not in bajo, prohibido
    raiz = ET.fromstring(texto)
    for elem in raiz.iter():
        for atributo, valor in elem.attrib.items():
            nombre = atributo.split("}")[-1].lower()
            assert not nombre.startswith("on"), atributo  # onload y compania
            assert nombre != "href", atributo
            assert "http:" not in valor.lower() and "https:" not in valor.lower() and "url(" not in valor.lower(), valor
    # la unica URL es el espacio de nombres del propio SVG
    assert re.findall(r"https?://[^\s\"']+", texto) == ["http://www.w3.org/2000/svg"]


def test_svg_usa_solo_colores_de_la_paleta():
    colores = set(re.findall(r"#[0-9a-fA-F]{6}", SVG.read_text(encoding="ascii")))
    assert colores and colores <= set(estilo.PALETA.values())
    assert estilo.ACENTO in colores and estilo.BLANCO in colores


# ------------------------------------------------------------------ instalador (comprobaciones de texto)

def test_instalador_instala_los_dos_ficheros_con_modo_y_propietario():
    c = _codigo()
    assert 'ejecutar install -m 644 -o root -g root "$origen" "$destino"' in c
    assert f'fichero_publico "$DESPLIEGUE/bastionlx-gui.desktop" {DESTINO_DESKTOP}' in c
    assert f'fichero_publico "$DESPLIEGUE/bastionlx.svg" {DESTINO_SVG}' in c
    # los directorios que falten se crean root:root 755 (los que existen no se tocan)
    assert '[ -d "$d" ] || ejecutar install -d -m 755 -o root -g root "$d"' in c
    assert "for d in /usr/share/applications /usr/share/icons/hicolor/scalable/apps; do" in c


def test_instalador_es_idempotente_solo_copia_si_difiere():
    c = _codigo()
    cuerpo = c[c.index("fichero_publico() {"):c.index("for d in /usr/share/applications")]
    assert "cmp -s" in cuerpo and '[ "$(estado_de "$destino")" = "root:root 644" ]' in cuerpo
    assert 'echo "= $destino ya esta instalado' in cuerpo
    assert cuerpo.index("cmp -s") < cuerpo.index("ejecutar install")  # primero compara, luego instala
    assert "[ ! -L \"$destino\" ]" in cuerpo  # un enlace simbolico en destino no se da por bueno
    assert "cmp" in c[:c.index("fichero_publico()")]  # y cmp esta entre los comandos exigidos al principio
    assert "for orden in python3 install stat mktemp head grep cp cmp; do" in c


def test_instalador_soporta_dry_run_con_ejecutar():
    c = _codigo()
    cuerpo = c[c.index("fichero_publico() {"):]
    # todo lo que escribe en el sistema pasa por ejecutar(), que en --dry-run solo imprime
    for linea in cuerpo.splitlines():
        if re.match(r"\s*(install|update-desktop-database|gtk-update-icon-cache|cp|rm|mkdir|chmod|chown)\b", linea):
            pytest.fail(f"orden que escribe fuera de ejecutar(): {linea}")
    assert 'echo "[dry-run] $*"' in c and "--dry-run) DRY=1" in c
    assert "ejecutar update-desktop-database /usr/share/applications" in c
    assert "ejecutar gtk-update-icon-cache -f -t /usr/share/icons/hicolor" in c


def test_instalador_no_aborta_si_faltan_los_programas_de_cachas():
    c = _codigo()
    for programa in ("update-desktop-database", "gtk-update-icon-cache"):
        assert f"if command -v {programa} >/dev/null 2>&1; then" in c  # SOLO si existe
        i = c.index(f"ejecutar {programa}")
        resto = c[i:i + 300].splitlines()
        assert resto[0].rstrip().endswith("\\") and resto[1].lstrip().startswith("|| echo \"aviso:"), programa
        assert "else" in c[i:i + 400] and f"{programa} no esta instalado: se omite" in c[i:i + 500]
    # las cachas se refrescan despues de instalar los ficheros
    assert c.index(f"fichero_publico \"$DESPLIEGUE/bastionlx.svg\"") < c.index("ejecutar update-desktop-database")
    assert c.index("ejecutar update-desktop-database") < c.index("ejecutar gtk-update-icon-cache")


def test_instalador_valida_el_desktop_si_existe_el_programa_y_solo_avisa():
    c = _codigo()
    assert "if command -v desktop-file-validate >/dev/null 2>&1; then" in c
    i = c.index('desktop-file-validate "$DESPLIEGUE/bastionlx-gui.desktop"')
    assert "|| echo \"aviso:" in c[i:i + 400] and "(no se aborta)" in c[i:i + 400]
    assert i < c.index('fichero_publico "$DESPLIEGUE/bastionlx-gui.desktop"')  # valida el original antes de instalar


def test_instalador_no_ejecuta_la_gui_ni_toca_sudoers():
    c = _codigo()
    for linea in c.splitlines():
        s = linea.strip()
        assert not re.match(r'^"?\$DESTINO/bin/bastionlx-gui"?(\s|$)', s), s
        assert not re.search(r"\b(gtk-launch|xdg-open|nohup|setsid)\b", s), s
    assert "visudo" not in c and "/etc/sudoers" not in c


def test_instalador_comprueba_que_existen_los_ficheros_del_lanzador():
    c = _codigo()
    previo = c[c.index("for f in pyproject.toml"):c.index("[ \"$DRY\" -eq 1 ] && echo \"== MODO")]
    assert "despliegue/bastionlx-gui.desktop" in previo and "despliegue/bastionlx.svg" in previo


def test_mensaje_final_explica_menu_y_copia_al_escritorio():
    texto = S02.read_text(encoding="ascii")
    final = texto[texto.index("Instalacion terminada."):]
    assert 'La GUI esta en el menu de aplicaciones como \\"bastionlx\\"' in final
    assert "cp /usr/share/applications/bastionlx-gui.desktop ~/Desktop/" in final
    assert "de confianza" in final
    assert final.index("menu de aplicaciones") < final.index("Fase 4 (autenticacion propia)")  # el orden de pasos sigue


def test_instalador_sintaxis_bash():
    r = subprocess.run(["bash", "-n", str(S02)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_la_regla_de_sudoers_no_cambia():
    reglas = [l for l in SUDOERS.read_text(encoding="ascii").splitlines() if l.strip() and not l.startswith("#")]
    assert reglas == ["%bastionlx ALL=(root) NOPASSWD: /opt/bastionlx/bin/bastionlx-env"]
    assert "bastionlx-gui" not in SUDOERS.read_text(encoding="ascii")  # la GUI no pide permisos nuevos


# ------------------------------------------------------------------ documentacion del lanzador y de como quitarlo

def test_readme_despliegue_documenta_instalar_y_deshacer():
    s = README_DESP.read_text(encoding="ascii")
    assert "bastionlx-gui.desktop" in s and "bastionlx.svg" in s
    fila = next(l for l in s.splitlines() if l.startswith("| 02 lanzador de escritorio"))
    for clave in (DESTINO_DESKTOP, DESTINO_SVG, "update-desktop-database /usr/share/applications",
                  "gtk-update-icon-cache -f -t /usr/share/icons/hicolor", "rm"):
        assert clave in fila, clave
    assert "cp /usr/share/applications/bastionlx-gui.desktop ~/Desktop/" in s


def test_readme_principal_menciona_el_lanzador():
    s = (RAIZ / "README.md").read_text(encoding="ascii")
    seccion = s[s.index("## Aplicacion grafica (Fase 5)"):]
    assert "Lanzador de escritorio" in seccion and "menu de aplicaciones" in seccion
    assert "cp /usr/share/applications/bastionlx-gui.desktop ~/Desktop/" in seccion


def test_docs_gui_tiene_la_seccion_aspecto_con_la_paleta():
    s = (RAIZ / "docs" / "gui.md").read_text(encoding="ascii")
    seccion = s[s.index("## Aspecto"):]
    for nombre, valor in estilo.PALETA.items():
        assert f"`{nombre}`" in seccion and valor in seccion, nombre
    for clave in ("fail-safe", "Primario.TButton", "Peligro.TButton", "Neutro.TButton", "clam", "PAREJAS"):
        assert clave in seccion, clave


# ------------------------------------------------------------------ aviso de arranque fallido (ventana ademas de stderr)

class TkAviso:
    """Doble de tkinter: registra lo que se abriria, sin ventanas."""

    def __init__(self):
        self.eventos = []
        yo = self

        class Raiz:
            def __init__(self, className=""):
                yo.eventos.append(("Tk", className))

            def withdraw(self):
                yo.eventos.append("withdraw")

            def destroy(self):
                yo.eventos.append("destroy")

        self.Tk = Raiz


class MessageboxFalso:
    def __init__(self, eventos):
        self.eventos = eventos

    def showerror(self, titulo, mensaje, parent=None):
        self.eventos.append(("showerror", titulo, mensaje))


def test_main_en_root_muestra_aviso_ademas_de_stderr_y_sale_con_1(capsys, monkeypatch):
    tk = TkAviso()
    original = app.importlib.import_module
    monkeypatch.setattr(app.importlib, "import_module",
                        lambda nombre, *a: MessageboxFalso(tk.eventos) if nombre == "tkinter.messagebox"
                        else original(nombre, *a))
    avisos = []

    def avisar(mensaje, importar, entorno):
        avisos.append(mensaje)
        app.mostrar_aviso(mensaje, importar, entorno)

    assert app.main(euid=lambda: 0, importar=lambda: (tk, object()), entorno={"DISPLAY": ":0"}, avisar=avisar) == 1
    salida = capsys.readouterr()
    assert "no se debe ejecutar como root" in salida.err and salida.out == ""  # el mensaje por stderr se mantiene
    assert len(avisos) == 1 and "root" in avisos[0]
    assert tk.eventos == [("Tk", app.WM_CLASS), "withdraw", ("showerror", "bastionlx", avisos[0]), "destroy"]


def test_main_sin_pantalla_no_abre_ventana(capsys):
    def importar():
        raise AssertionError("sin DISPLAY no se debe ni importar tkinter para el aviso")

    assert app.main(euid=lambda: 1000, importar=lambda: (1, 2), entorno={}) == 1
    assert "DISPLAY" in capsys.readouterr().err
    app.mostrar_aviso("x", importar, {})  # sin DISPLAY: no hace nada


@pytest.mark.parametrize("fallo", [ImportError("no hay tk"), RuntimeError("x"), OSError("x")])
def test_mostrar_aviso_nunca_lanza(fallo):
    def importar():
        raise fallo
    app.mostrar_aviso("mensaje", importar, {"DISPLAY": ":0"})


def test_mostrar_aviso_con_doble_que_falla_al_abrir_no_lanza():
    class TkRoto:
        def Tk(self, className=""):
            raise RuntimeError("no se pudo abrir la pantalla")

    app.mostrar_aviso("mensaje", lambda: (TkRoto(), None), {"DISPLAY": ":0"})


def test_main_con_el_aviso_por_defecto_y_dobles_no_abre_nada(capsys):
    # los dobles (1, 2) no tienen Tk: el aviso por defecto falla en silencio y el codigo de salida sigue siendo 1
    assert app.main(euid=lambda: 0, importar=lambda: (1, 2), entorno={"DISPLAY": ":0"}) == 1
    assert "root" in capsys.readouterr().err


def test_main_tclerror_tambien_avisa(capsys):
    class TclError(Exception):
        pass

    class TkFalso:
        pass

    TkFalso.TclError = TclError

    def Tk(className=""):
        raise TclError("no display")

    TkFalso.Tk = staticmethod(Tk)
    avisos = []
    codigo = app.main(euid=lambda: 1000, importar=lambda: (TkFalso, object()), entorno={"DISPLAY": ":0"},
                      avisar=lambda m, i, e: avisos.append(m))
    assert codigo == 1 and "no se pudo abrir la ventana" in capsys.readouterr().err
    assert avisos == ["bastionlx-gui: no se pudo abrir la ventana (comprueba la pantalla)"]
