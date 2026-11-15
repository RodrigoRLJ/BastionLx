"""El codigo (src/, tests/) y el README son ASCII puro: los caracteres no ASCII dan problemas de codificacion."""
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
DESPLIEGUE = RAIZ / "despliegue"
FICHEROS = sorted([
    *(RAIZ / "src").rglob("*.py"), *(RAIZ / "tests").rglob("*.py"), RAIZ / "README.md",
    *DESPLIEGUE.glob("*.sh"), *DESPLIEGUE.glob("*.md"), *DESPLIEGUE.glob("*.example"), DESPLIEGUE / "bastionlx-env",
])


@pytest.mark.parametrize("ruta", FICHEROS, ids=lambda r: str(r.relative_to(RAIZ)))
def test_fichero_ascii(ruta):
    for n, linea in enumerate(ruta.read_bytes().splitlines(), 1):
        for col, byte in enumerate(linea, 1):
            if byte > 0x7F:
                pytest.fail(f"{ruta.relative_to(RAIZ)}:{n}:{col}: caracter no ASCII (byte 0x{byte:02x})")


def test_hay_ficheros():
    assert (RAIZ / "README.md") in FICHEROS and len(FICHEROS) > 2
    assert (DESPLIEGUE / "bastionlx-env") in FICHEROS and (DESPLIEGUE / "README.md") in FICHEROS
