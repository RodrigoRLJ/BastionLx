"""Salida JSON para clientes de maquina (la futura GUI): un unico helper para todos los comandos.

Un documento = UNA linea por stdout terminada en salto de linea, con ensure_ascii=True (los caracteres de
control, los saltos de linea y todo lo no ASCII salen escapados dentro de las cadenas) y con el orden de
campos que construye quien llama (sort_keys=False: el orden de insercion del dict es el orden documentado en
docs/formato-json.md). Esta aqui y no en cli.py porque lo usan cli.py y bastionado/auth_cmd.py, y el segundo
no puede importar al primero.

Defensa en profundidad: se niega a emitir un documento con una clave que se llame como un secreto
(contrasena, token, codigo...). El unico secreto que sale por JSON es el secreto TOTP nuevo de
'totp-reiniciar --token-stdin', bajo la clave "secreto_agrupado" (nombre exacto, que no esta en la lista).
"""
import json
import sys

CLAVES_PROHIBIDAS = frozenset({"token", "clave", "contrasena", "contrasena_actual", "secreto", "codigo",
                               "hash_clave", "uri", "uri_otpauth"})


def _revisar(valor) -> None:
    if isinstance(valor, dict):
        for k, v in valor.items():
            if k in CLAVES_PROHIBIDAS:
                raise ValueError("clave de documento no permitida")
            _revisar(v)
    elif isinstance(valor, (list, tuple)):
        for v in valor:
            _revisar(v)


def texto_json(documento: dict) -> str:
    """El documento como una sola linea (sin el salto de linea final)."""
    _revisar(documento)
    return json.dumps(documento, ensure_ascii=True, sort_keys=False, separators=(",", ":"))


def emitir_json(documento: dict) -> None:
    """Escribe el documento en stdout (resuelto al llamar: los tests lo capturan) y hace flush."""
    linea = texto_json(documento)  # si falla (clave prohibida, tipo raro) no sale nada
    sys.stdout.write(linea + "\n")
    sys.stdout.flush()
