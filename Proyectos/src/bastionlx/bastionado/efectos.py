"""Efecto esperado de una operacion aprobada (plan Fase 3, 2.8) y reconciliacion parcial de la baseline.

El efecto de una operacion del catalogo es: (a) los hallazgos (regla, clave y huella, esta calculada con
`motor.huella`, la misma funcion que usa el motor) que provocara en `scan` y (b) las claves de la baseline
que toca (usuarios y grupos, por nombre). Solo depende de la operacion y de lo que es privilegiado (nombre,
GID, grupo de admins y %grupos de sudoers), no de quien sea miembro de que antes o despues: asi se calcula
igual antes de ejecutar (aprobar) que despues (resolver --ejecutada). Todo son dicts serializables.
"""
import copy

from bastionlx.bastionado import catalogo
from bastionlx.bastionado.catalogo import Entorno
from bastionlx.rules import motor


def _h(regla: str, clave: str) -> dict:
    return {"regla": regla, "clave": clave, "huella": motor.huella(regla, clave)}


def _vacio(operacion: str, objetivo: str) -> dict:
    return {"operacion": operacion, "objetivo": objetivo, "hallazgos": [], "usuarios": [], "grupos": [],
            "miembros": {}, "quitar": False}


def _es_privilegiado(entorno: Entorno):
    """Funcion nombre de grupo -> privilegiado (por nombre o por GID), con los datos de ahora."""
    nombres = catalogo._nombres_privilegiados(entorno)
    gids = catalogo._gids_privilegiados(entorno, nombres)

    def es(nombre: str) -> bool:
        g = entorno.grupo(nombre)
        return nombre in nombres or (g is not None and g["gid"] in gids)

    return es, nombres


def _entra_en_grupos(e: dict, usuario: str, grupos: list[str], es) -> None:
    """USR-GRUPO-PRIV y GRP-MIEMBROS-PRIV por cada grupo privilegiado al que entra `usuario`."""
    for g in grupos:
        if es(g):
            e["hallazgos"] += [_h("USR-GRUPO-PRIV", f"{usuario}|{g}"), _h("GRP-MIEMBROS-PRIV", g)]
            e["miembros"][g] = [usuario]
            e["grupos"].append(g)


def efecto_esperado(validada: dict, entorno: Entorno) -> dict:
    """Efecto de una operacion ya validada (resultado de catalogo.validar: operacion, objetivo, grupos,
    argv_normalizado). Claves del resultado: operacion, objetivo, hallazgos [{regla, clave, huella}],
    usuarios y grupos (claves de la baseline afectadas), miembros ({grupo privilegiado: [usuario]}: la
    unica incorporacion que se autoriza en ese grupo) y quitar (True: esas claves se QUITAN de la baseline)."""
    op, x, grupos = validada["operacion"], validada["objetivo"], list(validada.get("grupos") or [])
    argv = validada["argv_normalizado"]
    e = _vacio(op, x)
    es, nombres = _es_privilegiado(entorno)
    if op == "alta_usuario":
        e["hallazgos"] += [_h("USR-NUEVO", x), _h("GRP-NUEVO", x)]  # y su grupo privado, del mismo nombre
        e["usuarios"], e["grupos"] = [x], [x]
        if x in nombres:  # grupo primario (el privado) con nombre de grupo privilegiado
            e["hallazgos"].append(_h("USR-GID-PRIV", x))
        _entra_en_grupos(e, x, grupos, es)
    elif op == "cambio_grupos":
        accion = argv[1] if len(argv) > 1 else ""
        if accion in ("-aG", "-G"):
            e["usuarios"] = [x]
            _entra_en_grupos(e, x, grupos, es)
        elif accion == "-g":
            e["usuarios"] = [x]
            if grupos and es(grupos[0]):
                e["hallazgos"].append(_h("USR-GID-PRIV", x))
    elif op == "grupo_miembro":
        if len(argv) > 1 and argv[1] == "-a":
            e["usuarios"] = [x]
            _entra_en_grupos(e, x, grupos, es)
    elif op == "baja_usuario":
        e["usuarios"], e["grupos"], e["quitar"] = [x], [x], True  # el usuario y su grupo privado
    # bloqueo_cuenta y el resto: sin hallazgos ni claves
    vistas, unicos = set(), []
    for h in e["hallazgos"]:
        if h["huella"] not in vistas:
            vistas.add(h["huella"])
            unicos.append(h)
    e["hallazgos"], e["grupos"] = unicos, sorted(set(e["grupos"]))
    return e


def efecto_de_argv(argv: list[str], entorno: Entorno) -> dict:
    """Efecto de un argv YA normalizado y validado en su dia, sin volver a validar (la operacion ya se hizo y,
    por ejemplo, el usuario ya existe): para `resolver --ejecutada`."""
    r = catalogo.resumen(argv)
    return efecto_esperado({**r, "argv_normalizado": list(argv)}, entorno)


# --- reconciliacion parcial de la baseline -------------------------------------------------------

def _clave_orden(e: dict, campo: str) -> tuple:
    return (e[campo] is None, e[campo] or 0, e["nombre"])


def _poner(lista: list[dict], entrada: dict, campo: str) -> None:
    lista[:] = [e for e in lista if e["nombre"] != entrada["nombre"]] + [copy.deepcopy(entrada)]
    lista.sort(key=lambda e: _clave_orden(e, campo))


def _quitar(lista: list[dict], nombre: str) -> None:
    lista[:] = [e for e in lista if e["nombre"] != nombre]


def reconciliar_baseline(baseline: dict, actual: dict, reconciliar: dict) -> dict:
    """Copia de la baseline con SOLO las claves de `reconciliar` (salida de motor.comparar_con_efectos)
    puestas al estado actual. El resto (sudoers, procesos, shadow, los demas usuarios y grupos) queda igual.
    copiar_*: se copia el estado actual, o se quita si ya no existe. quitar_*: se quita solo si ya no
    existe (una baja: el usuario, su grupo privado y su nombre en las listas de miembros). miembros: en ese
    grupo se incorporan solo los usuarios autorizados, no cualquier otro miembro nuevo."""
    nueva = copy.deepcopy(baseline)
    u = nueva.setdefault("usuarios", {})
    usuarios, grupos = u.setdefault("usuarios", []), u.setdefault("grupos", [])
    ahora_u = {e["nombre"]: e for e in (actual.get("usuarios") or {}).get("usuarios", [])}
    ahora_g = {e["nombre"]: e for e in (actual.get("usuarios") or {}).get("grupos", [])}

    for n in reconciliar.get("copiar_usuarios", []):
        _poner(usuarios, ahora_u[n], "uid") if n in ahora_u else _quitar(usuarios, n)
    for n in reconciliar.get("copiar_grupos", []):
        _poner(grupos, ahora_g[n], "gid") if n in ahora_g else _quitar(grupos, n)
    for n in reconciliar.get("quitar_usuarios", []):
        if n not in ahora_u:
            _quitar(usuarios, n)
            for g in grupos:
                g["miembros"] = [m for m in g["miembros"] if m != n]
    for n in reconciliar.get("quitar_grupos", []):
        if n not in ahora_g:
            _quitar(grupos, n)
    for nombre, autorizados in reconciliar.get("miembros", {}).items():
        if nombre not in ahora_g:
            continue
        previo = next((g for g in grupos if g["nombre"] == nombre), None)
        base = previo if previo is not None else {**copy.deepcopy(ahora_g[nombre]), "miembros": []}
        base["miembros"] = sorted(set(base["miembros"]) | (set(autorizados) & set(ahora_g[nombre]["miembros"])))
        if previo is None:
            _poner(grupos, base, "gid")
    return nueva


def claves_texto(reconciliar: dict) -> str:
    """Resumen de las claves reconciliadas, para el log y la salida."""
    partes = []
    for campo in ("copiar_usuarios", "quitar_usuarios"):
        partes += [f"usuario {n}" for n in reconciliar.get(campo, [])]
    for campo in ("copiar_grupos", "quitar_grupos"):
        partes += [f"grupo {n}" for n in reconciliar.get(campo, [])]
    partes += [f"grupo {g} (miembros: {', '.join(ms)})" for g, ms in reconciliar.get("miembros", {}).items()]
    return ", ".join(partes) or "ninguna"
