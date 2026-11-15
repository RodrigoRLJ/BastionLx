"""Motor de reglas: compara el estado actual con la baseline (solo lectura)."""
import hashlib
from dataclasses import dataclass, field

from bastionlx.collectors import sudoers

NORMAL = "normal"
SOSPECHOSO = "sospechoso"
CRITICO = "critico"
ORDEN_SEVERIDAD = {CRITICO: 0, SOSPECHOSO: 1, NORMAL: 2}

# Grupos privilegiados (editable).
# El grupo de admins de bastionlx (nombre configurable) es siempre critico.
GRUPO_ADMIN_POR_DEFECTO = "bastionlx"
GRUPOS_PRIVILEGIADOS = (
    "root", "sudo", "wheel", "adm", "shadow", "docker", "disk", "lxd",
    "staff", "kvm", "libvirt", "systemd-journal", GRUPO_ADMIN_POR_DEFECTO,
)


def grupos_privilegiados(grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> frozenset[str]:
    return frozenset(GRUPOS_PRIVILEGIADOS) | {grupo_admin}


def es_privilegiado(grupo: str, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> bool:
    """Solo por nombre; para un grupo que existe, lo que manda es su GID (gids_privilegiados)."""
    return grupo in grupos_privilegiados(grupo_admin)


def gids_privilegiados(grupos: dict[str, dict], nombres: frozenset[str] | set[str]) -> dict[int, str]:
    """GID -> nombre de referencia: GID 0 y el GID de cada grupo de `nombres` que exista en `grupos`
    (nombre -> {"gid", ...}); '#gid' (%#gid de sudoers) cuenta directamente. Un grupo es privilegiado si
    su GID esta aqui, se llame como se llame."""
    gids = {0: "root"}
    for n in sorted(nombres):
        if n.startswith("#") and n[1:].isascii() and n[1:].isdigit():
            gids.setdefault(int(n[1:]), n)
            continue
        g = grupos.get(n)
        if g is not None and g.get("gid") is not None:
            gids.setdefault(g["gid"], n)
    return gids


def huella(regla: str, clave: str) -> str:
    """La huella solo depende de la regla y de la clave, no del detalle ni del pid."""
    return hashlib.sha256(f"{regla}|{clave}".encode()).hexdigest()[:16]


def _hallazgo(severidad: str, regla: str, clave: str, detalle: str) -> dict:
    """Uso interno: lleva la clave para agrupar por objeto; `comparar` la quita del resultado."""
    return {"severidad": severidad, "regla": regla, "detalle": detalle, "huella": huella(regla, clave), "clave": clave}


def _por_nombre(elementos: list[dict]) -> dict[str, dict]:
    return {e["nombre"]: e for e in elementos}


def _comparar_usuarios(actual: dict, base: dict, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO,
                       grupos_sudoers: frozenset[str] = frozenset()) -> list[dict]:
    hallazgos = []
    privilegiados = grupos_privilegiados(grupo_admin) | grupos_sudoers
    usuarios, usuarios_base = _por_nombre(actual.get("usuarios", [])), _por_nombre(base.get("usuarios", []))
    grupos, grupos_base = _por_nombre(actual.get("grupos", [])), _por_nombre(base.get("grupos", []))
    gids_priv = gids_privilegiados(grupos, privilegiados)

    for nombre, u in usuarios.items():
        previo = usuarios_base.get(nombre)
        if previo is None:
            if u["uid"] == 0:
                hallazgos.append(_hallazgo(CRITICO, "USR-UID0-NUEVO", nombre, f"usuario nuevo '{nombre}' con UID 0"))
            else:
                hallazgos.append(_hallazgo(SOSPECHOSO, "USR-NUEVO", nombre, f"usuario nuevo '{nombre}' (UID {u['uid']})"))
        elif u["uid"] == 0 and previo["uid"] != 0:
            hallazgos.append(_hallazgo(CRITICO, "USR-UID0-CAMBIO", nombre, f"el UID de '{nombre}' pasa de {previo['uid']} a 0"))
        if u["gid"] in gids_priv and (previo is None or previo["gid"] != u["gid"]):
            origen = "usuario nuevo" if previo is None else f"antes GID {previo['gid']}"
            hallazgos.append(_hallazgo(
                CRITICO, "USR-GID-PRIV", nombre,
                f"GID primario de '{nombre}' es el del grupo privilegiado '{gids_priv[u['gid']]}' ({origen})",
            ))

    for nombre, g in grupos.items():
        previo = grupos_base.get(nombre)
        if previo is None:
            if g["gid"] == 0:
                hallazgos.append(_hallazgo(CRITICO, "GRP-GID0", nombre, f"grupo nuevo '{nombre}' con GID 0"))
            else:
                hallazgos.append(_hallazgo(SOSPECHOSO, "GRP-NUEVO", nombre, f"grupo nuevo '{nombre}' (GID {g['gid']})"))
        elif g["gid"] == 0 and previo["gid"] != 0:
            hallazgos.append(_hallazgo(CRITICO, "GRP-GID0", nombre, f"el GID de '{nombre}' pasa de {previo['gid']} a 0"))
        if nombre in privilegiados or g["gid"] in gids_priv:  # por GID: un alias con otro nombre cuenta igual
            antes = set(previo["miembros"]) if previo else set()
            nuevos = sorted(set(g["miembros"]) - antes)
            if nuevos:
                hallazgos.append(_hallazgo(
                    CRITICO, "GRP-MIEMBROS-PRIV", nombre,
                    f"grupo privilegiado '{nombre}' gana miembros: {', '.join(nuevos)}",
                ))
            # Entrar en un grupo privilegiado incluye pasar a uno con mas privilegios que los previos
            for miembro in nuevos:
                hallazgos.append(_hallazgo(
                    CRITICO, "USR-GRUPO-PRIV", f"{miembro}|{nombre}",
                    f"'{miembro}' anadido al grupo privilegiado '{nombre}'",
                ))

    return hallazgos + _comparar_shadow(actual.get("shadow") or {}, base.get("shadow") or {})


def _comparar_shadow(actual: dict, base: dict) -> list[dict]:
    if not (actual.get("existe") and base.get("existe")):
        return []
    ahora, antes = int(actual["permisos"], 8), int(base["permisos"], 8)
    if ahora & ~antes:  # algun bit de permiso que antes no estaba
        return [_hallazgo(
            CRITICO, "SHADOW-PERMISOS", "/etc/shadow",
            f"permisos de /etc/shadow mas abiertos: {base['permisos']} -> {actual['permisos']}",
        )]
    return []


def _comparar_sudoers(actual: dict, base: dict) -> list[dict]:
    conocidas = {(r["fichero"], r["regla"]) for r in base.get("reglas", [])}
    hallazgos = []
    for r in actual.get("reglas", []):
        if (r["fichero"], r["regla"]) in conocidas:
            continue
        clave = f"{r['fichero']}|{r['regla']}"
        detalle = f"regla sudoers nueva en {r['fichero']}: {r['regla']}"
        if not r["directiva"] and (r["nopasswd"] or r["all"]):
            hallazgos.append(_hallazgo(CRITICO, "SUDO-NOPASSWD-ALL", clave, detalle))
        else:
            hallazgos.append(_hallazgo(SOSPECHOSO, "SUDO-NUEVA", clave, detalle))
    return hallazgos


def _comparar_procesos(actual: dict) -> list[dict]:
    """Solo marca, no bloquea. Agrupa por ejecutable para que la huella no dependa del pid."""
    grupos: dict[tuple[str, str], list] = {}
    for p in actual.get("procesos", []):
        for marca, regla in (("exe_en_tmp", "PROC-EXE-TMP"), ("exe_borrado", "PROC-EXE-BORRADO")):
            if p.get(marca):
                grupos.setdefault((regla, p.get("exe") or p.get("nombre") or "?"), []).append(p.get("pid"))
    return [
        _hallazgo(SOSPECHOSO, regla, exe, f"{regla}: {exe} (pid {', '.join(map(str, pids))})")
        for (regla, exe), pids in sorted(grupos.items())
    ]


def _todos(actual: dict, baseline: dict, grupo_admin: str) -> list[dict]:
    """Todos los hallazgos, con su clave y sin ordenar."""
    sudoers_actual = actual.get("sudoers") or {}
    citados = frozenset(sudoers.grupos_citados(sudoers_actual.get("reglas", [])))
    return (
        _comparar_usuarios(actual.get("usuarios") or {}, baseline.get("usuarios") or {}, grupo_admin, citados)
        + _comparar_sudoers(actual.get("sudoers") or {}, baseline.get("sudoers") or {})
        + _comparar_procesos(actual.get("procesos") or {})
    )


def _salida(hallazgos: list[dict]) -> list[dict]:
    """Ordenados por severidad y sin la clave interna."""
    ordenados = sorted(hallazgos, key=lambda h: (ORDEN_SEVERIDAD[h["severidad"]], h["regla"], h["detalle"]))
    return [{k: v for k, v in h.items() if k != "clave"} for h in ordenados]


def comparar(actual: dict, baseline: dict, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> list[dict]:
    """Hallazgos ordenados por severidad; lista vacia = sin cambios (normal)."""
    return _salida(_todos(actual, baseline, grupo_admin))


# --- efectos esperados y OP-SIN-APROBAR (bloque 5) -----------------------------------------------

REGLA_OP_SIN_APROBAR = "OP-SIN-APROBAR"
# Reglas de usuarios y grupos: lo que pasa por el catalogo. Sudoers, shadow y procesos no.
REGLAS_USUARIOS = frozenset({"USR-NUEVO", "USR-UID0-NUEVO", "USR-UID0-CAMBIO", "USR-GID-PRIV", "USR-GRUPO-PRIV"})
REGLAS_GRUPOS = frozenset({"GRP-NUEVO", "GRP-GID0", "GRP-MIEMBROS-PRIV"})


@dataclass
class Comparacion:
    """Resultado de comparar_con_efectos.
    hallazgos: como `comparar`, con `autorizado` (id de la solicitud) en los que cubre un efecto.
    usados: ids de los efectos que se consumen en este scan.
    reconciliar: claves de la baseline a actualizar, por nombre: copiar_usuarios, copiar_grupos,
    quitar_usuarios, quitar_grupos (listas) y miembros ({grupo: [usuarios cuya entrada se autoriza]})."""
    hallazgos: list[dict]
    usados: list[int] = field(default_factory=list)
    reconciliar: dict = field(default_factory=dict)


def _objeto(h: dict) -> tuple[str, str] | None:
    """(tipo, nombre) del usuario o grupo al que se refiere un hallazgo de usuarios y grupos."""
    if h["regla"] in REGLAS_USUARIOS:
        return ("usuario", h["clave"].split("|")[0])
    if h["regla"] in REGLAS_GRUPOS:
        return ("grupo", h["clave"])
    return None


def _nuevos_miembros(actual: dict, baseline: dict, grupo: str) -> set[str]:
    g = _por_nombre(actual.get("usuarios", {}).get("grupos", [])).get(grupo)
    previo = _por_nombre(baseline.get("usuarios", {}).get("grupos", [])).get(grupo)
    return set(g["miembros"] if g else ()) - set(previo["miembros"] if previo else ())


def _op_sin_aprobar(objeto: tuple[str, str], hallazgos: list[dict]) -> dict:
    tipo, nombre = objeto
    causas = "; ".join(f"{h['regla']} ({h['detalle']})" for h in hallazgos)
    return _hallazgo(
        CRITICO, REGLA_OP_SIN_APROBAR, f"{tipo}:{nombre}",
        f"cambio sin solicitud aprobada (hecho por fuera de bastionlx) en el {tipo} '{nombre}': {causas}",
    )


def comparar_con_efectos(actual: dict, baseline: dict, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO,
                         efectos=()) -> Comparacion:
    """Como `comparar`, pero un hallazgo de usuarios o grupos cuya huella esta en un efecto vigente pasa a
    severidad normal con `autorizado` = id de la solicitud; el resto conserva su severidad y suma un
    OP-SIN-APROBAR critico por usuario o grupo afectado. Funcion pura: no toca nada.

    `efectos`: dicts {"id", "hallazgos": [{"regla", "clave", "huella"}], "usuarios", "grupos", "miembros",
    "quitar"} (los de bastionado.efectos). Un efecto solo autoriza lo que predijo: para GRP-MIEMBROS-PRIV
    ademas los miembros nuevos deben estar entre los previstos. Se consume (usados) todo efecto que cubre
    algun hallazgo y el que no preveia ninguno (baja, bloqueo...). Las claves a reconciliar excluyen
    cualquier usuario o grupo con un hallazgo sin autorizar: eso lo resuelve el admin con init-baseline."""
    ordenados = sorted(efectos, key=lambda e: e["id"])
    por_huella: dict[str, list[dict]] = {}
    for e in ordenados:
        for p in e.get("hallazgos", []):
            por_huella.setdefault(p["huella"], []).append(e)
    cubiertos: set[int] = set()
    sin_aprobar: dict[tuple[str, str], list[dict]] = {}
    resultado = []
    for h in _todos(actual, baseline, grupo_admin):
        objeto = _objeto(h)
        cubren = por_huella.get(h["huella"], []) if objeto else []
        if cubren and h["regla"] == "GRP-MIEMBROS-PRIV":
            previstos = {m for e in cubren for m in (e.get("miembros") or {}).get(h["clave"], [])}
            if not _nuevos_miembros(actual, baseline, h["clave"]) <= previstos:
                cubren = []
        if cubren:
            cubiertos.update(e["id"] for e in cubren)
            h = {**h, "severidad": NORMAL, "autorizado": cubren[0]["id"]}
        elif objeto:
            sin_aprobar.setdefault(objeto, []).append(h)
        resultado.append(h)
    resultado += [_op_sin_aprobar(o, hs) for o, hs in sorted(sin_aprobar.items())]

    usados = [e["id"] for e in ordenados if e["id"] in cubiertos or not e.get("hallazgos")]
    bloqueados_u = {n for t, n in sin_aprobar if t == "usuario"}
    bloqueados_g = {n for t, n in sin_aprobar if t == "grupo"}
    copiar_u, copiar_g, quitar_u, quitar_g, miembros = set(), set(), set(), set(), {}
    for e in ordenados:
        if e["id"] not in usados:
            continue
        de_miembros = e.get("miembros") or {}
        (quitar_u if e.get("quitar") else copiar_u).update(e.get("usuarios", []))
        (quitar_g if e.get("quitar") else copiar_g).update(g for g in e.get("grupos", []) if g not in de_miembros)
        for g, ms in de_miembros.items():
            miembros.setdefault(g, set()).update(ms)
    reconciliar = {
        "copiar_usuarios": sorted(copiar_u - bloqueados_u), "copiar_grupos": sorted(copiar_g - bloqueados_g),
        "quitar_usuarios": sorted(quitar_u - bloqueados_u), "quitar_grupos": sorted(quitar_g - bloqueados_g),
        # solo se incorporan los usuarios autorizados: un grupo con otros miembros sin autorizar sigue saltando por ellos
        "miembros": {g: sorted(ms - bloqueados_u) for g, ms in sorted(miembros.items())},
    }
    return Comparacion(_salida(resultado), usados, reconciliar)
