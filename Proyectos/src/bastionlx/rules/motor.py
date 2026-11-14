"""Motor de reglas: compara el estado actual con la baseline (solo lectura)."""
import hashlib

NORMAL = "normal"
SOSPECHOSO = "sospechoso"
CRITICO = "critico"
ORDEN_SEVERIDAD = {CRITICO: 0, SOSPECHOSO: 1, NORMAL: 2}

# Grupos privilegiados (editable).
# El grupo de admins de bastionlx (nombre configurable) es siempre crítico.
GRUPO_ADMIN_POR_DEFECTO = "bastionlx"
GRUPOS_PRIVILEGIADOS = (
    "root", "sudo", "wheel", "adm", "shadow", "docker", "disk", "lxd",
    "staff", "kvm", "libvirt", "systemd-journal", GRUPO_ADMIN_POR_DEFECTO,
)


def grupos_privilegiados(grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> frozenset[str]:
    return frozenset(GRUPOS_PRIVILEGIADOS) | {grupo_admin}


def es_privilegiado(grupo: str, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> bool:
    return grupo in grupos_privilegiados(grupo_admin)


def _hallazgo(severidad: str, regla: str, clave: str, detalle: str) -> dict:
    """La huella solo depende de la regla y de la clave, no del detalle ni del pid."""
    huella = hashlib.sha256(f"{regla}|{clave}".encode()).hexdigest()[:16]
    return {"severidad": severidad, "regla": regla, "detalle": detalle, "huella": huella}


def _por_nombre(elementos: list[dict]) -> dict[str, dict]:
    return {e["nombre"]: e for e in elementos}


def _comparar_usuarios(actual: dict, base: dict, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> list[dict]:
    hallazgos = []
    privilegiados = grupos_privilegiados(grupo_admin)
    usuarios, usuarios_base = _por_nombre(actual.get("usuarios", [])), _por_nombre(base.get("usuarios", []))
    grupos, grupos_base = _por_nombre(actual.get("grupos", [])), _por_nombre(base.get("grupos", []))
    gids_priv = {g["gid"]: n for n, g in grupos.items() if n in privilegiados and g["gid"] is not None}
    gids_priv[0] = "root"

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
        if nombre in privilegiados:
            antes = set(previo["miembros"]) if previo else set()
            nuevos = sorted(set(g["miembros"]) - antes)
            if nuevos:
                hallazgos.append(_hallazgo(
                    CRITICO, "GRP-MIEMBROS-PRIV", nombre,
                    f"grupo privilegiado '{nombre}' gana miembros: {', '.join(nuevos)}",
                ))
            # Entrar en un grupo privilegiado incluye pasar a uno con más privilegios que los previos
            for miembro in nuevos:
                hallazgos.append(_hallazgo(
                    CRITICO, "USR-GRUPO-PRIV", f"{miembro}|{nombre}",
                    f"'{miembro}' añadido al grupo privilegiado '{nombre}'",
                ))

    return hallazgos + _comparar_shadow(actual.get("shadow") or {}, base.get("shadow") or {})


def _comparar_shadow(actual: dict, base: dict) -> list[dict]:
    if not (actual.get("existe") and base.get("existe")):
        return []
    ahora, antes = int(actual["permisos"], 8), int(base["permisos"], 8)
    if ahora & ~antes:  # algún bit de permiso que antes no estaba
        return [_hallazgo(
            CRITICO, "SHADOW-PERMISOS", "/etc/shadow",
            f"permisos de /etc/shadow más abiertos: {base['permisos']} -> {actual['permisos']}",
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


def comparar(actual: dict, baseline: dict, grupo_admin: str = GRUPO_ADMIN_POR_DEFECTO) -> list[dict]:
    """Hallazgos ordenados por severidad; lista vacía = sin cambios (normal)."""
    hallazgos = (
        _comparar_usuarios(actual.get("usuarios") or {}, baseline.get("usuarios") or {}, grupo_admin)
        + _comparar_sudoers(actual.get("sudoers") or {}, baseline.get("sudoers") or {})
        + _comparar_procesos(actual.get("procesos") or {})
    )
    return sorted(hallazgos, key=lambda h: (ORDEN_SEVERIDAD[h["severidad"]], h["regla"], h["detalle"]))
