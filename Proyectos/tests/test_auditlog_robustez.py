import fcntl
import os
import stat

import pytest

from bastionlx.alertas import auditlog


def _log_valido(tmp_path):
    ruta = tmp_path / "a.log"
    log = auditlog.LogAuditoria(str(ruta))
    log.registrar({"regla": "R1"})
    log.registrar({"regla": "R2"})
    return log, ruta


def _estado(ruta):
    return ruta.read_bytes(), os.stat(ruta).st_mode


def test_log_corrupto_queda_igual(tmp_path):
    log, ruta = _log_valido(tmp_path)
    with open(ruta, "ab") as f:
        f.write(b"basura\n")
    os.chmod(ruta, 0o640)
    antes = _estado(ruta)
    with pytest.raises(ValueError, match="verificar-auditoria"):
        log.registrar({"regla": "R3"})
    assert _estado(ruta) == antes


def test_ultima_linea_valida_sin_salto_de_linea(tmp_path):
    log, ruta = _log_valido(tmp_path)
    ruta.write_bytes(ruta.read_bytes().rstrip(b"\n"))
    antes = _estado(ruta)
    with pytest.raises(ValueError, match="verificar-auditoria"):
        log.registrar({"regla": "R3"})
    assert _estado(ruta) == antes


def test_bytes_no_utf8_en_ultima_linea(tmp_path):
    log, ruta = _log_valido(tmp_path)
    with open(ruta, "ab") as f:
        f.write(b"\xff\xfe\x80\n")
    antes = _estado(ruta)
    with pytest.raises(ValueError, match="log de auditoría corrupto en .*: ejecuta verificar-auditoria"):
        log.registrar({"regla": "R3"})
    assert _estado(ruta) == antes


def test_inexistente_y_hallazgo_no_serializable_deja_fichero_vacio(tmp_path):
    ruta = tmp_path / "nuevo.log"
    with pytest.raises(TypeError):
        auditlog.LogAuditoria(str(ruta)).registrar({"x": object()})
    assert ruta.read_bytes() == b""
    assert stat.S_IMODE(os.stat(ruta).st_mode) == 0o600
    assert auditlog.verificar(str(ruta)) == (True, None, None)


def test_inexistente_y_fallo_fsync_deja_fichero_integro(tmp_path, monkeypatch):
    ruta = tmp_path / "nuevo.log"

    def falla(fd):
        raise OSError("fsync simulado")

    monkeypatch.setattr(auditlog.os, "fsync", falla)
    with pytest.raises(OSError):
        auditlog.LogAuditoria(str(ruta)).registrar({"regla": "R"})
    # la línea ya se escribió y se hizo flush antes del fsync: queda una entrada válida, no un fichero vacío
    assert len(ruta.read_bytes().splitlines()) == 1
    assert stat.S_IMODE(os.stat(ruta).st_mode) == 0o600
    assert auditlog.verificar(str(ruta)) == (True, None, None)


def test_vacio_preexistente_no_se_borra(tmp_path):
    ruta = tmp_path / "vacio.log"
    ruta.touch()
    with pytest.raises(TypeError):
        auditlog.LogAuditoria(str(ruta)).registrar({"x": object()})
    assert ruta.exists() and ruta.read_bytes() == b""


def test_flock_envuelve_lectura_y_escritura(tmp_path, monkeypatch):
    eventos = []
    real_flock, real_ultimo, real_fsync = fcntl.flock, auditlog._ultimo_hash, os.fsync

    def flock(fd, op):
        eventos.append("lock")
        return real_flock(fd, op)

    def ultimo(f, ruta):
        eventos.append("lectura")
        return real_ultimo(f, ruta)

    def fsync(fd):
        eventos.append("escritura")
        return real_fsync(fd)

    monkeypatch.setattr(auditlog.fcntl, "flock", flock)
    monkeypatch.setattr(auditlog, "_ultimo_hash", ultimo)
    monkeypatch.setattr(auditlog.os, "fsync", fsync)
    auditlog.LogAuditoria(str(tmp_path / "a.log")).registrar({"regla": "R"})
    assert eventos == ["lock", "lectura", "escritura"]
