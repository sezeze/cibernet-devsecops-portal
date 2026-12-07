import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from app import app


def test_bloquea_input_manipulado_rol_1():
    client = app.test_client()
    res = client.post("/api/matricula", json={
        "usuario": "alumno01",
        "curso": "Seguridad RHEL 10",
        "rol": "1"
    })
    assert res.status_code == 403


def test_permite_matricula_valida():
    client = app.test_client()
    res = client.post("/api/matricula", json={
        "usuario": "alumno01",
        "curso": "Seguridad RHEL 10",
        "rol": "0"
    })
    assert res.status_code == 200
    assert res.get_json()["rol_verificado"] == "estudiante"


def test_cabeceras_http_hardening():
    client = app.test_client()
    res = client.get("/")
    assert "Content-Security-Policy" in res.headers
    assert res.headers.get("X-Frame-Options") == "DENY"
