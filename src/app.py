from flask import Flask, request, jsonify, render_template
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "cibernet-devsecops-2026")

USUARIOS_DB = {
    "alumno01": {"nombre": "Estudiante CIBERNET", "rol_real": "estudiante"},
    "admin01": {"nombre": "Administrador CIBERNET", "rol_real": "admin"},
}


@app.after_request
def aplicar_hardening_http(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Server"] = "CIBERNET-Web"
    return response


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/matricula", methods=["GET"])
def matricula_vista():
    return render_template("matricula.html")


@app.route("/api/matricula", methods=["POST"])
def procesar_matricula():
    data = request.get_json(silent=True) or request.form
    usuario_id = str(data.get("usuario", "")).strip()
    curso = str(data.get("curso", "")).strip()
    rol_cliente = str(data.get("rol", "")).strip()

    if usuario_id not in USUARIOS_DB:
        return jsonify({"error": "Usuario no autorizado"}), 401

    rol_real = USUARIOS_DB[usuario_id]["rol_real"]

    # Validación estricta en backend: nunca confiar en valores privilegiados enviados desde un input
    if rol_cliente == "1" and rol_real != "admin":
        return jsonify({
            "error": "Acceso denegado: manipulación de parámetro 'rol' bloqueada por el servidor"
        }), 403

    if not curso:
        return jsonify({"error": "El curso es obligatorio"}), 400

    return jsonify({
        "estado": "matriculado",
        "usuario": usuario_id,
        "curso": curso,
        "rol_verificado": rol_real
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
