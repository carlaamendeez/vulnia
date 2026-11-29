"""
webapp/app.py
=============
Panel web de VulnIA. Permite lanzar el escaneo desde el navegador y ver el
informe (hallazgos + explicacion de la IA + severidad) sin usar la terminal.

Se ejecuta en el puerto 5001 (la web objetivo usa el 5000), asi que puedes
tener las dos a la vez.

Uso:
    python webapp/app.py
    # abre http://127.0.0.1:5001
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, request   # noqa: E402
from scanner.scanner import Scanner                   # noqa: E402
from ai_analysis.analizador import ejecutar as ejecutar_ia  # noqa: E402
from storage import db                                # noqa: E402

app = Flask(__name__)

# Orden de severidad para mostrar primero lo mas grave.
ORDEN = {"Critica": 0, "Alta": 1, "Media": 2, "Baja": 3}


def _clave_sev(h):
    return ORDEN.get(h.get("ai_severity") or h.get("severidad"), 9)


@app.route("/", methods=["GET", "POST"])
def index():
    hallazgos = None
    resumen = None
    error = None
    url = "http://127.0.0.1:5000"

    if request.method == "POST":
        url = request.form.get("url", "").strip() or url
        try:
            # 1) escanear la web objetivo
            escaner = Scanner(url)
            escaner.ejecutar()
            # 2) analizar con IA (re-analiza todo)
            ejecutar_ia(backend="auto", forzar=True, verbose=False)
            # 3) leer los resultados
            hallazgos = db.listar_hallazgos()
            hallazgos.sort(key=_clave_sev)
            # recuento por severidad de la IA
            resumen = {"Critica": 0, "Alta": 0, "Media": 0, "Baja": 0}
            for h in hallazgos:
                sev = h.get("ai_severity") or "Baja"
                if sev in resumen:
                    resumen[sev] += 1
            if not hallazgos:
                error = ("No se encontraron hallazgos. "
                         "¿Esta encendida la web objetivo en %s?" % url)
        except Exception as e:  # noqa: BLE001
            error = ("No se pudo escanear %s. Comprueba que la web objetivo "
                     "esta encendida. Detalle: %s" % (url, e))

    return render_template("index.html", hallazgos=hallazgos,
                           resumen=resumen, error=error, url=url)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
