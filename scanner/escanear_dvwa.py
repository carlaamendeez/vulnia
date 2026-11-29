"""
scanner/escanear_dvwa.py
========================
Variante del escaner preparada para DVWA (Damn Vulnerable Web Application).

A diferencia de la web objetivo propia, DVWA exige iniciar sesion y una cookie
de seguridad, asi que este script:

  1. Inicia sesion en DVWA (admin / password) y fija la cookie security=low.
  2. Recorre las paginas internas de DVWA con esa sesion.
  3. Revisa las cabeceras de seguridad y prueba XSS (reflejado y almacenado)
     en los formularios que encuentra.
  4. Guarda los hallazgos en la misma base de datos (storage/findings.db),
     para poder verlos luego con el analisis de IA y el panel.

Uso:
    python scanner/escanear_dvwa.py http://LA-IP-DE-DVWA
    (ej. python scanner/escanear_dvwa.py http://192.168.0.9)
"""

import sys
import os
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from storage import db  # noqa: E402

CRED = {"username": "admin", "password": "password", "Login": "Login"}
XSS_MARCADOR = "<script>alert('vulnia-xss')</script>"

CABECERAS_SEGURIDAD = {
    "Content-Security-Policy": "Media/Alta",
    "X-Frame-Options": "Media",
    "X-Content-Type-Options": "Baja",
    "Strict-Transport-Security": "Media",
}

# Paginas que NO tocamos para no romper la sesion ni el estado de DVWA.
EVITAR = ("logout", "setup", "security.php", "phpinfo")


def iniciar_sesion(base, s):
    """Inicia sesion en DVWA y fija la cookie de seguridad en 'low'."""
    try:
        r = s.get(base + "/login.php", timeout=8)
    except requests.RequestException as e:
        print("No se pudo conectar con DVWA en %s (%s)" % (base, e))
        return False
    # Algunas versiones de DVWA llevan un token CSRF en el login.
    soup = BeautifulSoup(r.text, "html.parser")
    datos = dict(CRED)
    token = soup.find("input", {"name": "user_token"})
    if token and token.get("value"):
        datos["user_token"] = token["value"]
    s.post(base + "/login.php", data=datos, timeout=8, allow_redirects=True)
    # cookie de nivel de seguridad
    dominio = urlparse(base).hostname
    s.cookies.set("security", "low", domain=dominio)
    # comprobar que hemos entrado
    r = s.get(base + "/index.php", timeout=8)
    return "logout" in r.text.lower()


def paginas_dvwa(base, s, limite=40):
    """Descubre paginas internas siguiendo los enlaces del menu."""
    dominio = urlparse(base).hostname
    por_visitar = [base + "/index.php"]
    vistas = set()
    formularios = []
    while por_visitar and len(vistas) < limite:
        url = por_visitar.pop(0)
        if url in vistas or any(x in url.lower() for x in EVITAR):
            continue
        try:
            r = s.get(url, timeout=8)
        except requests.RequestException:
            continue
        vistas.add(url)
        revisar_cabeceras(url, r)
        soup = BeautifulSoup(r.text, "html.parser")
        for form in soup.find_all("form"):
            formularios.append(_parsear_form(form, url))
        for a in soup.find_all("a", href=True):
            destino = urljoin(url, a["href"])
            if urlparse(destino).hostname == dominio and destino not in vistas \
                    and not any(x in destino.lower() for x in EVITAR):
                por_visitar.append(destino)
    return vistas, formularios


def _parsear_form(form, origen):
    action = form.get("action") or origen
    metodo = (form.get("method") or "get").lower()
    campos = [i.get("name") for i in form.find_all(["input", "textarea"]) if i.get("name")]
    return {"url": urljoin(origen, action), "method": metodo,
            "campos": campos, "origen": origen}


def revisar_cabeceras(url, r):
    for cabecera, sev in CABECERAS_SEGURIDAD.items():
        if cabecera not in r.headers:
            db.guardar_hallazgo("Cabecera de seguridad ausente", url, cabecera,
                                "la respuesta no incluye %s" % cabecera, sev)


def probar_xss(s, formularios):
    for form in formularios:
        # solo tocamos formularios de las paginas de vulnerabilidades
        if "/vulnerabilities/" not in form["url"]:
            continue
        for campo in form["campos"]:
            if campo in ("Login", "Submit", "user_token"):
                continue
            datos = {c: (XSS_MARCADOR if c == campo else "1") for c in form["campos"]}
            try:
                if form["method"] == "post":
                    r = s.post(form["url"], data=datos, timeout=8)
                    r2 = s.get(form["origen"], timeout=8)
                    if XSS_MARCADOR in r2.text:
                        db.guardar_hallazgo("XSS almacenado", form["url"],
                                            "campo '%s'" % campo,
                                            "marcador persistido sin escapar", "Alta")
                    elif XSS_MARCADOR in r.text:
                        db.guardar_hallazgo("XSS reflejado", form["url"],
                                            "campo '%s'" % campo,
                                            "marcador reflejado sin escapar", "Media")
                else:
                    r = s.get(form["url"], params=datos, timeout=8)
                    if XSS_MARCADOR in r.text:
                        db.guardar_hallazgo("XSS reflejado", form["url"],
                                            "parametro '%s'" % campo,
                                            "marcador reflejado sin escapar", "Media")
            except requests.RequestException:
                continue


def main():
    if len(sys.argv) < 2:
        print("Uso: python scanner/escanear_dvwa.py http://LA-IP-DE-DVWA")
        return
    base = sys.argv[1].rstrip("/")
    db.init_db()
    db.limpiar()
    s = requests.Session()
    s.headers.update({"User-Agent": "VulnIA-scanner"})

    print("Iniciando sesion en DVWA (%s)..." % base)
    if not iniciar_sesion(base, s):
        print("ERROR: no he podido iniciar sesion. Comprueba que:")
        print(" - la direccion es correcta y se abre desde Windows,")
        print(" - DVWA tiene la base de datos creada (boton Create/Reset Database),")
        print(" - el usuario/clave son admin/password.")
        return
    print("Sesion iniciada. Recorriendo DVWA...")
    paginas, formularios = paginas_dvwa(base, s)
    print("Paginas revisadas: %d | formularios encontrados: %d" % (len(paginas), len(formularios)))
    probar_xss(s, formularios)

    print("\n=== RESULTADO DEL ESCANEO (DVWA) ===")
    for tipo, n in db.resumen_por_tipo():
        print("  %-30s %d" % (tipo, n))
    print("  %-30s %d" % ("TOTAL", len(db.listar_hallazgos())))
    print("\nAhora lanza el analisis de IA con:  python ai_analysis\\analizador.py")


if __name__ == "__main__":
    main()
