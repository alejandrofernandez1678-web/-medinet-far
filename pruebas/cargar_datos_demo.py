"""Carga datos SINTÉTICOS de demostración (fármacos, lotes, recetas y usuarios por rol) vía la API HTTPS.

Uso (la clave del admin nunca va en el código ni en el repositorio):
    $env:FAR_ADMIN_PASSWORD = terraform -chdir=infra output -raw admin_password
    python pruebas/cargar_datos_demo.py --url https://desarrolloseguro.duckdns.org --salida C:\\ruta\\fuera_del_repo.txt

Los RUT se generan con dígito verificador válido (módulo 11) y no corresponden a personas reales
(rango 30.000.000+). Las claves de los usuarios de demostración se generan al azar y solo se escriben
en el archivo --salida, que debe quedar fuera del repositorio.
"""
import argparse
import json
import os
import random
import secrets
import ssl
import urllib.error
import urllib.request
from datetime import date, timedelta

FARMACOS = [  # codigo, nombre, principio activo, controlado, stock mínimo, [cantidades de lotes]
    ("PARA0500", "Paracetamol 500 mg comprimidos", "Paracetamol", False, 200, [600, 450]),
    ("IBUP0400", "Ibuprofeno 400 mg comprimidos", "Ibuprofeno", False, 150, [320]),
    ("AMOX0500", "Amoxicilina 500 mg cápsulas", "Amoxicilina", False, 120, [90]),        # bajo
    ("LOSA0050", "Losartán 50 mg comprimidos", "Losartán potásico", False, 100, [400]),
    ("METF0850", "Metformina 850 mg comprimidos", "Metformina", False, 100, [60]),       # crítico
    ("OMEP0020", "Omeprazol 20 mg cápsulas", "Omeprazol", False, 100, [250]),
    ("CLON0002", "Clonazepam 2 mg comprimidos", "Clonazepam", True, 50, [40]),           # crítico, controlado
    ("TRAM0050", "Tramadol 50 mg cápsulas", "Tramadol", True, 40, [55]),                 # bajo, controlado
    ("MORF0010", "Morfina 10 mg/ml ampolla", "Morfina clorhidrato", True, 30, [80]),
    ("SFIS0500", "Suero fisiológico 0,9 % 500 ml", "Cloruro de sodio", False, 300, [900]),
]


def rut_sintetico() -> str:
    cuerpo = str(random.randint(30_000_000, 39_999_999))  # nosec B311 - datos de demostración, no seguridad
    suma, f = 0, 2
    for d in reversed(cuerpo):
        suma += int(d) * f
        f = 2 if f == 7 else f + 1
    r = 11 - suma % 11
    return f"{cuerpo}-{'0' if r == 11 else 'K' if r == 10 else r}"


class Cliente:
    def __init__(self, url: str):
        self.url, self.token, self.ctx = url.rstrip("/"), None, ssl.create_default_context()

    def llamar(self, metodo, ruta, cuerpo=None):
        cab = {"Content-Type": "application/json"}
        if self.token:
            cab["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url + ruta, method=metodo, headers=cab,
                                     data=json.dumps(cuerpo).encode() if cuerpo is not None else None)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=15) as r:  # nosec B310 - URL https del propio módulo
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"null")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--email", default="admin@medinet-far.cl")
    ap.add_argument("--salida", required=True, help="archivo FUERA del repositorio para las claves de demo")
    a = ap.parse_args()
    if not a.url.startswith("https://"):
        raise SystemExit("Use la URL HTTPS del módulo")
    c = Cliente(a.url)
    s, t = c.llamar("POST", "/api/v1/auth/login", {"email": a.email, "password": os.environ["FAR_ADMIN_PASSWORD"]})
    if s != 200:
        raise SystemExit(f"Login admin falló: {s}")
    c.token = t["access_token"]

    existentes = {m["codigo"]: m for m in c.llamar("GET", "/api/v1/medicamentos?limite=100")[1]}
    ids = {}
    for i, (cod, nom, pa, ctrl, minimo, lotes) in enumerate(FARMACOS):
        if cod in existentes:
            ids[cod] = existentes[cod]["id"]
            continue
        s, m = c.llamar("POST", "/api/v1/medicamentos", {"codigo": cod, "nombre": nom, "principio_activo": pa,
                                                          "es_controlado": ctrl, "stock_minimo": minimo})
        ids[cod] = m["id"]
        for j, cant in enumerate(lotes):
            venc = date.today() + timedelta(days=180 + 120 * j + 15 * i)
            c.llamar("POST", "/api/v1/lotes", {"medicamento_id": m["id"], "numero_lote": f"L26-{cod[:4]}-{j + 1:02d}",
                                               "fecha_vencimiento": str(venc), "cantidad": cant})
        print(f"  {s} {nom}")

    recetas = []
    for cod, cant in [("PARA0500", 20), ("CLON0002", 10), ("AMOX0500", 21), ("TRAM0050", 15), ("LOSA0050", 30)]:
        s, r = c.llamar("POST", "/api/v1/recetas", {"paciente_rut": rut_sintetico(), "medicamento_id": ids[cod],
                                                     "cantidad_prescrita": cant})
        recetas.append(f"receta {r['id']}: {cod} x{cant} paciente {r['paciente_rut']}")

    usuarios = []
    for email, rol in [("qf@medinet-far.cl", "QUIMICO_FARMACEUTICO"), ("tecnico@medinet-far.cl", "TECNICO")]:
        clave = secrets.token_urlsafe(12) + "#9a"
        s, _ = c.llamar("POST", "/api/v1/auth/usuarios", {"email": email, "password": clave, "rol": rol})
        usuarios.append(f"{rol}: {email} / {clave}" if s == 201 else f"{rol}: {email} (ya existía, HTTP {s})")

    with open(a.salida, "w", encoding="utf-8") as f:
        f.write("Datos de demostración (SINTÉTICOS) - NO subir al repositorio\n\n")
        f.write("\n".join(usuarios + [""] + recetas) + "\n")
    print("Recetas:", *recetas, sep="\n  ")
    print(f"Usuarios de demostración escritos en {a.salida}")


if __name__ == "__main__":
    main()
