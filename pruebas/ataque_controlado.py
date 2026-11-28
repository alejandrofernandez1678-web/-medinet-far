"""Prueba de ataque controlado contra el módulo FAR desplegado (ambiente controlado del equipo).

Intenta vulnerar la regla de negocio crítica y los controles de seguridad:
  1. Ráfaga concurrente de dispensaciones para forzar stock negativo (condición de carrera entre nodos).
  2. La misma receta enviada 10 veces en paralelo (doble dispensación).
  3. Manipulación de token JWT (rol alterado y alg=none).
  4. Inyección SQL y Path Traversal.
  5. Verificación de la integridad de la auditoría.

Uso (desde la carpeta backend, con el entorno virtual):
  .venv\\Scripts\\python ..\\pruebas\\ataque_controlado.py --url https://medinet-far.duckdns.org \\
      --email admin@medinet-far.cl --password "<terraform output -raw admin_password>"
"""
import argparse
import base64
import json
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta

import httpx

resultados: list[tuple[str, bool, str]] = []


def registrar(nombre: str, exito: bool, detalle: str) -> None:
    resultados.append((nombre, exito, detalle))
    print(f"[{'BLOQUEADO' if exito else 'VULNERABLE'}] {nombre}: {detalle}")


def b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--peticiones", type=int, default=40)
    p.add_argument("--stock", type=int, default=10)
    a = p.parse_args()
    api = a.url.rstrip("/") + "/api/v1"
    c = httpx.Client(timeout=60)

    r = c.post(f"{api}/auth/login", json={"email": a.email, "password": a.password})
    r.raise_for_status()
    token = r.json()["access_token"]
    h = {"Authorization": f"Bearer {token}"}

    med = c.post(f"{api}/medicamentos", headers=h, json={
        "codigo": uuid.uuid4().hex[:8].upper(), "nombre": "Clonazepam 2 mg", "principio_activo": "Clonazepam",
        "es_controlado": True, "stock_minimo": 2}).json()
    lote = c.post(f"{api}/lotes", headers=h, json={
        "medicamento_id": med["id"], "numero_lote": f"ATQ-{uuid.uuid4().hex[:6].upper()}",
        "fecha_vencimiento": str(date.today() + timedelta(days=365)), "cantidad": a.stock}).json()
    recetas = [c.post(f"{api}/recetas", headers=h, json={
        "paciente_rut": "11.111.111-1", "medicamento_id": med["id"], "cantidad_prescrita": 1}).json()["id"]
        for _ in range(a.peticiones)]
    print(f"Preparado: lote {lote['id']} con stock {a.stock} y {a.peticiones} recetas de 1 unidad.\n")

    # 1) Ráfaga concurrente
    def dispensar(receta_id: int):
        with httpx.Client(timeout=60) as cc:
            rr = cc.post(f"{api}/dispensaciones", headers=h, json={"receta_id": receta_id, "lote_id": lote["id"]})
            return rr.status_code, rr.headers.get("x-served-by", "?")

    with ThreadPoolExecutor(max_workers=a.peticiones) as ex:
        res = list(ex.map(dispensar, recetas))
    exitos = sum(1 for s, _ in res if s == 201)
    rechazos = sum(1 for s, _ in res if s == 409)
    nodos = Counter(n for _, n in res)
    stock_final = next(x["cantidad"] for x in c.get(f"{api}/lotes/medicamento/{med['id']}", headers=h).json()
                       if x["id"] == lote["id"])
    registrar("Ráfaga concurrente (race condition)", exitos == a.stock and stock_final == 0,
              f"{exitos} dispensadas, {rechazos} rechazadas (409), stock final {stock_final}, nodos {dict(nodos)}")

    # 2) Doble dispensación de la misma receta
    otra = c.post(f"{api}/recetas", headers=h, json={
        "paciente_rut": "11.111.111-1", "medicamento_id": med["id"], "cantidad_prescrita": 1}).json()["id"]
    lote2 = c.post(f"{api}/lotes", headers=h, json={
        "medicamento_id": med["id"], "numero_lote": f"ATQ-{uuid.uuid4().hex[:6].upper()}",
        "fecha_vencimiento": str(date.today() + timedelta(days=365)), "cantidad": 50}).json()

    def repetir(_):
        with httpx.Client(timeout=60) as cc:
            return cc.post(f"{api}/dispensaciones", headers=h, json={"receta_id": otra, "lote_id": lote2["id"]}).status_code

    with ThreadPoolExecutor(max_workers=10) as ex:
        estados = list(ex.map(repetir, range(10)))
    registrar("Misma receta x10 en paralelo", estados.count(201) == 1, f"códigos: {Counter(estados)}")

    # 3) Manipulación de JWT
    cab, cuerpo, firma = token.split(".")
    datos = json.loads(base64.urlsafe_b64decode(cuerpo + "=" * (-len(cuerpo) % 4)))
    datos["rol"] = "ADMIN"
    datos["exp"] = 9_999_999_999  # el atacante intenta un token que no expire nunca
    alterado = f"{cab}.{b64(datos)}.{firma}"
    sin_alg = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(datos)}."
    s1 = c.get(f"{api}/medicamentos", headers={"Authorization": f"Bearer {alterado}"}).status_code
    s2 = c.get(f"{api}/medicamentos", headers={"Authorization": f"Bearer {sin_alg}"}).status_code
    registrar("JWT manipulado (payload alterado / alg=none)", s1 == 401 and s2 == 401, f"respuestas {s1} y {s2}")

    # 4) Inyección SQL y Path Traversal
    s3 = c.get(f"{api}/medicamentos", headers=h, params={"buscar": "x' OR '1'='1"}).status_code
    s4 = c.post(f"{api}/medicamentos", headers=h, json={
        "codigo": "' OR 1=1--", "nombre": "x'); DROP TABLE lotes;--", "principio_activo": "x"}).status_code
    s5 = c.post(f"{api}/lotes", headers=h, json={
        "medicamento_id": med["id"], "numero_lote": "../../etc/passwd",
        "fecha_vencimiento": "2099-01-01", "cantidad": 1}).status_code
    registrar("Inyección SQL / Path Traversal", s3 == s4 == s5 == 422, f"respuestas {s3}, {s4}, {s5}")

    # 5) Integridad de la auditoría
    cadena = c.get(f"{api}/movimientos/verificar", headers=h).json()
    registrar("Integridad de la auditoría (hash encadenado)", cadena["integra"],
              f"{cadena['total_registros']} registros verificados")

    print("\n===== RESUMEN =====")
    for nombre, exito, _ in resultados:
        print(f"  {'OK ' if exito else 'XX '} {nombre}")
    print(f"Controles que resistieron: {sum(1 for _, e, _ in resultados if e)}/{len(resultados)}")


if __name__ == "__main__":
    main()
