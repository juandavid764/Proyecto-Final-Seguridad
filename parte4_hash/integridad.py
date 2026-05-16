import hashlib
import json
from pathlib import Path


DB = Path('hashes.json')


def calcular_hash(ruta: str) -> str:
    h = hashlib.sha256()
    with open(ruta, 'rb') as f:
        for bloque in iter(lambda: f.read(4096), b''):
            h.update(bloque)
    return h.hexdigest()


def registrar_hash(ruta: str):
    data = json.loads(DB.read_text()) if DB.exists() else {}
    data[ruta] = calcular_hash(ruta)
    DB.write_text(json.dumps(data, indent=2))
    print(f"Registrado: {ruta}\n  Hash: {data[ruta]}")


def verificar_integridad(ruta: str) -> bool:
    data = json.loads(DB.read_text())
    h_orig   = data.get(ruta, '')
    h_actual = calcular_hash(ruta)
    ok = h_orig == h_actual
    print(f"\nVerificando: {ruta}")
    print(f"  Original : {h_orig}")
    print(f"  Actual   : {h_actual}")
    print(f"  Estado   : {'INTEGRO' if ok else '!!! ALTERADO !!!'}")
    return ok


def demo_avalancha():
    print("\n[EFECTO AVALANCHA]")
    msg1 = 'El contrato se firma el 2025-01-01'
    msg2 = 'El contrato se firma el 2025-01-02'
    h1 = hashlib.sha256(msg1.encode()).hexdigest()
    h2 = hashlib.sha256(msg2.encode()).hexdigest()
    bits = bin(int(h1, 16) ^ int(h2, 16)).count('1')
    print(f"  Msg1: '{msg1}'")
    print(f"  Msg2: '{msg2}'")
    print(f"  Hash1: {h1}")
    print(f"  Hash2: {h2}")
    print(f"  Bits diferentes: {bits} de 256 ({bits/256*100:.1f}%)")


if __name__ == '__main__':
    import os

    print("=" * 50)
    print("PARTE 4: INTEGRIDAD CON SHA-256")
    print("=" * 50)

    # Crear archivo de prueba
    archivo = 'documento_prueba.txt'
    with open(archivo, 'w') as f:
        f.write("Contenido original del documento importante.\n")

    # Registrar hash inicial
    print("\n[REGISTRO]")
    registrar_hash(archivo)

    # Verificar sin modificar
    print("\n[PRIMERA VERIFICACION - sin cambios]")
    verificar_integridad(archivo)

    # Modificar el archivo
    with open(archivo, 'a') as f:
        f.write("Linea agregada maliciosamente.\n")

    # Verificar tras modificacion
    print("\n[SEGUNDA VERIFICACION - archivo alterado]")
    verificar_integridad(archivo)

    # Efecto avalancha
    demo_avalancha()

    # Comparacion MD5 vs SHA-256 (longitud de salida)
    print("\n[COMPARACION DE ALGORITMOS HASH]")
    muestra = b"Dato de prueba"
    for algo in ['md5', 'sha1', 'sha256', 'sha512']:
        h = hashlib.new(algo, muestra).hexdigest()
        print(f"  {algo.upper():8s}: {len(h)*4} bits | {h[:32]}...")
