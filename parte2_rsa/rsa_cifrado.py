import os
import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP


def generar_par_claves(bits=2048, prefijo=''):
    clave = RSA.generate(bits)
    priv = f'{prefijo}clave_privada.pem'
    pub  = f'{prefijo}clave_publica.pem'
    with open(priv, 'wb') as f:
        f.write(clave.export_key())
    with open(pub, 'wb') as f:
        f.write(clave.publickey().export_key())
    return priv, pub


def cifrar_con_publica(mensaje: str, ruta_publica: str) -> bytes:
    clave = RSA.import_key(open(ruta_publica, 'rb').read())
    cipher = PKCS1_OAEP.new(clave)
    return cipher.encrypt(mensaje.encode())


def descifrar_con_privada(datos: bytes, ruta_privada: str) -> str:
    clave = RSA.import_key(open(ruta_privada, 'rb').read())
    cipher = PKCS1_OAEP.new(clave)
    return cipher.decrypt(datos).decode()


if __name__ == '__main__':
    print("=" * 50)
    print("PARTE 2: CIFRADO ASIMETRICO RSA")
    print("=" * 50)

    # Generar claves para Alice y Bob
    print("\n[GENERACION] Generando claves RSA 2048 bits...")
    t0 = time.perf_counter()
    priv_alice, pub_alice = generar_par_claves(2048, 'alice_')
    priv_bob,   pub_bob   = generar_par_claves(2048, 'bob_')
    t1 = time.perf_counter()
    print(f"  Claves generadas en {t1-t0:.3f} s")
    print(f"  Archivos: {pub_alice}, {pub_bob}")

    # Simulacion Alice -> Bob
    print("\n[SIMULACION ALICE -> BOB]")
    mensaje_alice = "Hola Bob, aqui va la clave AES: abc123xyz"
    print(f"  Alice envia: '{mensaje_alice}'")

    cifrado = cifrar_con_publica(mensaje_alice, pub_bob)
    print(f"  Mensaje cifrado (hex parcial): {cifrado[:32].hex()}...")

    descifrado = descifrar_con_privada(cifrado, priv_bob)
    print(f"  Bob descifra: '{descifrado}'")
    print(f"  Mensajes identicos: {mensaje_alice == descifrado}")

    # Limite de bytes cifrables con RSA-2048 + OAEP
    max_bytes = 2048 // 8 - 2 * 20 - 2  # OAEP con SHA-1: 256 - 42 = 214
    print(f"\n[LIMITE] Maximo bytes cifrables con RSA-2048 OAEP: {max_bytes} bytes")

    # Comparacion 2048 vs 4096 bits
    print("\n[BENCHMARK] Generacion RSA 2048 vs 4096 bits:")
    for bits in [2048, 4096]:
        t0 = time.perf_counter()
        RSA.generate(bits)
        t1 = time.perf_counter()
        print(f"  RSA-{bits}: {t1-t0:.3f} s")
