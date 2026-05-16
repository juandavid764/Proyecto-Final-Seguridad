import time
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def generar_clave(bits=256):
    return get_random_bytes(bits // 8)


# --- CBC ---

def cifrar_cbc(datos: bytes, clave: bytes) -> bytes:
    iv = get_random_bytes(16)
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(datos, AES.block_size))


def descifrar_cbc(datos: bytes, clave: bytes) -> bytes:
    iv = datos[:16]
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(datos[16:]), AES.block_size)


# --- CTR ---

def cifrar_ctr(datos: bytes, clave: bytes) -> bytes:
    cipher = AES.new(clave, AES.MODE_CTR)
    return cipher.nonce + cipher.encrypt(datos)  # nonce = 8 bytes


def descifrar_ctr(datos: bytes, clave: bytes) -> bytes:
    nonce = datos[:8]
    cipher = AES.new(clave, AES.MODE_CTR, nonce=nonce)
    return cipher.decrypt(datos[8:])


# --- Archivos ---

def cifrar_archivo(entrada: str, salida: str, clave: bytes, modo='CBC'):
    with open(entrada, 'rb') as f:
        datos = f.read()
    cifrado = cifrar_cbc(datos, clave) if modo == 'CBC' else cifrar_ctr(datos, clave)
    with open(salida, 'wb') as f:
        f.write(cifrado)


def descifrar_archivo(entrada: str, salida: str, clave: bytes, modo='CBC'):
    with open(entrada, 'rb') as f:
        datos = f.read()
    original = descifrar_cbc(datos, clave) if modo == 'CBC' else descifrar_ctr(datos, clave)
    with open(salida, 'wb') as f:
        f.write(original)


if __name__ == '__main__':
    with open('credenciales.txt', 'rb') as f:
        original = f.read()

    print("=" * 50)
    print("PARTE 1: CIFRADO SIMETRICO AES")
    print("=" * 50)

    # Comparacion de tamanos de clave con CBC
    print("\n[CBC] Comparacion de tamanos de clave:")
    for bits in [128, 192, 256]:
        clave = generar_clave(bits)
        t0 = time.perf_counter()
        cifrado = cifrar_cbc(original, clave)
        t1 = time.perf_counter()
        descifrado = descifrar_cbc(cifrado, clave)
        ok = original == descifrado
        print(f"  AES-{bits} CBC: {(t1-t0)*1000:.3f} ms | Descifrado correcto: {ok}")

    # CTR
    print("\n[CTR] Modo contador (sin padding):")
    clave = generar_clave(256)
    cifrado = cifrar_ctr(original, clave)
    descifrado = descifrar_ctr(cifrado, clave)
    print(f"  AES-256 CTR: Descifrado correcto: {original == descifrado}")

    # Cifrar y descifrar archivo
    print("\n[ARCHIVO] Cifrar/descifrar credenciales.txt:")
    clave = generar_clave(256)
    cifrar_archivo('credenciales.txt', 'credenciales.enc', clave)
    descifrar_archivo('credenciales.enc', 'credenciales_recuperado.txt', clave)
    with open('credenciales_recuperado.txt', 'rb') as f:
        recuperado = f.read()
    print(f"  Archivo recuperado identico: {original == recuperado}")
    print(f"  Contenido cifrado (primeros 32 bytes hex): {cifrado[:32].hex()}")

    # Demo: mismo IV dos veces (inseguro)
    print("\n[DEMO INSEGURO] Mismo IV dos veces:")
    clave = generar_clave(256)
    iv_fijo = b'\x00' * 16
    c1 = AES.new(clave, AES.MODE_CBC, iv_fijo).encrypt(pad(b'Mensaje secreto 1', 16))
    c2 = AES.new(clave, AES.MODE_CBC, iv_fijo).encrypt(pad(b'Mensaje secreto 1', 16))
    print(f"  Cifrados identicos (IV reutilizado): {c1 == c2}  <- Vulnerabilidad!")
