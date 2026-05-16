import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'parte2_rsa'))

from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def generar_par_claves():
    clave = RSA.generate(2048)
    with open('clave_privada.pem', 'wb') as f:
        f.write(clave.export_key())
    with open('clave_publica.pem', 'wb') as f:
        f.write(clave.publickey().export_key())
    return 'clave_privada.pem', 'clave_publica.pem'


def firmar_documento(mensaje: str, ruta_privada: str) -> bytes:
    clave = RSA.import_key(open(ruta_privada, 'rb').read())
    h = SHA256.new(mensaje.encode())
    return pkcs1_15.new(clave).sign(h)


def verificar_firma(mensaje: str, firma: bytes, ruta_publica: str) -> bool:
    clave = RSA.import_key(open(ruta_publica, 'rb').read())
    h = SHA256.new(mensaje.encode())
    try:
        pkcs1_15.new(clave).verify(h, firma)
        return True
    except (ValueError, TypeError):
        return False


if __name__ == '__main__':
    print("=" * 50)
    print("PARTE 3: FIRMA DIGITAL RSA")
    print("=" * 50)

    priv, pub = generar_par_claves()
    print("\n[CLAVES] Par RSA 2048 generado")

    contrato = (
        "CONTRATO DE SERVICIOS\n"
        "Fecha: 2025-01-01\n"
        "Partes: Empresa ABC y Cliente XYZ\n"
        "Monto: $10,000 USD\n"
        "Duracion: 12 meses\n"
    )

    # Paso 1: firmar
    firma = firmar_documento(contrato, priv)
    print(f"\n[FIRMA] Documento firmado ({len(firma)} bytes)")
    print(f"  Firma (hex parcial): {firma[:32].hex()}...")

    # Paso 2: verificar firma valida
    resultado = verificar_firma(contrato, firma, pub)
    print(f"\n[VERIFICACION] Documento original -> Firma valida: {resultado}")

    # Paso 3: modificar documento y reverificar
    contrato_alterado = contrato.replace("2025-01-01", "2025-01-02")
    resultado_alterado = verificar_firma(contrato_alterado, firma, pub)
    print(f"[VERIFICACION] Documento alterado -> Firma valida: {resultado_alterado}")

    print("\n[CONCLUSION] Cambiar 1 caracter invalida la firma porque SHA-256")
    print("  produce un hash completamente diferente (efecto avalancha).")
    h_orig    = SHA256.new(contrato.encode()).hexdigest()
    h_altered = SHA256.new(contrato_alterado.encode()).hexdigest()
    bits_diff = bin(int(h_orig, 16) ^ int(h_altered, 16)).count('1')
    print(f"  Hash original:  {h_orig}")
    print(f"  Hash alterado:  {h_altered}")
    print(f"  Bits diferentes: {bits_diff} de 256")
