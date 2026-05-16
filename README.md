# Proyecto de Criptografia Aplicada

Implementacion practica de algoritmos criptograficos modernos usando Python.

**Curso:** Seguridad Informatica — UAO, 8vo Semestre  
**Lenguaje:** Python 3.13  
**Bibliotecas:** PyCryptodome, hashlib

---

## Estructura del proyecto

```
proyecto_cripto/
├── parte1_aes/
│   ├── aes_cifrado.py        # Cifrado simetrico AES-CBC y AES-CTR
│   └── credenciales.txt      # Archivo de prueba con datos sensibles
├── parte2_rsa/
│   └── rsa_cifrado.py        # Cifrado asimetrico RSA-2048 + OAEP
├── parte3_firma/
│   └── firma_digital.py      # Firma digital RSA + SHA-256
└── parte4_hash/
    └── integridad.py         # Verificacion de integridad con SHA-256
```

---

## Instalacion

```bash
pip install pycryptodome
```

---

## Parte 1 — Cifrado Simetrico con AES

**Archivo:** `parte1_aes/aes_cifrado.py`

Implementa cifrado y descifrado de archivos usando AES en modos CBC y CTR con claves de 128, 192 y 256 bits.

```bash
cd parte1_aes
python aes_cifrado.py
```

**Salida obtenida:**

```
[CBC] Comparacion de tamanos de clave:
  AES-128 CBC: 4.285 ms | Descifrado correcto: True
  AES-192 CBC: 0.072 ms | Descifrado correcto: True
  AES-256 CBC: 0.065 ms | Descifrado correcto: True

[CTR] Modo contador (sin padding):
  AES-256 CTR: Descifrado correcto: True

[ARCHIVO] Cifrar/descifrar credenciales.txt:
  Archivo recuperado identico: True

[DEMO INSEGURO] Mismo IV dos veces:
  Cifrados identicos (IV reutilizado): True  <- Vulnerabilidad!
```

**Conceptos clave:**

| Concepto | Descripcion |
|----------|-------------|
| AES | Cifra bloques de 128 bits con claves de 128, 192 o 256 bits |
| IV | Vector de inicializacion: debe ser aleatorio y unico por cifrado |
| CBC | Cada bloque depende del anterior; requiere padding |
| CTR | Modo de flujo; no requiere padding; paralelizable |

**Punto critico:** Reutilizar el IV con la misma clave produce cifrados identicos para mensajes identicos, comprometiendo completamente la confidencialidad.

---

## Parte 2 — Cifrado Asimetrico con RSA

**Archivo:** `parte2_rsa/rsa_cifrado.py`

Genera pares de claves RSA-2048 y simula un intercambio cifrado entre Alice y Bob.

```bash
cd parte2_rsa
python rsa_cifrado.py
```

**Salida obtenida:**

```
[GENERACION] Generando claves RSA 2048 bits...
  Claves generadas en 2.428 s

[SIMULACION ALICE -> BOB]
  Alice envia: 'Hola Bob, aqui va la clave AES: abc123xyz'
  Bob descifra: 'Hola Bob, aqui va la clave AES: abc123xyz'
  Mensajes identicos: True

[LIMITE] Maximo bytes cifrables con RSA-2048 OAEP: 214 bytes

[BENCHMARK] Generacion RSA 2048 vs 4096 bits:
  RSA-2048:  0.707 s
  RSA-4096: 19.381 s
```

**Flujo Alice → Bob:**

1. Bob genera su par de claves y comparte su clave publica
2. Alice cifra el mensaje con la clave **publica** de Bob
3. Bob descifra con su clave **privada**

**Por que RSA no cifra archivos grandes:** Con OAEP el limite es 214 bytes por operacion. Para archivos grandes se usa cifrado hibrido: AES cifra el archivo y RSA cifra solo la clave AES (como hace TLS).

---

## Parte 3 — Firma Digital con RSA

**Archivo:** `parte3_firma/firma_digital.py`

Firma documentos con la clave privada RSA y verifica autoria e integridad con la clave publica.

```bash
cd parte3_firma
python firma_digital.py
```

**Salida obtenida:**

```
[FIRMA] Documento firmado (256 bytes)

[VERIFICACION] Documento original -> Firma valida: True
[VERIFICACION] Documento alterado -> Firma valida: False

[CONCLUSION] Cambiar 1 caracter invalida la firma:
  Hash original:  03b3ef2907074928d5fc3306615ad407e528c9dfb03d0f33ed1efecc2baeba19
  Hash alterado:  850336a8201872ee0d28ddea163443e7d978b94322a54e2aa646cef18d0e5432
  Bits diferentes: 123 de 256
```

**Flujo de firma y verificacion:**

| Remitente (firma) | Receptor (verifica) |
|-------------------|---------------------|
| Calcula SHA-256 del documento | Calcula SHA-256 del documento recibido |
| Cifra el hash con su clave **privada** | Descifra la firma con la clave **publica** del remitente |
| Envia documento + firma | Compara los dos hashes |

**Nota:** La firma no cifra el documento; solo garantiza autoria e integridad. Cambiar un solo caracter produce un hash completamente diferente (efecto avalancha), invalidando la firma.

---

## Parte 4 — Integridad con SHA-256

**Archivo:** `parte4_hash/integridad.py`

Registra hashes SHA-256 de archivos y detecta cualquier modificacion posterior.

```bash
cd parte4_hash
python integridad.py
```

**Salida obtenida:**

```
[REGISTRO]
  Hash: 782a71dde0f99897c4cc6c43c58fee6915ea22609e34180c8895047a0a4130ee

[PRIMERA VERIFICACION]  Estado: INTEGRO
[SEGUNDA VERIFICACION]  Estado: !!! ALTERADO !!!

[EFECTO AVALANCHA]
  Msg1: 'El contrato se firma el 2025-01-01'
  Msg2: 'El contrato se firma el 2025-01-02'
  Bits diferentes: 117 de 256 (45.7%)

[COMPARACION DE ALGORITMOS]
  MD5    : 128 bits  (obsoleto - colisiones conocidas)
  SHA1   : 160 bits  (obsoleto - ataque SHAttered 2017)
  SHA256 : 256 bits  (recomendado)
  SHA512 : 512 bits  (mayor seguridad)
```

**Propiedades de SHA-256:**

| Propiedad | Descripcion |
|-----------|-------------|
| Determinista | Mismo archivo = mismo hash siempre |
| Avalancha | 1 bit cambiado → ~50% del hash cambia |
| No invertible | Imposible obtener el input desde el hash |
| Resistencia a colisiones | Extremadamente dificil encontrar dos inputs con igual hash |

---

## Comparativa de algoritmos

| Criterio | AES | RSA | SHA-256 |
|----------|-----|-----|---------|
| Tipo | Simetrico | Asimetrico | Hash (un sentido) |
| Velocidad | Muy rapido (GB/s) | Lento (KB/s) | Rapido (GB/s) |
| Tamano de clave | 128 / 192 / 256 bits | 2048 / 4096 bits | Salida fija: 256 bits |
| Uso principal | Cifrado de datos masivos | Intercambio de claves, firma | Integridad, verificacion |
| Reversible | Si (con la clave) | Si (con clave privada) | No |
| Ejemplo real | BitLocker, WinRAR | Certificados TLS/SSL | Git commits, blockchain |

---

## Algoritmos obsoletos y sus vulnerabilidades

| Algoritmo | Vulnerabilidad | Alternativa segura |
|-----------|---------------|-------------------|
| DES (56 bits) | Rompible en horas con hardware moderno | AES-256 |
| MD5 | Colisiones conocidas y faciles de generar | SHA-256 o SHA-3 |
| SHA-1 | Ataque SHAttered (2017): colision en PDFs | SHA-256 o SHA-3 |
| RSA < 1024 bits | Factorizacion factible con recursos actuales | RSA-2048 o ECDSA |
| AES-ECB | Patrones del texto plano visibles en el cifrado | AES-CBC o AES-GCM |

---

## Buenas practicas aplicadas

- IV aleatorio y unico en cada operacion AES
- Padding OAEP para RSA (evita ataques de texto plano elegido)
- Clave minima RSA de 2048 bits
- Hash leido por bloques de 4096 bytes (eficiente para archivos grandes)
- Archivos `.pem` (claves privadas) nunca deben subirse a repositorios publicos
