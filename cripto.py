from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import binascii

def ajustar_parametro(parametro, tamano_requerido):
    """Ajusta una clave o IV truncando o rellenando con bytes aleatorios."""
    if len(parametro) < tamano_requerido:
        # Rellena con bytes aleatorios si es menor
        parametro += get_random_bytes(tamano_requerido - len(parametro))
    elif len(parametro) > tamano_requerido:
        # Trunca si es mayor
        parametro = parametro[:tamano_requerido]
    return parametro

def cifrar_descifrar(nombre_algo, algoritmo_clase, key, iv, texto_plano, block_size):
    print(f"\n--- Probando algoritmo: {nombre_algo} ---")
    
    # --- CIFRADO ---
    texto_padded = pad(texto_plano.encode('utf-8'), block_size)
    cipher_encrypt = algoritmo_clase.new(key, algoritmo_clase.MODE_CBC, iv)
    texto_cifrado = cipher_encrypt.encrypt(texto_padded)
    print(f"Texto cifrado (Hex): {binascii.hexlify(texto_cifrado).decode()}")
    
    # --- DESCIFRADO ---
    cipher_decrypt = algoritmo_clase.new(key, algoritmo_clase.MODE_CBC, iv)
    texto_descifrado_padded = cipher_decrypt.decrypt(texto_cifrado)
    texto_descifrado = unpad(texto_descifrado_padded, block_size).decode('utf-8')
    print(f"Texto descifrado: {texto_descifrado}")

if __name__ == "__main__":
    print("=== Laboratorio de Criptografía ===")
    texto_ingresado = input("Ingrese el texto a cifrar: ")
    key_ingresada = input("Ingrese la Key (texto plano): ").encode('utf-8')
    iv_ingresado = input("Ingrese el IV (texto plano): ").encode('utf-8')

    # Validación y ajuste de la clave 
   
    
        # AES-256
    key_aes = ajustar_parametro(key_ingresada, 32)
    iv_aes = ajustar_parametro(iv_ingresado, 16)
    cifrar_descifrar("AES-256", AES, key_aes, iv_aes, texto_ingresado, AES.block_size)

    # 3DES
    key_3des = ajustar_parametro(key_ingresada, 24)
    iv_3des = ajustar_parametro(iv_ingresado, 8)
    cifrar_descifrar("3DES", DES3, key_3des, iv_3des, texto_ingresado, DES3.block_size)

    # DES
    key_des = ajustar_parametro(key_ingresada, 8)
    iv_des = ajustar_parametro(iv_ingresado, 8)
    cifrar_descifrar("DES", DES, key_des, iv_des, texto_ingresado, DES.block_size)
