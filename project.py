import os
import random
import string
from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad


# ==========================================
# 1. Vigenère Cipher (تشفير كلاسيكي بمفتاح نصي)
# ==========================================
def vigenere_encrypt(text: str, key: str) -> str:
    text = text.upper().replace(" ", "")
    key = key.upper()
    result = []
    for i, char in enumerate(text):
        if char.isalpha():
            shift = ord(key[i % len(key)]) - ord("A")
            enc_char = chr((ord(char) - ord("A") + shift) % 26 + ord("A"))
            result.append(enc_char)
    return "".join(result)


def vigenere_decrypt(cipher: str, key: str) -> str:
    cipher = cipher.upper()
    key = key.upper()
    result = []
    for i, char in enumerate(cipher):
        if char.isalpha():
            shift = ord(key[i % len(key)]) - ord("A")
            dec_char = chr((ord(char) - ord("A") - shift + 26) % 26 + ord("A"))
            result.append(dec_char)
    return "".join(result)


# ==========================================
# 2. Affine Cipher (تشفير رياضي: E(x) = (a*x + b) mod 26)
# ==========================================
def mod_inverse(a: int, m: int = 26) -> int:
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError("المفتاح 'a' يجب أن يكون أولياً نسبياً مع 26 (مثل 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)")


def affine_encrypt(text: str, a: int, b: int) -> str:
    _ = mod_inverse(a, 26)
    text = text.upper().replace(" ", "")
    result = []
    for char in text:
        if char.isalpha():
            x = ord(char) - ord("A")
            enc = (a * x + b) % 26
            result.append(chr(enc + ord("A")))
    return "".join(result)


def affine_decrypt(cipher: str, a: int, b: int) -> str:
    a_inv = mod_inverse(a, 26)
    cipher = cipher.upper()
    result = []
    for char in cipher:
        if char.isalpha():
            y = ord(char) - ord("A")
            dec = (a_inv * (y - b)) % 26
            result.append(chr(dec + ord("A")))
    return "".join(result)


# ==========================================
# 3. Vernam Cipher / One-Time Pad (XOR مع مفتاح بطول النص)
# ==========================================
def vernam_generate_key(length: int) -> str:
    return "".join(random.choice(string.ascii_uppercase) for _ in range(length))


def vernam_xor(text: str, key: str) -> str:
    text = text.upper().replace(" ", "")
    key = key.upper()
    if len(key) < len(text):
        raise ValueError("مفتاح Vernam يجب أن يكون بنفس طول النص على الأقل.")
    return "".join(f"{ord(t) ^ ord(k):02X}" for t, k in zip(text, key))


def vernam_decrypt_hex(hex_cipher: str, key: str) -> str:
    key = key.upper()
    cipher_bytes = bytes.fromhex(hex_cipher)
    if len(key) < len(cipher_bytes):
        raise ValueError("مفتاح Vernam غير كافٍ لفك التشفير.")
    return "".join(chr(b ^ ord(k)) for b, k in zip(cipher_bytes, key))


# ==========================================
# 4. DES - CBC (تشفير حديث: مفتاح 8 بايت وبلوك 8 بايت)
# ==========================================
def des_encrypt(plain_text: str, key_8_bytes: bytes) -> tuple[bytes, bytes]:
    cipher = DES.new(key_8_bytes, DES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(plain_text.encode("utf-8"), DES.block_size))
    return cipher.iv, ct_bytes


def des_decrypt(iv: bytes, ct_bytes: bytes, key_8_bytes: bytes) -> str:
    cipher = DES.new(key_8_bytes, DES.MODE_CBC, iv=iv)
    pt = unpad(cipher.decrypt(ct_bytes), DES.block_size)
    return pt.decode("utf-8")


# ==========================================
# 5. AES-128 - CBC (تشفير حديث: مفتاح 16 بايت وبلوك 16 بايت)
# ==========================================
def aes_encrypt(plain_text: str, key_16_bytes: bytes) -> tuple[bytes, bytes]:
    cipher = AES.new(key_16_bytes, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(plain_text.encode("utf-8"), AES.block_size))
    return cipher.iv, ct_bytes


def aes_decrypt(iv: bytes, ct_bytes: bytes, key_16_bytes: bytes) -> str:
    cipher = AES.new(key_16_bytes, AES.MODE_CBC, iv=iv)
    pt = unpad(cipher.decrypt(ct_bytes), AES.block_size)
    return pt.decode("utf-8")


# ==========================================
# تشغيل تجربة سريعة لكل الخوارزميات
# ==========================================
if __name__ == "__main__":
    msg = "HELLO SECURITY"

    # 1. Vigenère
    v_enc = vigenere_encrypt(msg, "KEY")
    v_dec = vigenere_decrypt(v_enc, "KEY")
    print(f"[Vigenere] Enc: {v_enc} | Dec: {v_dec}")

    # 2. Affine
    a_enc = affine_encrypt(msg, a=5, b=8)
    a_dec = affine_decrypt(a_enc, a=5, b=8)
    print(f"[Affine]   Enc: {a_enc} | Dec: {a_dec}")

    # 3. Vernam
    clean_msg = msg.replace(" ", "")
    v_key = vernam_generate_key(len(clean_msg))
    ver_enc = vernam_xor(clean_msg, v_key)
    ver_dec = vernam_decrypt_hex(ver_enc, v_key)
    print(f"[Vernam]   Key: {v_key} | Enc(Hex): {ver_enc} | Dec: {ver_dec}")

    # 4. DES (مفتاح 8 بايت = 64 بت، فعلياً 56 بت)
    des_key = os.urandom(8)
    des_iv, des_ct = des_encrypt("Secret DES Message", des_key)
    des_pt = des_decrypt(des_iv, des_ct, des_key)
    print(f"[DES-CBC]  Cipher(Hex): {des_ct.hex()} | Dec: {des_pt}")

    # 5. AES (مفتاح 16 بايت = 128 بت)
    aes_key = os.urandom(16)
    aes_iv, aes_ct = aes_encrypt("Secret AES Message", aes_key)
    aes_pt = aes_decrypt(aes_iv, aes_ct, aes_key)
    print(f"[AES-CBC]  Cipher(Hex): {aes_ct.hex()} | Dec: {aes_pt}")