import base64
import hashlib
import math
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk


# ==========================================
# 1. خوارزمية Vigenere Cipher
# ==========================================
def vigenere_process(text: str, key: str, mode: str) -> str:
    clean_key = "".join([c.upper() for c in key if c.isalpha()])
    if not clean_key:
        raise ValueError("مفتاح Vigenère يجب أن يحتوي على حروف إنجليزية (A-Z).")

    result = []
    key_index = 0

    for char in text:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(clean_key[key_index % len(clean_key)]) - ord("A")
            if mode == "decrypt":
                shift = -shift
            new_char = chr((ord(char) - base + shift) % 26 + base)
            result.append(new_char)
            key_index += 1
        else:
            result.append(char)

    return "".join(result)


# ==========================================
# 2. خوارزمية Affine Cipher
# ==========================================
def mod_inverse(a: int, m: int) -> int:
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"الرقم {a} ليس له معكوس ضربي مع {m}. اختر رقماً أولياً نسبياً مع 26 (مثل: 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25).")


def affine_process(text: str, key_a: int, key_b: int, mode: str) -> str:
    if math.gcd(key_a, 26) != 1:
        raise ValueError("المفتاح (a) يجب أن يكون gcd(a, 26) = 1 (مثل: 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25).")

    result = []
    inv_a = mod_inverse(key_a, 26) if mode == "decrypt" else None

    for char in text:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            x = ord(char) - base
            if mode == "encrypt":
                y = (key_a * x + key_b) % 26
            else:
                y = (inv_a * (x - key_b)) % 26
            result.append(chr(y + base))
        else:
            result.append(char)

    return "".join(result)


# ==========================================
# 3. خوارزمية Vernam Cipher (XOR)
# ==========================================
def vernam_process(text: str, key: str, mode: str) -> str:
    if not key:
        raise ValueError("مفتاح Vernam لا يمكن أن يكون فارغاً.")

    key_bytes = key.encode("utf-8")

    if mode == "encrypt":
        plain_bytes = text.encode("utf-8")
        cipher_bytes = bytes(
            plain_bytes[i] ^ key_bytes[i % len(key_bytes)]
            for i in range(len(plain_bytes))
        )
        return base64.b64encode(cipher_bytes).decode("utf-8")
    else:
        try:
            cipher_bytes = base64.b64decode(text.encode("utf-8"))
        except Exception:
            raise ValueError("لفك تشفير Vernam، أدخل النص المشفر بصيغة Base64 الناتجة عن التشفير.")

        plain_bytes = bytes(
            cipher_bytes[i] ^ key_bytes[i % len(key_bytes)]
            for i in range(len(cipher_bytes))
        )
        try:
            return plain_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("المفتاح غير صحيح أو النص المشفر تالف.")


# ==========================================
# 4. خوارزمية DES (Feistel Block Cipher)
# ==========================================
IP_TABLE = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

FP_TABLE = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

E_TABLE = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P_TABLE = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

S_BOXES = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

PC1_TABLE = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

PC2_TABLE = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        out.append(val)
    return bytes(out)


def permute(bits: list[int], table: list[int]) -> list[int]:
    return [bits[pos - 1] for pos in table]


def left_shift(bits: list[int], count: int) -> list[int]:
    return bits[count:] + bits[:count]


def xor_bits(a: list[int], b: list[int]) -> list[int]:
    return [x ^ y for x, y in zip(a, b)]


def generate_des_subkeys(key_bytes: bytes) -> list[list[int]]:
    key_bits = bytes_to_bits(key_bytes)
    perm_key = permute(key_bits, PC1_TABLE)
    left = perm_key[:28]
    right = perm_key[28:]
    subkeys = []

    for shift in SHIFT_SCHEDULE:
        left = left_shift(left, shift)
        right = left_shift(right, shift)
        subkeys.append(permute(left + right, PC2_TABLE))

    return subkeys


def feistel_function(right_bits: list[int], subkey: list[int]) -> list[int]:
    expanded = permute(right_bits, E_TABLE)
    xored = xor_bits(expanded, subkey)
    sbox_out = []

    for idx in range(8):
        block = xored[idx * 6 : (idx + 1) * 6]
        row = (block[0] << 1) | block[5]
        col = (block[1] << 3) | (block[2] << 2) | (block[3] << 1) | block[4]
        val = S_BOXES[idx][row][col]
        for b in range(3, -1, -1):
            sbox_out.append((val >> b) & 1)

    return permute(sbox_out, P_TABLE)


def des_block_process(block_bytes: bytes, subkeys: list[list[int]]) -> bytes:
    bits = permute(bytes_to_bits(block_bytes), IP_TABLE)
    left = bits[:32]
    right = bits[32:]

    for round_subkey in subkeys:
        new_right = xor_bits(left, feistel_function(right, round_subkey))
        left = right
        right = new_right

    return bits_to_bytes(permute(right + left, FP_TABLE))


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("البيانات المشفرة غير صالحة لفك التشفير.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("المفتاح غير صحيح أو البيانات تالفة.")
    return data[:-pad_len]


def des_process(text: str, key: str, mode: str) -> str:
    if not key:
        raise ValueError("مفتاح DES لا يمكن أن يكون فارغاً.")

    des_key_bytes = hashlib.sha256(key.encode("utf-8")).digest()[:8]
    round_keys = generate_des_subkeys(des_key_bytes)
    if mode == "decrypt":
        round_keys = list(reversed(round_keys))

    if mode == "encrypt":
        padded = pkcs7_pad(text.encode("utf-8"), 8)
        out = bytearray()
        for i in range(0, len(padded), 8):
            out.extend(des_block_process(padded[i : i + 8], round_keys))
        return base64.b64encode(bytes(out)).decode("utf-8")
    else:
        try:
            cipher_bytes = base64.b64decode(text.encode("utf-8"))
        except Exception:
            raise ValueError("لفك تشفير DES، أدخل النص المشفر بصيغة Base64.")

        if len(cipher_bytes) == 0 or len(cipher_bytes) % 8 != 0:
            raise ValueError("طول النص المشفر بـ DES غير صحيح.")

        decrypted_padded = bytearray()
        for i in range(0, len(cipher_bytes), 8):
            decrypted_padded.extend(des_block_process(cipher_bytes[i : i + 8], round_keys))

        plain_bytes = pkcs7_unpad(bytes(decrypted_padded), 8)
        try:
            return plain_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("المفتاح غير صحيح.")


# ==========================================
# 5. خوارزمية AES-128 (Complete Cipher)
# ==========================================
AES_SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

AES_INV_SBOX = [0] * 256
for _idx, _val in enumerate(AES_SBOX):
    AES_INV_SBOX[_val] = _idx

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit_set = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit_set:
            a ^= 0x1B
        b >>= 1
    return p


def aes_key_expansion(key: bytes) -> list[list[int]]:
    expanded = list(key)
    rcon_iter = 0
    while len(expanded) < 176:
        temp = expanded[-4:]
        if len(expanded) % 16 == 0:
            temp = temp[1:] + temp[:1]
            temp = [AES_SBOX[b] for b in temp]
            temp[0] ^= RCON[rcon_iter]
            rcon_iter += 1
        for i in range(4):
            expanded.append(expanded[-16 + i] ^ temp[i])
    return [expanded[i : i + 16] for i in range(0, 176, 16)]


def add_round_key(state: list[int], round_key: list[int]) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def sub_bytes(state: list[int], sbox: list[int]) -> None:
    for i in range(16):
        state[i] = sbox[state[i]]


def shift_rows(state: list[int]) -> None:
    # state is stored column-major (4x4 matrix where index = row + 4*col)
    rows = [[state[r + 4 * c] for c in range(4)] for r in range(4)]
    for r in range(1, 4):
        rows[r] = rows[r][r:] + rows[r][:r]
    for r in range(4):
        for c in range(4):
            state[r + 4 * c] = rows[r][c]


def inv_shift_rows(state: list[int]) -> None:
    rows = [[state[r + 4 * c] for c in range(4)] for r in range(4)]
    for r in range(1, 4):
        rows[r] = rows[r][-r:] + rows[r][:-r]
    for r in range(4):
        for c in range(4):
            state[r + 4 * c] = rows[r][c]


def mix_columns(state: list[int]) -> None:
    for c in range(4):
        col = state[4 * c : 4 * c + 4]
        state[4 * c + 0] = gmul(0x02, col[0]) ^ gmul(0x03, col[1]) ^ col[2] ^ col[3]
        state[4 * c + 1] = col[0] ^ gmul(0x02, col[1]) ^ gmul(0x03, col[2]) ^ col[3]
        state[4 * c + 2] = col[0] ^ col[1] ^ gmul(0x02, col[2]) ^ gmul(0x03, col[3])
        state[4 * c + 3] = gmul(0x03, col[0]) ^ col[1] ^ col[2] ^ gmul(0x02, col[3])


def inv_mix_columns(state: list[int]) -> None:
    for c in range(4):
        col = state[4 * c : 4 * c + 4]
        state[4 * c + 0] = gmul(0x0E, col[0]) ^ gmul(0x0B, col[1]) ^ gmul(0x0D, col[2]) ^ gmul(0x09, col[3])
        state[4 * c + 1] = gmul(0x09, col[0]) ^ gmul(0x0E, col[1]) ^ gmul(0x0B, col[2]) ^ gmul(0x0D, col[3])
        state[4 * c + 2] = gmul(0x0D, col[0]) ^ gmul(0x09, col[1]) ^ gmul(0x0E, col[2]) ^ gmul(0x0B, col[3])
        state[4 * c + 3] = gmul(0x0B, col[0]) ^ gmul(0x0D, col[1]) ^ gmul(0x09, col[2]) ^ gmul(0x0E, col[3])


def aes_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = list(block)
    add_round_key(state, round_keys[0])

    for rnd in range(1, 10):
        sub_bytes(state, AES_SBOX)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])

    sub_bytes(state, AES_SBOX)
    shift_rows(state)
    add_round_key(state, round_keys[10])
    return bytes(state)


def aes_decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = list(block)
    add_round_key(state, round_keys[10])

    for rnd in range(9, 0, -1):
        inv_shift_rows(state)
        sub_bytes(state, AES_INV_SBOX)
        add_round_key(state, round_keys[rnd])
        inv_mix_columns(state)

    inv_shift_rows(state)
    sub_bytes(state, AES_INV_SBOX)
    add_round_key(state, round_keys[0])
    return bytes(state)


def aes_process(text: str, key: str, mode: str) -> str:
    if not key:
        raise ValueError("مفتاح AES لا يمكن أن يكون فارغاً.")

    aes_key_bytes = hashlib.sha256(key.encode("utf-8")).digest()[:16]
    round_keys = aes_key_expansion(aes_key_bytes)

    if mode == "encrypt":
        padded = pkcs7_pad(text.encode("utf-8"), 16)
        out = bytearray()
        for i in range(0, len(padded), 16):
            out.extend(aes_encrypt_block(padded[i : i + 16], round_keys))
        return base64.b64encode(bytes(out)).decode("utf-8")
    else:
        try:
            cipher_bytes = base64.b64decode(text.encode("utf-8"))
        except Exception:
            raise ValueError("لفك تشفير AES، أدخل النص المشفر بصيغة Base64.")

        if len(cipher_bytes) == 0 or len(cipher_bytes) % 16 != 0:
            raise ValueError("طول النص المشفر بـ AES غير صحيح.")

        decrypted_padded = bytearray()
        for i in range(0, len(cipher_bytes), 16):
            decrypted_padded.extend(aes_decrypt_block(cipher_bytes[i : i + 16], round_keys))

        plain_bytes = pkcs7_unpad(bytes(decrypted_padded), 16)
        try:
            return plain_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("المفتاح غير صحيح.")


# ==========================================
# الواجهة الرسومية (GUI) - Tkinter
# ==========================================
class CryptoApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("أداة التشفير وفك التشفير - Cryptography Project")
        self.root.geometry("760x620")
        self.root.minsize(680, 560)

        self._build_ui()
        self._on_algo_change()

    def _build_ui(self):
        main_frame = ttk.Frame(self.root, padding=16)
        main_frame.pack(fill=tk.BOTH, expand=True)

        title_label = ttk.Label(
            main_frame,
            text="تطبيق التشفير وفك التشفير (Vigenère - Affine - Vernam - DES - AES)",
            font=("Segoe UI", 13, "bold"),
        )
        title_label.pack(pady=(0, 12))

        # إعدادات الخوارزمية والعملية
        top_frame = ttk.LabelFrame(main_frame, text="إعدادات الخوارزمية", padding=10)
        top_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(top_frame, text="اختر الخوارزمية:").grid(row=0, column=0, padx=(0, 8), sticky="w")
        self.algo_var = tk.StringVar(value="Vigenère")
        self.algo_combo = ttk.Combobox(
            top_frame,
            textvariable=self.algo_var,
            values=["Vigenère", "Affine", "Vernam", "DES", "AES"],
            state="readonly",
            width=18,
        )
        self.algo_combo.grid(row=0, column=1, padx=(0, 20), sticky="w")
        self.algo_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_algo_change())

        ttk.Label(top_frame, text="نوع العملية:").grid(row=0, column=2, padx=(0, 8), sticky="w")
        self.mode_var = tk.StringVar(value="encrypt")
        ttk.Radiobutton(top_frame, text="تشفير (Encrypt)", variable=self.mode_var, value="encrypt").grid(
            row=0, column=3, padx=(0, 10)
        )
        ttk.Radiobutton(top_frame, text="فك تشفير (Decrypt)", variable=self.mode_var, value="decrypt").grid(
            row=0, column=4
        )

        # إطار المفاتيح (يتغير تلقائياً حسب الخوارزمية)
        self.key_frame = ttk.LabelFrame(main_frame, text="المفتاح (Key)", padding=10)
        self.key_frame.pack(fill=tk.X, pady=(0, 10))

        # مفتاح نصي (Vigenere / Vernam / DES / AES)
        self.text_key_label = ttk.Label(self.key_frame, text="أدخل المفتاح:")
        self.text_key_entry = ttk.Entry(self.key_frame, width=40)
        self.key_hint_label = ttk.Label(self.key_frame, text="", foreground="#555555")

        # مفتاحي Affine (a و b)
        self.affine_a_label = ttk.Label(self.key_frame, text="مفتاح الضرب (a):")
        self.affine_a_entry = ttk.Entry(self.key_frame, width=10)
        self.affine_b_label = ttk.Label(self.key_frame, text="مفتاح الإزاحة (b):")
        self.affine_b_entry = ttk.Entry(self.key_frame, width=10)

        # النص المدخل
        input_frame = ttk.LabelFrame(main_frame, text="النص الأصلي أو النص المشفر", padding=10)
        input_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        self.input_text = scrolledtext.ScrolledText(input_frame, height=6, font=("Consolas", 10), wrap=tk.WORD)
        self.input_text.pack(fill=tk.BOTH, expand=True)

        # أزرار التحكم
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Button(btn_frame, text="تنفيذ العملية", command=self._execute).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_frame, text="نسخ الناتج", command=self._copy_output).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(btn_frame, text="نقل الناتج إلى الإدخال", command=self._move_output_to_input).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        ttk.Button(btn_frame, text="مسح الكل", command=self._clear_all).pack(side=tk.RIGHT)

        # النص الناتج
        output_frame = ttk.LabelFrame(main_frame, text="النتيجة", padding=10)
        output_frame.pack(fill=tk.BOTH, expand=True)

        self.output_text = scrolledtext.ScrolledText(output_frame, height=6, font=("Consolas", 10), wrap=tk.WORD)
        self.output_text.pack(fill=tk.BOTH, expand=True)

    def _on_algo_change(self):
        algo = self.algo_var.get()

        # إخفاء الكل أولاً
        for widget in [
            self.text_key_label,
            self.text_key_entry,
            self.key_hint_label,
            self.affine_a_label,
            self.affine_a_entry,
            self.affine_b_label,
            self.affine_b_entry,
        ]:
            widget.grid_forget()

        if algo == "Affine":
            self.affine_a_label.grid(row=0, column=0, padx=(0, 6), sticky="w")
            self.affine_a_entry.grid(row=0, column=1, padx=(0, 16), sticky="w")
            self.affine_b_label.grid(row=0, column=2, padx=(0, 6), sticky="w")
            self.affine_b_entry.grid(row=0, column=3, padx=(0, 16), sticky="w")
            self.key_hint_label.config(text="مثال: a = 5 و b = 8 (يجب أن يكون a أولياً نسبياً مع 26)")
            self.key_hint_label.grid(row=1, column=0, columnspan=4, pady=(6, 0), sticky="w")
        else:
            self.text_key_label.grid(row=0, column=0, padx=(0, 8), sticky="w")
            self.text_key_entry.grid(row=0, column=1, padx=(0, 12), sticky="w")

            hints = {
                "Vigenère": "أدخل كلمة مفتاحية إنجليزية (مثال: KEY)",
                "Vernam": "أدخل أي مفتاح نصي (يُشفّر ويُفك بصيغة Base64)",
                "DES": "أدخل أي مفتاح (يُشتق منه مفتاح DES بطول 64-bit وتُشفّر الكتل بصيغة Base64)",
                "AES": "أدخل أي مفتاح (يُشتق منه مفتاح AES-128 وتُشفّر الكتل بصيغة Base64)",
            }
            self.key_hint_label.config(text=hints.get(algo, ""))
            self.key_hint_label.grid(row=1, column=0, columnspan=2, pady=(6, 0), sticky="w")

    def _execute(self):
        algo = self.algo_var.get()
        mode = self.mode_var.get()
        text = self.input_text.get("1.0", tk.END).rstrip("\n")

        if not text:
            messagebox.showwarning("تنبيه", "من فضلك أدخل النص أولاً.")
            return

        try:
            if algo == "Vigenère":
                key = self.text_key_entry.get().strip()
                result = vigenere_process(text, key, mode)
            elif algo == "Affine":
                a_raw = self.affine_a_entry.get().strip()
                b_raw = self.affine_b_entry.get().strip()
                if not a_raw or not b_raw:
                    raise ValueError("من فضلك أدخل قيمتي (a) و (b) لمفتاح Affine.")
                try:
                    a_val = int(a_raw)
                    b_val = int(b_raw)
                except ValueError:
                    raise ValueError("مفتاحا Affine (a و b) يجب أن يكونا أرقاماً صحيحة.")
                result = affine_process(text, a_val, b_val, mode)
            elif algo == "Vernam":
                key = self.text_key_entry.get()
                result = vernam_process(text, key, mode)
            elif algo == "DES":
                key = self.text_key_entry.get()
                result = des_process(text, key, mode)
            elif algo == "AES":
                key = self.text_key_entry.get()
                result = aes_process(text, key, mode)
            else:
                raise ValueError("خوارزمية غير معروفة.")

            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", result)
        except ValueError as err:
            messagebox.showerror("خطأ في المدخلات", str(err))
        except Exception as err:
            messagebox.showerror("خطأ غير متوقع", str(err))

    def _copy_output(self):
        output = self.output_text.get("1.0", tk.END).rstrip("\n")
        if not output:
            messagebox.showinfo("معلومة", "لا توجد نتيجة لنسخها.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(output)
        messagebox.showinfo("تم النسخ", "تم نسخ النتيجة إلى الحافظة.")

    def _move_output_to_input(self):
        output = self.output_text.get("1.0", tk.END).rstrip("\n")
        if not output:
            messagebox.showinfo("معلومة", "لا توجد نتيجة لنقلها.")
            return
        self.input_text.delete("1.0", tk.END)
        self.input_text.insert("1.0", output)

    def _clear_all(self):
        self.input_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)
        self.text_key_entry.delete(0, tk.END)
        self.affine_a_entry.delete(0, tk.END)
        self.affine_b_entry.delete(0, tk.END)


if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoApp(root)
    root.mainloop()