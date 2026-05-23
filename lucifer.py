"""
Лабораторна робота: Реалізація блочного шифру Lucifer.

Lucifer — блочний шифр, розроблений у IBM під керівництвом Хорста Фейстеля
(Horst Feistel) на початку 1970-х. Безпосередній попередник DES.
Реалізовано варіант Sorkin/Outerbridge:
    - блок 128 біт (16 байт);
    - ключ 128 біт (16 байт);
    - 16 раундів схеми Фейстеля;
    - дві 4×4 S-таблиці S0 та S1;
    - побайтова перестановка P.

Кожен раунд:
    1) праву половину блоку XOR-имо з підключем;
    2) кожен байт пропускаємо через S-таблицю S0 або S1 — вибір залежить
       від відповідного біта TCB (Transform Control Byte), отриманого з ключа;
    3) до результату застосовуємо побайтову перестановку P;
    4) XOR-имо з лівою половиною, потім half-swap (Feistel).

Реалізація навчальна.
"""

# 4-бітні S-таблиці.
S0 = [12, 15, 7, 10, 14, 13, 11, 0, 2, 6, 3, 1, 9, 4, 5, 8]
S1 = [7, 2, 14, 9, 3, 11, 0, 4, 12, 13, 1, 10, 6, 15, 8, 5]

# Зворотні таблиці (для контролю та теоретичного розуміння; у Feistel
# зворотні S-таблиці не використовуються, дешифрування симетричне).
S0_INV = [S0.index(i) for i in range(16)]
S1_INV = [S1.index(i) for i in range(16)]

# Побайтова перестановка (8 → 8).
P = [2, 5, 4, 0, 3, 1, 7, 6]

ROUNDS = 16
HALF = 8
BLOCK = 16


# --------------------------- Допоміжні функції ---------------------------

def _sub_byte(byte: int, use_s1_on_high: int) -> int:
    """Заміна нібблів байта через S-таблиці, керована одним бітом TCB."""
    hi = (byte >> 4) & 0xF
    lo = byte & 0xF
    if use_s1_on_high:
        new_hi, new_lo = S1[hi], S0[lo]
    else:
        new_hi, new_lo = S0[hi], S1[lo]
    return ((new_hi << 4) | new_lo) & 0xFF


def _f(right: bytes, subkey: bytes, tcb: int) -> bytes:
    """Раундова функція F(R, K) для Feistel-структури."""
    # 1) XOR з підключем
    x = bytes(a ^ b for a, b in zip(right, subkey))
    # 2) підстановка через S-таблиці
    s = bytes(_sub_byte(x[i], (tcb >> (7 - i)) & 1) for i in range(HALF))
    # 3) побайтова перестановка
    return bytes(s[P[i]] for i in range(HALF))


def _rot_left_128(buf: bytes, n: int) -> bytes:
    """Циклічний зсув 128 біт уліво на n біт."""
    k = int.from_bytes(buf, "big")
    n %= 128
    k = ((k << n) | (k >> (128 - n))) & ((1 << 128) - 1)
    return k.to_bytes(16, "big")


def _derive_subkeys(key: bytes):
    """
    Генерація 16 пар (subkey, TCB) з 128-бітного ключа.
    На кожному раунді: subkey = молодші 8 байт стану;
                       TCB = XOR старших 8 байт стану;
    після чого ключ зсувається на 56 біт уліво (як у класичному описі).
    """
    if len(key) != BLOCK:
        raise ValueError("Ключ повинен мати довжину 16 байт (128 біт).")
    state = key
    subkeys = []
    for _ in range(ROUNDS):
        subkey = state[:HALF]
        tcb = 0
        for b in state[HALF:]:
            tcb ^= b
        subkeys.append((subkey, tcb))
        state = _rot_left_128(state, 56)
    return subkeys


# ---------------------------- Блочна процедура ---------------------------

def encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    """Зашифрувати один 128-бітний блок."""
    if len(plaintext) != BLOCK:
        raise ValueError("Блок повинен мати довжину 16 байт.")
    subkeys = _derive_subkeys(key)
    L, R = plaintext[:HALF], plaintext[HALF:]
    for sk, tcb in subkeys:
        F = _f(R, sk, tcb)
        L, R = R, bytes(a ^ b for a, b in zip(L, F))
    # Завершальний «twist» для симетричного дешифрування.
    return R + L


def decrypt_block(ciphertext: bytes, key: bytes) -> bytes:
    """Розшифрувати один 128-бітний блок."""
    if len(ciphertext) != BLOCK:
        raise ValueError("Блок повинен мати довжину 16 байт.")
    subkeys = _derive_subkeys(key)
    L, R = ciphertext[:HALF], ciphertext[HALF:]
    for sk, tcb in reversed(subkeys):
        F = _f(R, sk, tcb)
        L, R = R, bytes(a ^ b for a, b in zip(L, F))
    return R + L


# --------------- Робота з повідомленнями довільної довжини ---------------

def _pad_pkcs7(data: bytes) -> bytes:
    pad_len = BLOCK - (len(data) % BLOCK)
    return data + bytes([pad_len]) * pad_len


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data or len(data) % BLOCK != 0:
        raise ValueError("Неправильна довжина зашифрованих даних.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK:
        raise ValueError("Помилка PKCS#7 padding.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Помилка PKCS#7 padding.")
    return data[:-pad_len]


def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """Шифрування у режимі ECB з PKCS#7-доповненням."""
    padded = _pad_pkcs7(plaintext)
    out = b"".join(encrypt_block(padded[i:i + BLOCK], key)
                   for i in range(0, len(padded), BLOCK))
    return out


def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """Дешифрування у режимі ECB з PKCS#7-доповненням."""
    plain = b"".join(decrypt_block(ciphertext[i:i + BLOCK], key)
                     for i in range(0, len(ciphertext), BLOCK))
    return _unpad_pkcs7(plain)


# ------------------------------ Демонстрація -----------------------------

if __name__ == "__main__":
    print("=" * 78)
    print("Демонстрація роботи Lucifer (128/128/16)")
    print("=" * 78)

    key = bytes.fromhex("0f1571c947d9e8590cb7add6af7f6798")
    block = bytes.fromhex("0123456789abcdef0123456789abcdef")

    print(f"Ключ        : {key.hex()}")
    print(f"Відкр. блок : {block.hex()}")

    cipher = encrypt_block(block, key)
    print(f"Шифроблок   : {cipher.hex()}")

    decrypted = decrypt_block(cipher, key)
    print(f"Розшифровано: {decrypted.hex()}")
    assert decrypted == block, "ПОМИЛКА: дешифрування не співпало з відкритим текстом!"
    print("OK: блок-тест пройшов.")
    print("-" * 78)

    # Тест з довшим повідомленням у режимі ECB.
    text = "Lucifer — попередник DES. Розробка IBM, Хорст Фейстель.".encode("utf-8")
    ct = encrypt_ecb(text, key)
    pt = decrypt_ecb(ct, key)
    print(f"Текст ({len(text)} B): {text.decode('utf-8')}")
    print(f"Шифр (hex)   : {ct.hex()}")
    print(f"Розшифровано : {pt.decode('utf-8')}")
    assert pt == text, "ПОМИЛКА у режимі ECB"
    print("OK: ECB-тест пройшов.")
    print("-" * 78)

    # Аналіз лавинного ефекту: змінюємо 1 біт відкритого тексту.
    block_b = bytearray(block)
    block_b[0] ^= 0x01
    cipher_b = encrypt_block(bytes(block_b), key)
    diff = sum(bin(x ^ y).count("1") for x, y in zip(cipher, cipher_b))
    print(f"Лавинний ефект (1 біт у відкр. тексті): "
          f"{diff} з 128 змінених бітів ({diff / 128 * 100:.1f}%)")

    # Те саме, але міняємо 1 біт ключа.
    key_b = bytearray(key)
    key_b[0] ^= 0x01
    cipher_c = encrypt_block(block, bytes(key_b))
    diff2 = sum(bin(x ^ y).count("1") for x, y in zip(cipher, cipher_c))
    print(f"Лавинний ефект (1 біт у ключі)        : "
          f"{diff2} з 128 змінених бітів ({diff2 / 128 * 100:.1f}%)")
