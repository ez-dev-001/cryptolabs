"""
Лабораторна робота: Реалізація хеш-функції N-Hash.

N-Hash — криптографічна хеш-функція, розроблена у 1990 році в NTT
(Miyaguchi, Ohta, Iwata). Розмір блоку та значення хешу — 128 біт.
В основі — ітеративна схема Девіса–Меєра з функцією рандомізації g,
побудованою з FEAL-подібних операцій (S-функції, циклічні зсуви).

Загальна схема:
    H_0 — фіксоване початкове значення (IV).
    Для кожного 128-бітного блоку повідомлення M_i:
        H_i = g(M_i, H_{i-1})  XOR  M_i  XOR  H_{i-1}
    Результат — H_n.

Реалізація навчальна.
"""

ROUNDS = 8
BLOCK_SIZE = 16

# Фіксований вектор ініціалізації.
H0 = bytes.fromhex("5252525252525252a5a5a5a5a5a5a5a5")


def rol2(x: int) -> int:
    """Циклічний зсув 8-бітного значення вліво на 2 біти."""
    x &= 0xFF
    return ((x << 2) | (x >> 6)) & 0xFF


def S(x: int, y: int, i: int) -> int:
    """S-функція FEAL: S_i(x, y) = ROL2((x + y + i) mod 256)."""
    return rol2((x + y + i) & 0xFF)


def f(x: int, y: int) -> int:
    """Внутрішня функція f (32-біт × 32-біт -> 32-біт)."""
    x &= 0xFFFFFFFF
    y &= 0xFFFFFFFF

    x0 = (x >> 24) & 0xFF
    x1 = (x >> 16) & 0xFF
    x2 = (x >> 8) & 0xFF
    x3 = x & 0xFF

    y0 = (y >> 24) & 0xFF
    y1 = (y >> 16) & 0xFF
    y2 = (y >> 8) & 0xFF
    y3 = y & 0xFF

    t1 = (x1 ^ y0) & 0xFF
    t2 = (x2 ^ y1) & 0xFF

    u1 = S(t1 ^ t2, x0 ^ x3 ^ y2, 1)
    u2 = S(t1 ^ t2 ^ x3, y3, 0)
    u0 = S(x0, u1, 0)
    u3 = S(x3, u2, 1)

    return ((u0 << 24) | (u1 << 16) | (u2 << 8) | u3) & 0xFFFFFFFF


def g(message_block: bytes, h_prev: bytes) -> bytes:
    """
    Функція рандомізації g (8 раундів). Поглинає блок повідомлення M
    і попередній хеш H, повертає 128-бітне значення.
    """
    A = [int.from_bytes(h_prev[4 * i:4 * i + 4], "big") for i in range(4)]
    M = [int.from_bytes(message_block[4 * i:4 * i + 4], "big") for i in range(4)]

    for r in range(ROUNDS):
        k0 = M[r % 4]
        k1 = M[(r + 1) % 4]
        k2 = M[(r + 2) % 4]
        k3 = M[(r + 3) % 4]

        A[1] = (A[1] ^ f((A[0] ^ k0) & 0xFFFFFFFF, A[2])) & 0xFFFFFFFF
        A[2] = (A[2] ^ f((A[1] ^ k1) & 0xFFFFFFFF, A[3])) & 0xFFFFFFFF
        A[3] = (A[3] ^ f((A[2] ^ k2) & 0xFFFFFFFF, A[0])) & 0xFFFFFFFF
        A[0] = (A[0] ^ f((A[3] ^ k3) & 0xFFFFFFFF, A[1])) & 0xFFFFFFFF

        A = [A[1], A[2], A[3], A[0]]

    return b"".join(a.to_bytes(4, "big") for a in A)


def pad(message: bytes) -> bytes:
    """Доповнення повідомлення: 0x80, нулі, 8 байт довжини у бітах."""
    bit_len = (len(message) * 8) & ((1 << 64) - 1)
    padded = message + b"\x80"
    while (len(padded) + 8) % BLOCK_SIZE != 0:
        padded += b"\x00"
    padded += bit_len.to_bytes(8, "big")
    return padded


def nhash(message: bytes) -> bytes:
    """Обчислити N-Hash повідомлення, повернути 16 байт."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    padded = pad(message)
    H = H0
    for i in range(0, len(padded), BLOCK_SIZE):
        M = padded[i:i + BLOCK_SIZE]
        G = g(M, H)
        H = bytes(a ^ b ^ c for a, b, c in zip(G, M, H))
    return H


def nhash_hex(message) -> str:
    if isinstance(message, str):
        message = message.encode("utf-8")
    return nhash(message).hex()


if __name__ == "__main__":
    tests = [
        b"",
        b"abc",
        b"The quick brown fox jumps over the lazy dog",
        b"Cryptography lab N-Hash demo",
        "Привіт, світ!".encode("utf-8"),
        b"a" * 64,
        b"x" * 1000,
    ]

    print("=" * 78)
    print("Демонстрація роботи N-Hash (8 раундів, 128-бітний вихід)")
    print("=" * 78)
    for msg in tests:
        h = nhash_hex(msg)
        preview = msg if len(msg) <= 40 else msg[:37] + b"..."
        print("input ({:4d} B): {!r}".format(len(msg), preview))
        print("  N-Hash = " + h)
        print("-" * 78)

    a = b"Lavyna effect test"
    b = b"lavyna effect test"
    ha = bytes.fromhex(nhash_hex(a))
    hb = bytes.fromhex(nhash_hex(b))
    diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(ha, hb))
    print("Лавинний ефект: відмінних бітів {} з 128 ({:.1f}%)".format(
        diff_bits, diff_bits / 128 * 100))
