"""Secret sharing over the prime field Z_p: additive (n-out-of-n) and Shamir (t-out-of-n)."""

import secrets
from itertools import combinations

P = 2**61 - 1  # a Mersenne prime; every share and every sum is taken mod P


# --------------------------------------------------------------------------- additive

def additive_split(secret: int, n: int, p: int = P) -> list[int]:
    """n shares that sum to `secret` mod p. The first n-1 are uniformly random."""
    shares = [secrets.randbelow(p) for _ in range(n - 1)]
    shares.append((secret - sum(shares)) % p)
    return shares


def additive_reconstruct(shares, p: int = P) -> int:
    return sum(shares) % p


# --------------------------------------------------------------------------- Shamir

def shamir_split(secret: int, t: int, n: int, p: int = P) -> list[tuple[int, int]]:
    """Points (x, f(x)) for x = 1..n of a random polynomial f of degree t-1 with f(0) = secret."""
    coeffs = [secret % p] + [secrets.randbelow(p) for _ in range(t - 1)]

    def f(x):
        y = 0
        for c in reversed(coeffs):  # Horner's rule
            y = (y * x + c) % p
        return y

    return [(x, f(x)) for x in range(1, n + 1)]


def shamir_reconstruct(shares, p: int = P) -> int:
    """Lagrange interpolation at x = 0.

    With at least t shares this gives the secret. With fewer shares it still returns a
    number, but a wrong one: fewer than t points do not fix a polynomial of degree t-1.
    """
    secret = 0
    for xi, yi in shares:
        num = den = 1
        for xj, _ in shares:
            if xj != xi:
                num = num * -xj % p
                den = den * (xi - xj) % p
        secret = (secret + yi * num * pow(den, -1, p)) % p
    return secret


def shamir_consistent(shares, t: int, p: int = P) -> bool:
    """True if every group of t shares gives the same secret, i.e. all points lie on one
    polynomial of degree t-1. Needs more than t shares to catch anything."""
    return len({shamir_reconstruct(group, p) for group in combinations(shares, t)}) == 1
