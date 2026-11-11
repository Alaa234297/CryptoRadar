import math

def continued_fractions(n, d):
    e, q = [], n // d
    while d != 0:
        e.append(q)
        n, d = d, n - q * d
        if d != 0: q = n // d
    return e

def convergents(e):
    n0, n1, d0, d1 = 1, e[0], 0, 1
    yield (n0, d0)
    yield (n1, d1)
    for i in range(2, len(e)):
        n2 = e[i] * n1 + n0
        d2 = e[i] * d1 + d0
        yield (n2, d2)
        n0, n1, d0, d1 = n1, n2, d1, d2

def wiener_attack(e, N):
    cf = continued_fractions(e, N)
    for k, d in convergents(cf):
        if k == 0 or d == 0: continue
        phi = (e * d - 1) // k
        b = N - phi + 1
        discr = b * b - 4 * N
        if discr >= 0:
            root = math.isqrt(discr)
            if root * root == discr and (b + root) % 2 == 0:
                return d
    return None

if __name__ == "__main__":
    N, e = 160523347, 60728973
    d_found = wiener_attack(e, N)
    print(f"[M2] Wiener Attack -> d = {d_found}")
