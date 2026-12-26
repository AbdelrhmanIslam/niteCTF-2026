# One Bit Away

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of bounded modular lifts and lattice recovery](./one-bit-away.svg)

*Original illustration based on [Regev's LLL lecture notes](https://cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lll.pdf); not a reproduced figure.*

| | |
|---|---|
| Event | niteCTF |
| Category | Cryptography |
| Points | 50 |
| Flag | `nite{l3nstr4_l0v4sz_4nd_schn0rr_w4lk3d_s0_g6k_c0uld_run}` |

The service generates a 90-bit modulus `n`, a random LCG multiplier `a`, and increment `b`, then publishes:

\[
s_i=(a s_{i-1}+b)\bmod n,\qquad h_i=2^{s_i}\bmod p,
\]

for \(i=1,\ldots,91\). The 2048-bit prime `p` is fixed. It also gives `n`, `a`, `b`, and the 91 values `h_i`, and asks for the original 90-bit prime `s0` within 60 seconds.

Direct discrete logs are infeasible at this scale. Instead, the attack recovers exact integer equations from short vectors in a modular lattice.

```mermaid
flowchart LR
    A["LCG: n, a, b"] --> B["Express s_i as a^i*s0+c_i mod n"]
    B --> C["Kernel lattice: sum e_i*a^i = 0 mod n"]
    C --> D["LLL reduction"]
    D --> E["Short integer relations"]
    E --> F["Bounded integer lift k_j"]
    F --> G["Recover exact s_1..s_d"]
    G --> H["Invert s_1=(a*s0+b) mod n"]
    H --> I["Test 90-bit prime candidates"]
```

## 1. Modular relation lattice

Each state has an affine expression in `s0`:

\[
s_i\equiv a^i s_0+c_i\pmod n,
\]

where \(c_1=b\) and

\[
c_i=(a c_{i-1}+b)\bmod n.
\]

Choose \(d\) states, for example 14, and consider

\[
L=\left\{e\in\mathbb Z^d:\sum_{i=1}^{d}e_i a^i\equiv0\pmod n\right\}.
\]

This is the lattice of integer coefficient vectors that cancel the unknown `s0` term modulo `n`. A full-rank basis is:

- row 0: \((n,0,\ldots,0)\);
- row \(i\) for \(1\le i<d\): a row with \(-a^{i+1}a^{-1}\bmod n\) in the first position and 1 in position \(i\).

LLL reduction produces a new invertible \(d\times d\) integer basis \(B\). For each row \(b\),

\[
\sum_{i=1}^{d}b_i a^i\equiv0\pmod n.
\]

Consequently,

\[
\sum b_i s_i
\equiv\sum b_i c_i
\equiv C\bmod n.
\]

The usual lattice dimension and determinant calculations explain why short relations exist, but the next step is what converts a congruence into an exact equation.

## 2. The bounded integer lift

The congruence alone gives

\[
\sum b_i s_i=C+kn
\]

for some unknown integer \(k\). This is the bounded integer lift used in the attack.

Since \(0\le s_i<n\),

\[
\left|\sum b_i s_i-C\right|
<n\left(\sum|b_i|+1\right).
\]

More tightly, the actual bound is based on the row's absolute coefficient sum:

\[
|k|\le K_b=\sum_{i=1}^{d}|b_i|+1.
\]

This is much smaller than the size of `n` because LLL returns short coefficient vectors.

The published discrete-log values can test each possible \(k\):

\[
\left(\prod h_i^{b_i}\right)2^{-C}
\equiv 2^{\sum b_is_i-C}
\equiv2^{kn}\pmod p.
\]

Precompute

\[
2^{kn}\bmod p
\]

for \(-K\le k\le K\), where \(K=\max_j\sum_i|b_{j,i}|+5\). A lookup then identifies the exact lift `k` for each LLL row.

## 3. Solve exactly for the states

After all row lifts are known, the solver has

\[
Bs=\vec C+\vec k n.
\]

This is a full-rank system over the integers. Exact rational Gaussian elimination returns \(s_1,\ldots,s_d\).

From the first state,

\[
s_1=(as_0+b)\bmod n,
\]

so

\[
s_0\equiv(s_1-b)a^{-1}\pmod n.
\]

Both the first state and root modulo `n` are known. Since `n` and `s0` are 90-bit primes, check

\[
s_0,\qquad s_0+n,
\]

for 90-bit length and primality. At most one candidate should satisfy both conditions.

## 4. Why only 14 states are used

The service provides 91 states, but a \(91\times91\) float or Decimal LLL reduction is slower than necessary. Fourteen states preserve enough independent equations while keeping the Python LLL reduction practical inside the 60-second service timeout.

The original solver uses \(d=14\) and a high-precision Decimal Gram-Schmidt implementation. Standard binary floating-point is insufficient for the initial 90-bit lattice basis and can produce an invalid reduction.

## Local reproduction

The handout is the original challenge source. Run it behind a service that exposes `chall.py` on TCP, then run the solver from the challenge directory:

```bash
python -u solve.py
```

The solver's SSL/interactive behavior depends on the local or remote service address. The core input format is:

```text
n = ...
a = ...
b = ...
p = ...
hs = [<91 modular exponent values>]
s0 = <decimal prime>
```

No absolute host paths or credentials are required. The local source is available in the challenge handout archive.

## Pitfalls

- Do not compute discrete logs for individual states.
- Do not discard the modulo-\(n\) additive constants \(c_i\).
- Do not treat the lookup coset result as a state bit or as \(\operatorname{mod}n\) data; identify and retain the exact integer lift \(k\).
- Use exact rational elimination after identifying all \(k_j\).
- Verify the final candidate against the complete LCG recurrence and the original value of `n`.
- Both possible lifts from \(s_0\bmod n\) must be filtered by bit length and primality.

```mermaid
flowchart TD
    A["Publish h_i=2^s_i mod p"] --> B["LLL short relation b"]
    B --> C["C=sum b_i*c_i mod n"]
    C --> D["Compute V=(prod h_i^b_i)*2^-C"]
    D --> E["Match V=2^(kn)"]
    E --> F["Bound k and lift exactly"]
    F --> G["Solve Bs=C+kn"]
```

## References

- Regev, [*LLL and applications* lecture notes](https://cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lll.pdf).

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
