# Monolith

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of the hidden-number lattice recovery pipeline](./monolith.svg)

*Original illustration based on [Regev's LLL lecture notes](https://cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lll.pdf); not a reproduced figure.*

| | |
|---|---|
| Event | niteCTF |
| Category | Cryptography / reverse engineering |
| Points | 500 |
| Flag | `nite{2ba87cda024ebde7d61c00e402f00280}` |

The handout contains a stripped `worldgen` ELF and `chal.wrld`. The task is to recover the 128-bit seed that generated the world. The attack reverses an invertible feature record, extracts low nibbles of an LCG state from block positions, and solves the resulting hidden-number problem with LLL and bounded enumeration.

## 1. Container versus payload

`chal.wrld` has this container format:

```text
u32 little-endian decompressed length
zlib compressed byte stream
```

For this challenge the decompressed payload is 909592 bytes:

| Offset | Size | Region |
|---|---:|---|
| `0x00000` | 262144 | 512×512 heightmap, one byte per column |
| `0x40000` | 262144 | 512×512 biome map, one byte per column |
| `0x80000` | 4 | block count |
| `0x80004` | 5×count | packed `(u32 key, u8 type)` block records |

A block key is decoded as:

\[
\text{column}=\left\lfloor k/96\right\rfloor,\qquad y=k\bmod96,
\]
\[
x=\text{column}\bmod512,\qquad z=\left\lfloor\text{column}/512\right\rfloor.
\]

The block payload is therefore a three-dimensional coordinate `(x, y, z, type)`, with y in 0 through 95.

The compressed stream and decompressed payload are two different objects:

- the decompressed payload is the world data and can be compared byte for byte;
- the outer zlib stream is implementation-dependent and can differ across zlib builds even when the payload is identical;
- a regenerated file's MD5 is not a valid payload oracle, and the observed zlib stream from `worldgen` is not required to match the challenge stream byte for byte.

This distinction is the central pitfall. The recovered seed's decompressed payload matches `chal.wrld` exactly, while the compressed container can have a different MD5.

```mermaid
flowchart LR
    A["chal.wrld"] --> B["u32 size"]
    A --> C["zlib stream"]
    C --> D["Decompressed payload"]
    D --> E["Height map"]
    D --> F["Biome map"]
    D --> G["Blocks"]
    G --> H["Feature observations"]
```

## 2. The feature record

The `.rodata` feature table contains five 40-byte records. Record 3, at `0x405778` in this build, is the only one that reduces to an invertible affine initialization:

\[
X_0=(\text{seed}\oplus\text{salt}_3)\bmod P,
\qquad \text{salt}_3=0x9b4c2e17a083d5f1.
\]

The relevant LCG constants are:

\[
P=2^{128}-159,
\]
\[
A=0x2d358dccaa6c78a59b6e5d1f3a7c4b21,
\]
\[
C=0x14057b7ef767814f5851f42d4c957f2d,
\]

\[
X_{n+1}=(AX_n+C)\bmod P.
\]

The affine LCG can be written as

\[
X_n=A^nX_0+C_n\bmod P,
\]

with

\[
C_n=C(A^n-1)(A-1)^{-1}\bmod P.
\]

Record 3 considers 81 fixed candidate positions and emits exactly 44 features. For candidate i:

\[
\text{subtype}_i=X_{i+1}\bmod16.
\]

Since this is only the least significant nibble of the state, it is a 4-bit leakage per planted feature.

## 3. Reconstruct the candidate positions

The candidate position is computed from i with a fixed Weyl sequence and low-bias finalizer:

```python
def r3pos(i):
    c = (0x72a4d63b - i * 0x61c88647) & 0xffffffff
    h = c
    h ^= h >> 16
    h = (h * 0x7feb352d) & 0xffffffff
    h ^= h >> 15
    h = (h * 0x846ca68b) & 0xffffffff
    h ^= h >> 16
    x = (i % 9) * 56 + (h & 0x1f) + 12
    z = (i // 9) * 56 + ((h >> 8) & 0x1f) + 12
    return x, z
```

The positions depend on i, not on the seed. For each candidate column, the decompressed blocks reveal whether a feature was planted.

For a planted feature, record 3 emits:

- an auxiliary block of type 16 in the central column:
  \[
  y=H+5+(q_2),\qquad q_2=\lfloor subtype/4\rfloor;
  \]
- a marker block of type 0 in a neighboring column:
  \[
  y=H+2,\qquad q_0=subtype\bmod4.
  \]

The directions are:

| q0 | displacement |
|---:|---|
| 0 | `(0, -1)` |
| 1 | `(1, 0)` |
| 2 | `(0, 1)` |
| 3 | `(-1, 0)` |

`H` is `max(heightmap[z*512+x], 42)`. An extractor first reads \(q_2\) from the type-16 block, then obtains \(q_0\) from the unique type-0 marker. If no feature is present or multiple marker directions match, it drops the candidate rather than guessing.

For `chal.wrld`, the extractor yields 44 unambiguous observations:

\[
(n_j,r_j),\qquad r_j=X_{n_j}\bmod16.
\]

The observed indices are:

```text
0, 1, 2, 3, 5, 9, 10, 11, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25,
27, 28, 29, 30, 31, 32, 35, 36, 37, 38, 40, 45, 46, 47, 48, 49, 50,
53, 54, 55, 56, 58, 59, 62, 63
```

The corresponding nibbles are in the appendix. Candidate indices and observations are extracted without running the final seed oracle.

## 4. Transform to a hidden-number problem

Write

\[
X_n=16Y_n+r_n,\qquad 0\le Y_n<Q,
\]

where

\[
Q=\lceil P/16\rceil.
\]

Pivot on the first observation \((n_0,r_0)\). For another observation \((n,r)\), let \(d=n-n_0\) and

\[
t=A^d\bmod P,\qquad C_d=C(A^d-1)(A-1)^{-1}\bmod P.
\]

The LCG relation gives

\[
16Y_n+r_n
\equiv t(16Y_{n0}+r_0)+C_d\pmod P.
\]

With \(\gamma_d=(tr_0+C_d-r)16^{-1}\pmod P\),

\[
Y_n\equiv tY_{n0}+\gamma_d\pmod P.
\]

Let the unknown pivot quotient be \(Y=Y_{n0}\). Each observation is a residue of the form

\[
t_jY+\gamma_j\bmod P,
\]

whose representative is guaranteed to lie in \(0\le Y_j<Q\). Equivalently,

\[
(t_jY+\gamma_j\bmod P)-Q/2\in[-Q/2,Q/2).
\]

This is a least-significant-bits hidden-number problem.

## 5. Kannan embedding lattice

For L observations after the pivot, define

\[
B_0=[t_1,\ldots,t_L,1],
\]

and for \(j=1,\ldots,L\),

\[
B_j=(0,\ldots,P,\ldots,0)
\]

with P in coordinate \(j-1\). The embedding matrix is

\[
E=
\begin{bmatrix}
B & 0\\
\tau & M
\end{bmatrix},
\qquad
\tau_j=Q/2-\gamma_j,
\]

with final `tau[L] = Q/2` and embedding multiplier `M = Q`.

For the correct multiples of P, the first L coordinates are \(Y_j-Q/2\), and the final coordinate is \(Y-Q/2\). The resulting vector has Euclidean norm bounded by

\[
\sqrt{44(Q/2)^2+Q^2}
=\sqrt{12}\,Q
\approx3.464Q.
\]

LLL the embedding matrix with `python-flint`, then enumerate coefficient vectors in Fincke-Pohst style with a radius near the proven bound. For a candidate:

\[
X_{n0}=(16Y+r_0)\bmod P,
\]
\[
X_0=(X_{n0}-C_{n0})A^{-n0}\bmod P,
\]

and the seed is

\[
\text{seed}=X_0\oplus\text{salt}_3.
\]

Only a candidate satisfying all 44 nibbles is accepted. The supplied lattice solver has also been tested against synthetic and generated worlds.

```mermaid
flowchart LR
    A["44 (index,nibble) observations"] --> B["Pivot and gamma equations"]
    B --> C["Kannan embedding lattice"]
    C --> D["Exact LLL"]
    D --> E["Bounded Fincke-Pohst enumeration"]
    E --> F["Candidate X0"]
    F --> G["Check all 44 nibbles"]
    G --> H["seed=X0 xor salt3"]
```

## 6. Result

The lattice candidate is:

\[
X_0=0x2ba87cda024ebde74d502ef3a273d771,
\]

\[
\text{seed}=X_0\oplus0x9b4c2e17a083d5f1
=0x2ba87cda024ebde7d61c00e402f00280.
\]

Generating the world with this seed and decompressing the payload gives the same 909592 bytes as `chal.wrld`. Re-extracting the generated world returns the same 44 observations.

The final flag is:

```text
nite{2ba87cda024ebde7d61c00e402f00280}
```

## 7. Reproduction

On a system able to run the supplied ELF, a local flow is:

```bash
# Parse and decompress the challenge container
python -c "import zlib; d=open('chal.wrld','rb').read(); print(len(zlib.decompress(d[4:])))"

# Extract observations
python extract.py

# Construct and enumerate the lattice
python bkz_enum.py

# Compare a regenerated payload and re-extract observations
python verify_seed.py
```

The Lattice implementation in this handout uses:

- Python 3.11;
- `python-flint` for exact LLL;
- `numpy` for local numerical support;
- an ELF runner where `worldgen` is available.

The enumeration scripts are bounded, and the exhaustive run at 3.51Q is intended to confirm that no additional preimage falls within the proven bound. Timings can differ significantly by CPU and Python build.

## 8. Compressed-stream vs. payload verification

The generated world and `chal.wrld` can differ in the outer zlib bytes without differing in data. In the original handout evidence:

- both decompressed payloads were 909592 bytes;
- both decompressed payload MD5 values matched;
- the 44 extracted observations matched;
- the compressed containers were different, consistent with zlib/build-dependent deflate output.

Therefore, the correct verification order is:

1. regenerate the candidate seed;
2. decompress both containers;
3. compare payload bytes;
4. re-extract all feature observations;
5. verify that every nibble matches.

Do not report failure solely because the file or compressed-stream MD5 differs.

## 9. Observation appendix

The 44 `(index, subtype)` pairs in hexadecimal subtype form:

```text
0:9  1:a  2:4  3:a  5:d  9:d 10:a 11:8 12:5 13:4 14:5
18:a 19:d 20:3 21:4 22:7 23:a 24:3 25:0 27:8 28:d 29:b
30:6 31:3 32:a 35:e 36:f 37:f 38:b 40:5 45:6 46:8 47:4
48:6 49:e 50:0 53:f 54:6 55:c 56:0 58:8 59:3 62:f 63:4
```

## References

- Regev, [*LLL and applications* lecture notes](https://cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lll.pdf), for background on lattice reduction.

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
