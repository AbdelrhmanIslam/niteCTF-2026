# Twice Enclosed

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of the two-layer GHASH construction and forgery](./twice-enclosed.svg)

*Original illustration based on [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final); not a reproduced figure.*

| | |
|---|---|
| Event | niteCTF |
| Category | Cryptography |
| Points | 50 |
| Connection | `ncat --ssl twiceenclosed.challsa.nitectf.com 1337` |
| Flag | `nite{1s_a_r3p3at3d_n0nc3_3v3n_a_n0nc3?}` |

The service builds two GHASH tags:

\[
\operatorname{tag1}(m)=\operatorname{GHASH}(h_1,m)\oplus\operatorname{mask1},
\]
\[
\operatorname{tag2}(m,r)=\operatorname{GHASH}(h_2,m)\oplus
\operatorname{AES}_{k_2}(r).
\]

Here \(\oplus\) is XOR, `h1` and `h2` are the independently generated GHASH keys, and `mask1` is a fixed 128-bit mask. A query rejects only the fixed forbidden message and returns:

\[
\operatorname{top4}(\operatorname{tag1}(m)),\qquad
\operatorname{tag2}(m,\operatorname{tag1}(m)).
\]

The forge handler treats its submitted message only as a nonce selector:

\[
r=\operatorname{tag1}(m),
\]

then checks the claimed value against

\[
\operatorname{tag2}(\text{MESSAGE},r).
\]

## GHASH representation

GHASH operates in \(\operatorname{GF}(2^{128})\). The polynomial is

\[
x^{128}+x^7+x^2+x+1,
\]

and the challenge implementation uses GCM's shift/reduce representation with `R = 0xe1 << 120`. A 16-byte block is an integer in big-endian byte order. The multiplicative identity is \(1\ll127\), not integer 1.

For a message padded to \(k\) blocks \(M_0,\ldots,M_{k-1}\), and original bit length
\(\Lambda=8|m|\), the challenge code appends the 16-byte length block and evaluates:

\[
\operatorname{GHASH}(h,m)
=M_0h^{k+1}\oplus M_1h^k\oplus\cdots
\oplus M_{k-1}h^2\oplus\Lambda h.
\]

All multiplication is in \(\operatorname{GF}(2^{128})\).

The important facts are:

- the length block is a block containing \(\Lambda\), not the padded-length value;
- the empty message has no data blocks and returns 0;
- a 16-byte message with block \(B\) gives
  \[
  \operatorname{GHASH}(h,B)=Bh^2\oplus128h;
  \]
- multiplication and squaring are linear over \(\operatorname{GF}(2)\);
- a top-nibble truncation is a bit projection and therefore commutes with XOR.

```mermaid
flowchart LR
    A["Query m"] --> B["tag1=GHASH(h1,m) xor mask1"]
    B --> C["top 4 bits returned"]
    B --> D["full tag1 used as r"]
    D --> E["tag2=GHASH(h2,m) xor AES_k2(r)"]
    E --> F["full tag2 returned"]
    G["Forge(m, claimed)"] --> H["r=tag1(m)"]
    H --> I["accept if claimed=tag2(MESSAGE,r)"]
```

## 1. Recover h1 from four-bit observations

Query the 16-byte zero block \(Z=0^{16}\). Let its returned nibble be \(n_Z\):

\[
n_Z=\operatorname{top4}(128h_1\oplus\operatorname{mask1}) .
\]

For a random 16-byte block \(E\), the response is

\[
\operatorname{top4}(Eh_1^2\oplus128h_1\oplus\operatorname{mask1}) .
\]

XOR the two nibbles. XOR cancels the length and mask terms:

\[
n_E\oplus n_Z=\operatorname{top4}(Eh_1^2).
\]

Each of the four bits of this nibble is a GF(2) linear equation in the 128 bits of \(h_1^2\). The solver builds the matrix of multiplication by `E` and creates a row for each of the top four bit positions. With 44 random blocks, it obtains 176 equations for 128 unknown bits.

Gaussian elimination over GF(2) gives \(y=h_1^2\). The Frobenius map is invertible in characteristic 2:

\[
h_1=y^{2^{127}},
\]

because

\[
(y^{2^{127}})^2=y^{2^{128}}=y.
\]

The rank is checked. An inconsistent or underdetermined system means to rerun with fresh random blocks.

## 2. Get AES_k2(mask1) through the empty message

The empty message hashes to zero under both GHASH keys:

\[
\operatorname{GHASH}(h_1,\epsilon)
=\operatorname{GHASH}(h_2,\epsilon)=0.
\]

Therefore,

\[
\operatorname{tag1}(\epsilon)=\operatorname{mask1}.
\]

The second tag for the empty message is consequently

\[
\operatorname{tag2}(\epsilon,\operatorname{mask1})
=\operatorname{AES}_{k_2}(\operatorname{mask1}),
\]

because the GHASH term is zero. Let this observed value be \(A_2\). The service does not need to return mask1 itself.

The empty message is not the 16-byte zero block. The zero block is used for the h1 linear system; the empty message is a zero-length GHASH shortcut.

## 3. Recover h2 as a quadratic in GF(2^128)

After h1 is known, choose a one-block message

\[
B_1=128h_1^{-1}.
\]

It gives

\[
\operatorname{GHASH}(h_1,B_1)
=B_1h_1^2\oplus128h_1=0,
\]

so the nonce for that query is again exactly `mask1`.

Querying `B1` returns

\[
\operatorname{tag2}(B_1,\operatorname{mask1})
=\operatorname{GHASH}(h_2,B_1)\oplus A_2.
\]

XOR with \(A_2\), obtained from the empty-message query:

\[
R=B_1h_2^2\oplus128h_2.
\]

This is a 128-variable GF(2) linear system after normalization. Dividing by \(B_1\), then substituting \(h_2=a y\), gives

\[
y^2\oplus y=c,
\]

where \(a=128B_1^{-1}=h_1\). The map \(y\mapsto y^2\oplus y\) has kernel \(\{0,1\}\), so a consistent equation yields two roots:

\[
h_2,\qquad h_2\oplus h_1.
\]

The roots are separated by h1, not by an additional unknown factor.

### Root ambiguity

If the two candidates differ by h1, GHASH of one and the other can differ. The solver builds a second message that also forces `tag1` to be mask1, queries it once, and compares

\[
\operatorname{GHASH}(h_2,m_2)
\]

for each candidate. In the supplied solver, this is a 48-byte, three-block message. The length block is included in its construction.

For blocks \(C_0,C_1,C_2\), choose random \(C_0,C_1\) and set

\[
C_2=
\left((C_0h_1\oplus C_1)h_1\oplus384h_1^{-1}\right),
\]

where 384 is the bit length of the 48-byte message. Then
\(\operatorname{GHASH}(h_1,m_2)=0\). If the candidate comparison is inconclusive, the solver can safely try both roots through the forge oracle.

## 4. Submit the forge

Once h2 and \(A_2=\operatorname{AES}_{k_2}(\operatorname{mask1})\) are known, calculate

\[
\operatorname{claimed}
=\operatorname{GHASH}(h_2,\text{MESSAGE})
\oplus A_2.
\]

Send the empty message with this claimed value. The forge handler computes

\[
\operatorname{tag1}(\epsilon)=\operatorname{mask1},
\]

and compares the claimed value with

\[
\operatorname{GHASH}(h_2,\text{MESSAGE})
\oplus\operatorname{AES}_{k_2}(\operatorname{mask1}),
\]

which is exactly the constructed claimed value.

The fixed forbidden message is only 40 bytes. Its original bit length is 320 bits, even though it is padded to three 16-byte blocks. GHASH therefore appends 320, not 384, when calculating the target tag.

## One-session requirement

All attack quantities belong to one running server process:

- h1;
- h2;
- mask1;
- k2 and AES_k2(mask1).

The solver must keep a single TLS or process connection from h1 recovery through the forge. Reconnecting can create a fresh server state and invalidate every earlier observation. If the remote service forks a process per connection, a fresh connection is not a continuation of the same oracle.

The input parser accepts an empty hex string; the banner's suggested 32-hex-character format is not a security property. The solver intentionally uses `b""`, which is distinct from a 16-byte zero block.

## Reproduction

The supplied solver uses only Python's standard library. It can attack the live service or spawn the local challenge:

```bash
python solve.py
python solve.py --local
```

The local mode starts `python -u challenge.py`, because unbuffered stdout is required for prompt-marker parsing. It requires PyCryptodome only for the server process.

The solver returns success when the forge response contains `nite{`; on a fresh local process the flag is the local `secret.py` value. Live challenge randomness means recovered h1/h2/A2 values differ between sessions.

## Pitfalls

- Preserve the original message length in the GHASH length block.
- Do not confuse the empty message with a zero block.
- Build the h2 collision using the full length block.
- Keep all observations on one server session.
- Check GF(2) matrix consistency and rank.
- Use exact candidate disambiguation if possible, and the two-candidate forge fallback otherwise.

## References

- NIST, [SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final), for the standard GHASH representation and length-block construction.

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
