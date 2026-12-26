# ANT Farm

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of the Dual EC state and truncation path](./ant-farm.svg)

*Original illustration based on the [Dual EC backdoor analysis](https://rump2007.cr.yp.to/15-shumow.pdf) and [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final); not a reproduced figure.*

| | |
|---|---|
| Event | niteCTF |
| Category | Cryptography |
| Points | 50 |
| Flag | `nite{y0ur_rn6_b3l0n65_70_7h3m}` |

This challenge combines two independent cryptographic leaks:

1. a supersingular pairing-based exchange recovers the first flag fragment; and
2. a P-256 ECDSA nonce construction recovers the private key for the second fragment.

Both depend on the same truncated Dual EC-style P-256 state generator. The pairing and signature phases must be kept separate: the pairing part uses the supersingular curve and does not reveal P-256 private material, while the signature part uses P-256 and the final ECDSA linear equations.

## Protocol

`server.py` exposes an interactive menu. A splice returns P-256 points `P` and `Q`, then:

- menu 2 exposes three 16-bit-truncated P-256 outputs;
- menu 3 returns the supersingular pairing values `G`, `B`, and AES-CTR ciphertext `ct1`;
- menu 4 signs messages and returns P-256 ECDSA `(r, s)` pairs.

The pairing and signing state is initialized together by `new_tap()`, but menu 3 and menu 4 recover different secrets.

```mermaid
flowchart LR
    A["Random P-256 state s"] --> B["Dual EC step(s, P, Q)"]
    B --> C["3 leaked high 240 bits"]
    C --> D["Recover s2"]
    D --> E["Derive o4: supersingular a"]
    D --> F["Derive o5: ephemeral keph"]
    D --> G["Derive oc1, oc2: ECDSA nonce CK"]
    E --> H["Pairing shared secret"]
    F --> H
    H --> I["AES-CTR decrypt f1"]
    G --> J["Two ECDSA equations"]
    J --> K["Recover d2"]
    K --> L["Encode f2"]
```

The P-256 generator is

\[
T=\operatorname{state}P,\qquad s_{\text{next}}=x(T),\qquad R=s_{\text{next}}Q,\qquad o=x(R).
\]

Here `x(X)` means the affine x-coordinate of point `X`. The implementation exports `o >> 16`, retaining only the most significant 240 bits.

## 1. Recover the P-256 Dual EC backdoor

`gen_line()` supplies P-256 points `P` and `Q`. The challenge fixes the backdoor relation to a scalar smaller than \(2^{40}\). Baby-Step Giant-Step is therefore used to test

\[
P=eQ
\]

and, if necessary,

\[
Q=dP,\qquad e=d^{-1}\pmod n_{256}.
\]

The P-256 solver in `solve_pure.py` uses Jacobian coordinates and batched inversions. It does not depend on SageMath.

## 2. Recover a P-256 state from 16 missing bits

Let the first exposed value be `leaked[0] = o1 >> 16`, where

\[
o_1=x(s_1Q).
\]

The omitted bits are the low 16 bits of `o1`, so enumerate

\[
x=(\text{leaked}[0]\ll16)\mathbin{|}\ell,\qquad 0\leq\ell<2^{16}.
\]

For each `x`, test whether it satisfies the P-256 curve equation. A valid x can yield two y-coordinates, \(y\) and \(p-y\).

For a candidate point \(R_1=(x,\pm y)\), use the backdoor relation:

\[
eR_1=e(s_1Q)=s_1(eQ)=s_1P.
\]

Thus its x-coordinate is the next P-256 state `s2`. The candidate is verified against both remaining exposed values:

\[
(x(s_2Q)\gg16)=\text{leaked}[1],
\]

\[
(x(x(s_2P)Q)\gg16)=\text{leaked}[2].
\]

Once `s2` is known, the server's future PRNG outputs are reproducible. In particular:

- `o4` derives `_a`;
- `o5` derives `keph`;
- `oc1` and `oc2` derive the two ECDSA nonce known-high portions.

## 3. Reconstruct the supersingular pairing secret

The supersingular curve in `exchange.py` is

\[
E:y^2=x^3+ax
\]

over \(\mathbb F_{p^2}\), where `p = FP` and \(\mathbb F_{p^2}\) is represented with \(i^2=-1\). `ORD` is the curve's relevant order and `COF = 4`.

`o4` is hashed as

\[
a=\operatorname{int}(\operatorname{SHA256}(o_4))\bmod FP,
\]

with 1 substituted if the residue is zero. `o5` similarly produces `keph` modulo `ORD`.

The server creates a generator `G`, Bob's public point \(B=d_BG\), and shared pairing value

\[
u=e(G,\operatorname{warp}(G)),\qquad
\operatorname{shared}=u^{d_B\cdot keph}.
\]

The pairing menu supplies `G`, `B`, and `ct1`. By bilinearity,

\[
e(B,\operatorname{warp}(G))^{keph}
=e(d_BG,\operatorname{warp}(G))^{keph}
=e(G,\operatorname{warp}(G))^{d_Bkeph}.
\]

The pure-Python implementation evaluates a reduced Tate pairing by Miller's algorithm. It also verifies the recovered generator against the supplied `G`; the y-coordinate may differ in sign depending on the square-root convention.

Both \(\mathbb F_p\) components of the shared pairing value are serialized in fixed width and concatenated. The AES key is

\[
K=\operatorname{SHA256}(\operatorname{pack}(\text{shared}))[:16].
\]

The service supplies an eight-byte zero nonce to AES-CTR. The resulting initial counter block is 16 zero bytes (the nonce followed by the initial counter). Decrypting `ct1` with that same counter convention yields `f1`.

## 4. Recover `f2` from two P-256 signatures

This is the signature phase, distinct from the supersingular pairing phase.

For Bob's private key \(d_2=\operatorname{int}(f_2,\text{big})\), the service chooses the nonce

\[
k_i=((d_2\gg100)\ll136+\operatorname{ck}_i)\bmod n_{256}.
\]

The split is

\[
d_2=x2^{100}+y,\qquad 0\leq y<2^{100},
\]

where \(x=d_2\gg100\). The known nonce portion is

\[
\operatorname{ck}_i=\operatorname{oc}_i\gg120.
\]

For an ECDSA signature \((r_i,s_i)\), with \(h_i=\operatorname{SHA256}(m_i)\bmod n_{256}\),

\[
s_ik_i=h_i+d_2r_i\pmod n.
\]

Substitution gives

\[
(s_i2^{136}-r_i2^{100})x-r_iy
\equiv h_i-s_i\operatorname{ck}_i\pmod n.
\]

The two alpha/bravo signatures provide two equations in the two unknown integer pieces \(x,y\). Solve the \(2\times2\) linear system modulo \(n_{256}\), then reconstruct

\[
d_2=(x\ll100)+y.
\]

Convert `d2` to bytes with big-endian minimal-width encoding. Concatenating `f1 + f2` gives the flag.

## Running the supplied solver

The supplied implementation requires a network connection and `cryptography`:

```bash
python solve_pure.py
```

The optional host and port arguments are:

```bash
python solve_pure.py <host> <port>
```

It performs the following phases:

1. connects over TLS and records P, Q, three truncations, G, B, ct1, and two signatures;
2. uses P-256 BSGS to recover the backdoor scalar;
3. brute-forces the 16 omitted P-256 x-coordinate bits and verifies with the later leak;
4. reconstructs `o4`, `o5`, `oc1`, and `oc2`;
5. evaluates the pairing and decrypts `f1`;
6. solves the ECDSA equations and encodes `f2`.

The challenge source is the authority for all constants and protocol details; reproduced values in a transcript may differ when the service issues new randomness.

## References

- Shumow and Ferguson, [*On the Possibility of a Back Door in the NIST SP800-90 Dual EC PRNG*](https://rump2007.cr.yp.to/15-shumow.pdf).
- Boneh and Franklin, [*Identity-Based Encryption from the Weil Pairing*](https://courses.csail.mit.edu/6.897/spring04/BonehFranklin-IdentityBasedEncryptionFromTheWeilPairing.pdf), for background on bilinear pairings.
- NIST, [SP 800-186: Elliptic Curve Domain Parameters](https://csrc.nist.gov/pubs/sp/800/186/final), including P-256 domain parameters.

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
