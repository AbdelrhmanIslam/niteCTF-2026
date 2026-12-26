# Crypto

[← Main index](../README.md)

![Animated category carousel](../assets/category-transitions.gif)

This folder groups six solved writeups covering cryptographic protocol weaknesses, hidden-number problems, lattice reduction, side-channel analysis, and a low-level exploitation challenge.

## Challenge table

| Challenge | Techniques | Summary | Writeup |
| --- | --- | --- | --- |
| **ANT Farm** | Dual EC, P-256, pairings, ECDSA | Recover generator state from truncated curve outputs, use the hidden point relation, then reconstruct both flag fragments. | [ANT Farm](ANT%20Farm.md) |
| **One Bit Away** | LCG, modular arithmetic, LLL/CVP | Turn exponentiated truncated outputs into bounded unknowns, recover the hidden lifts with a lattice, and solve for the seed exactly. | [One Bit Away](One%20Bit%20Away.md) |
| **Twice Enclosed** | GHASH, GF(2^128), chosen-message forgery | Recover information about the first hash key from tag nibbles, isolate a mask with the empty message, and solve the second layer using a collision. | [Twice Enclosed](Twice%20Enclosed.md) |
| **Monolith** | LCG, hidden-number problem, lattice search | Convert 44 observed nibbles into bounded constraints, recover a candidate seed, and validate by regenerating the decompressed world payload. | [Monolith](Monolith.md) |
| **Reindeer** | Cortex-M0, power traces, regression | Use the byte product and a trace sample to recover the seven usable key masks as an unordered set. | [Reindeer](Reindeer.md) |
| **Field Note** | GF(2^128) LFSR, glibc, largebin, printf callbacks | Recover the gate state, leak libc, corrupt largebin metadata, and redirect a custom printf conversion handler. | [Field Note](Field%20Note.md) |

## Suggested reading path

Start with **ANT Farm** or **Twice Enclosed** for protocol and finite-field reasoning. **One Bit Away** and **Monolith** focus on lattice-based recovery. **Reindeer** is a side-channel analysis; **Field Note** follows a cryptographic gate into a heap exploitation chain.

Each guide includes its own original SVG and source references. The `Field Note` challenge is filed here to keep the collection within its requested Crypto, Web, and Web3 categories.

## Connect with Me

[LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) · [YouTube](https://www.youtube.com/@3brhman_Islam) · [GitHub](https://github.com/AbdelrhmanIslam) · [Medium](https://medium.com/@abdelrhman.islam)
