# Reindeer: Recovering Cortex-M0 Keys from Power Traces

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of the power-trace mask recovery process](./reindeer.svg)

*Original illustration based on Kocher, Jaffe, and Jun's [Differential Power Analysis](https://www.paulkocher.com/doc/DifferentialPowerAnalysis.pdf); not a reproduced figure.*

## 1. Overview

**Reindeer** is a firmware side-channel challenge.  The target is Cortex-M0
assembly that performs

```text
mixed = (payload * selected_key) mod 256
```

and copies bytes from a flash table into a record buffer.  A trace capture
contains 6000 executions, and the solver recovers the seven usable key bytes
from one register-write leakage point.

The result is:

```text
recovered masks : 0d 3d 53 85 a7 b5 e9
fit R²           : 0.6876
flag             : nite{0d3d5385a7b5e9}
```

`0d3d5385a7b5e9` is a canonical, order-independent representation.  The
capture recovers the set of seven masks, not their original array positions.

## 2. Trace data

The capture data is unencrypted and has the following shape:

```python
traces = tr["traces"]  # (6000, 140), float32
payload = tr["p"]      # (6000,), uint8
```

Each stored sample is an integer divided by 256.  The solver restores the
integer grid with:

```python
Y = np.round(tr["traces"].astype(np.float64) * 256)
```

```mermaid
flowchart LR
    P["1-byte payload p"] --> RNG["PRNG selects channel"]
    RNG --> K["selected key mask"]
    P --> MUL["mixed = p*K mod 256"]
    K --> MUL
    MUL --> ASM["ARM load_record prologue"]
    ASM --> CAP["trace sample 6"]
    CAP --> AVG["average traces by p"]
    AVG --> FIT["project nuisance bits and search 7 masks"]
    FIT --> FLAG["sorted mask set / flag"]
```

## 3. Firmware behavior

### 3.1 Session and payload commands

The firmware provides Simpleserial commands:

- `s`, with eight bytes, initializes `rng_state` and shuffles `order`.
- `p`, with one byte, requires an initialized session and valid flash table.

Before handling commands, `main()` initializes a 16-byte table in flash.

### 3.2 Mask selection

In `load_profile`, the firmware generates one PRNG word `r` and derives:

```c
uint32_t r = rand32();
uint8_t channel = 1 + r % 7;
uint8_t mask = keys[channel];

if (r >> 31) {
    // Select the spare table and another key.
    mask = keys[1 + (channel + 2) % 7];
}
```

The PRNG update is an xorshift64-style recurrence:

```c
x ^= x << 13;
x ^= x >> 7;
x ^= x << 17;
```

The high bit selects the alternate table and remaps the channel.  The remap
is a permutation of the seven masks, so each of `keys[1]` through `keys[7]`
is selected with probability 1/7 on average.  `keys[0]` is never selected,
is never observed by the multiplication, and is not recoverable.

The notable value passed to the assembly is:

```c
.mixed = payload[0] * mask
```

This is a byte-width operation, modulo 256.

### 3.3 Assembly timing

`check_record.S` saves and disables interrupts, loads the source table,
random permutation, destination, and layout pointers, and then raises a GPIO
trigger.  The relevant prologue is:

```asm
str  r2, [r7]             ; GPIO trigger
mov  r2, r0               ; r2 = payload
nop
nop
mov  r3, r1               ; r3 = mixed = p * key mod 256
```

The function then copies eight bytes:

```asm
movs r0, #0
1:
ldrb r1, [r4, r0]         ; order[i]
ldrb r2, [r3, r1]         ; layout[channel][order[i]]
ldrb r2, [r6, r2]         ; table byte
strb r2, [r5, r1]         ; record[order[i]]
adds r0, #1
cmp  r0, #8
bne  1b
```

The trace pipeline places the payload register write near sample 4 and the
mixed-byte register write near sample 6.  Sample 6 is the usable key leakage
point for this analysis.

## 4. Leakage model

For a capture with payload `p` and selected mask `K`,

```text
m = (p * K) mod 256
```

The capture profile is modeled as:

```text
g[p] =
    a
    + sum_b c[b] bit_b(p)
    + sum_b D[b] mean_K bit_b(p * K mod 256)
    + noise
```

where the mean is over the seven masks.  The `c[b]` terms are nuisance terms
for payload leakage.  The `D[b]` terms describe the eight product-byte bits
with independent power weights.

Independent bit weights are important.  A dynamic register write is not
guaranteed to have one coefficient for every bit, and the traces do not support
a scalar Hamming-weight model.  A model fitting a scalar Hamming weight reached
only about 0.47–0.49 R² in the initial analysis, whereas the free-eight-bit
model reaches 0.6876.

The data is first averaged by payload:

```python
sums = np.zeros((256, Y.shape[1]))
np.add.at(sums, payload, Y)
mu = sums / np.bincount(payload, minlength=256)
g = mu[:, 6]
```

There are approximately 23.4 traces per payload.  Averaging removes substantial
measurement noise but preserves the uniform mixture of seven masks.

## 5. Recovery algorithm

### 5.1 Feature tensor

For each candidate mask `K` from 1 through 255 and each payload byte `p`,
the solver constructs the eight bits of the product:

```python
u = np.arange(256)
prod = (u[:, None, None] * np.arange(1, 256)[None, :, None]) & 0xff
BITS = ((prod >> np.arange(8)[None, None, :]) & 1)
# BITS.shape == (256, 255, 8)
```

The candidate feature block for mask `K` is `BITS[:, K-1, :]`.

Zero is excluded because `p*0` is constant.  Although many odd masks are
bijections over payload bytes, oddness is not assumed by the search.

### 5.2 Remove payload nuisance terms

The intercept and the eight payload-bit columns form a 9-column nuisance basis:

```python
bits_p = np.stack([(u >> b) & 1 for b in range(8)], axis=1)
B = np.c_[np.ones(256), bits_p]
Q, _ = np.linalg.qr(B)
```

The profile and every candidate block are projected off this basis:

```text
r  = g - Q(Qᵀg)
HP = BITS - Q(QᵀBITS)
```

This prevents the search from selecting masks that merely explain payload
leakage already visible in the capture.

### 5.3 Set score

For a candidate set `S` of seven masks:

```text
Z = mean(HP[p, j, b] for j in S)
a = Zᵀr
G = ZᵀZ
score(S) = aᵀ(G + 10^-9 I)^-1a
```

This is the extra variance explained by the eight product-bit columns after
payload nuisance projection.  Maximizing the score is equivalent to maximizing
R² for the full 17-column model.

### 5.4 Coordinate ascent

The solver fixes six masks and tests every possible seventh mask.  For a fixed
set of six masks with sum `O`,

```text
Z[k] = (O + HP[:, k, :]) / 7
```

The 255 resulting 8×8 regressions are vectorized across NumPy's candidate axis.
The best candidate replaces the current slot, and all seven slots are swept
until no improvement remains or 30 sweeps have occurred.

An exhaustive search of
`C(255,7)` subsets is unnecessary.  Sixty random restarts provide independent
starts for this local coordinate search.

```mermaid
flowchart TD
    A["Random 7-mask set"] --> B["For slot 1..7, replace it by the best of 255 candidates"]
    B --> C{"No improving candidate?"}
    C -->|no| B
    C -->|yes| D["Record sorted 7-mask set and score"]
    D --> E["Repeat 60 restarts"]
    E --> F["Keep highest score"]
    F --> G["Full least-squares R² and flag"]
```

## 6. Validation

### 6.1 Fit quality

For the recovered set:

```text
R²                    0.6876
residual standard deviation  0.4072
estimated mean noise  0.3905
noise ceiling         approximately 0.713
```

The residual is close to the estimated noise floor.  The unmodelled deterministic
structure is small.

### 6.2 Random-set comparison

A random-set F-test with 400 random sets gave:

```text
recovered set: F = 49.56
random-set null: mean 10.11, maximum 17.45
```

The recovered set is far outside the random-set distribution.

### 6.3 Cross-validation and bootstrap

Ten-fold cross-validation of the 256 payload profiles gives:

```text
mean training R²  0.721
mean holdout R²   0.584
random holdout R² 0.217 ± 0.018
```

A 75%-payload-index bootstrap was repeated six times; all six runs reproduced
the identical sorted set.  The result is not dependent on a small fraction of
payload values.

### 6.4 Cross-sample check

The recovered set produces strong key-specific evidence at sample 6 and much
less at other samples.  The six-to-seven set score and full-model R² are
consistent with sample 6 being the direct `r3 = mixed` write.  The payload
itself strongly explains sample 4, while sample 6 carries the product signal.

## 7. Identifiability and assumptions

### 7.1 Key order is unobservable

The set-average model is:

```text
(1/7) sum(j=1..7) f(p * K[j])
```

It is invariant under every permutation of the seven masks.  The trace capture
therefore supports the multiset but not array indices.  This is why the solver
sorts the result before constructing the flag.

### 7.2 Keys 0 and 1

For `K=0`, the product is constant and absorbed by the intercept.  For `K=1`,
the product bits equal the payload bits and lie in the nuisance span.  Neither
value can be distinguished as a separate sample-6 feature.  The recovered
seven-key set already reaches the expected noise floor, so there is no residual
structure that suggests such a hidden key.

### 7.3 Alternative masks

Power-of-two shifts of the whole set are not feature-preserving; the fit falls
for shifts 1 through 7.  Global odd multiplication similarly reindexes payload
values and does not reproduce the observed profile.  Single-slot mutations of
any recovered key reduce R².

### 7.4 Assumptions

The recovery assumes:

1. sample 6 corresponds to the `mixed` register write;
2. the channel mask is independent of payload and uniform over the seven pool
   entries;
3. each bit of the product byte has a common coefficient across masks;
4. the capture file and firmware describe the same build.

The first three are supported by the firmware and by the fit; the fourth is
supported by the clean result and exact flag reconstruction.

## 8. Reproduction

Requirements:

- Python 3
- NumPy

Run:

```bash
python solve_flag.py
```

Expected output:

```text
recovered masks : 0d 3d 53 85 a7 b5 e9
fit R²           : 0.6876
flag             : nite{0d3d5385a7b5e9}
```

The current solver is a search over the observed trace statistics.  It does not
require executing the firmware or opening a target connection.

## 9. ARM and capture references

- ARM, *Cortex-M0 Devices Generic User Guide / Technical Reference Material*:
  Cortex-M0 register, exception, pipeline, and instruction timing context:
  https://developer.arm.com/documentation/dui0497
- ARM-provided Cortex-M0 TRM package referenced for this writeup:
  https://documentation-service.arm.com/static/5e8e294afd977155116a6a5b
- Kocher, Jaffe, and Jun, [*Differential Power Analysis*](https://www.paulkocher.com/doc/DifferentialPowerAnalysis.pdf), for general background on extracting information from power traces. The mask fit in this writeup is a challenge-specific regression model, not the paper's DES selection-function attack.
- GitHub, *Creating diagrams*: Mermaid is rendered natively in GitHub Markdown:
  https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams

ARM documentation is useful for interpreting the assembly, interrupt state,
and load/store sequence.  It does not determine the trace model; that model is
measured directly from `traces.npz`.

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
