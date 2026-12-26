# Field Note

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)

![Original diagram of the LFSR gate and glibc printf-table exploit chain](./field-note.svg)

*Original illustration based on glibc's [printf registration implementation](https://codebrowser.dev/glibc/glibc/stdio-common/reg-printf.c.html) and the [`register_printf_specifier` manual](https://man7.org/linux/man-pages/man3/register_printf_specifier.3.html); not a reproduced figure.*

## 1. Scope and classification

**Field Note is a pwn challenge.** It is located in the repository's `Crypto`
folder because of the user's three-folder challenge layout, but this task is
not cryptography-only. The binary combines a small LFSR authentication gate
with heap metadata corruption, libc pointer recovery, and custom printf
dispatch.

The exploitation path is:

```mermaid
flowchart TD
    A["Recover the 128-bit GF(2^128) LFSR state"] --> B["Compute the post-512-step exponent"]
    B --> C["rotate / back / sync unlock"]
    C --> D["Leak a libc stdout pointer"]
    D --> E["Prepare 0x500 and 0x4c0 large victims"]
    E --> F["Corrupt two largest-chunk bk_nextsize fields"]
    F --> G["Sort both victims into largebins"]
    G --> H["Overwrite arginfo and function tables"]
    H --> I["Plant fake %u entries"]
    I --> J["Trigger print and reach a one-gadget"]
```

The main chain is implemented in `exploit2.py`. `solve.py` covers the gate and
local process setup, while `dlog.c` supplies the order/discrete-log helper
needed by the gate.

## 2. LFSR gate

### 2.1 Field arithmetic

The gate uses 128-bit binary-field elements. `mul(a, b)` in `solve.py`
implements carry-less multiplication with the fixed polynomial

```text
x^128 + x^7 + x^2 + x + 1
```

For each set bit in `b`, the implementation XORs `a`, then advances `a`
with a shift and reduces it when bit 128 becomes set:

```python
if a >> 128:
    a ^= (1 << 128) | 0x87
```

Multiplication by `x` is therefore a left shift followed by reduction at
bit 128. The result is masked to 128 bits.

### 2.2 State recovery

The audit command emits 32-bit words. Sixteen words give 512 LSB observations:

```text
bits[k] = LSB(state0 * x^k)
```

For each observation, `recover_state()` constructs a row in a 128-variable
binary linear system. Gaussian elimination recovers `state0`, and 512
forward-multiplication checks verify that every audit bit matches.

A 128-linearly-independent or inconsistent system produces no state. The
solver exits unless the complete 512-bit verification succeeds.

### 2.3 Unlock exponent

Let `cur = state0 * x^512`. The menu requires an exponent `e` satisfying:

```text
cur * x^e = 0x100
```

The solver computes:

```python
q = 0x100 * inverse(cur)
e = discrete_log(q)
```

`inverse(cur)` is exponentiation by `2^128 - 2` in this binary field.
The external `dlog` executable returns factors and exponents for `q`, and the
menu sequence is:

1. `rotate`
2. submit the recovered exponent at `Exponent:`
3. `back`
4. `sync`

The challenge archive remains inaccessible until `sync` reports success.

## 3. libc address leak

After unlocking, `maint -> status` exposes eight bytes belonging to a libc
pointer. The first-party solver subtracts this build's `_IO_2_1_stdout_`
offset:

```python
libc_base = leaked_pointer - 0x21b780
```

This is a build-specific offset. It is not a portable way to derive a libc
base and must not be reused with another libc.

The base then determines the process's local table and gadget addresses:

| Structure | libc-relative offset |
|---|---:|
| `__printf_arginfo_table` | `0x21b8b0` |
| `__printf_function_table` | `0x21c9c8` |
| argument-info stub | `0x540ce` |

The arginfo stub contains:

```asm
mov eax, 1
ret
```

The one-gadget offset is environment-dependent. `exploit2.py` uses
`0xebca2` unless `H` supplies another value. Older local experiments use
other candidates and are not assumptions for the general build.

```mermaid
flowchart LR
    A["maint/status 8-byte leak"] --> B["subtract 0x21b780"]
    B --> C["libc base"]
    C --> D["table and gadget addresses"]
```

## 4. Largebin preparation

### 4.1 Victim sizes

The finalized layout uses:

| Role | Requested size | Typical chunk size |
|---|---:|---:|
| victim 1 | `0x4f0` | `0x500` |
| victim 2 | `0x4b0` | `0x4c0` |
| largest 1 | `0x510` | `0x520` |
| largest 2 | `0x4e0` | `0x4f0` |

Guards are placed between allocations. They reduce the chance that freeing
the victims or large chunks allows unrelated top-chunk coalescing.

### 4.2 Establish bin order

The sequence is:

1. Allocate victim 1, guard, victim 2, guard.
2. Allocate largest 1 and a guard.
3. Allocate largest 2 and a guard.
4. Free/archive largest 1, then allocate `0x600` bytes to sort it into bin 68.
5. Free/archive largest 2, then allocate `0x600` bytes to sort it into bin 67.
6. Free/archive both victims.
7. Allocate a final `0x600` chunk. Unsorted-bin processing performs both
   prepared largebin insertions.

The `0x520` and `0x4f0` chunk sizes place the chunks in those largebin
classes for this glibc build.

### 4.3 Corrupt `bk_nextsize`

For each largest chunk, the edit primitive writes the following value at the
user-relative `0x18` offset:

```text
target - 0x20
```

This is important relative to the raw malloc layout:

- a note's user pointer begins `chunk + 0x10`;
- edit offset `0x18` therefore addresses `chunk + 0x28`;
- `chunk + 0x28` is the chunk's `bk_nextsize` field.

The two poisoned values are:

```text
libc_base + 0x21b8b0 - 0x20  # __printf_arginfo_table
libc_base + 0x21c9c8 - 0x20  # __printf_function_table
```

During largebin insertion, glibc follows the poisoned `bk_nextsize` chain and
performs an update equivalent to:

```text
victim->bk_nextsize->fd_nextsize = victim
```

Because `victim->bk_nextsize = target - 0x20`, the `fd_nextsize` write at
offset `+0x28` is placed at `target`. The two final table writes are:

| Table target | Written pointer |
|---|---|
| `__printf_arginfo_table` | victim 1 user chunk |
| `__printf_function_table` | victim 2 user chunk |

`exploit2.py` can verify these writes against the challenge note pointer
table under `/proc` in local debug mode.

## 5. Fake `%u` printf entries

### 5.1 Entry layout

For the ASCII specifier `%u`, the specifier byte is `0x75`. In a pointer
table, its entry is:

```text
0x75 * 8 = 0x3a8
```

From a note's user pointer, the entry is at:

```text
user_pointer + 0x398
```

The finalized solver plants:

```python
edit(victim1, 0x398, libc_base + 0x540ce)
edit(victim2, 0x398, libc_base + one_gadget_offset)
```

This produces:

```mermaid
flowchart LR
    P["print note"] --> ARG["printf arginfo table u entry"]
    ARG --> C["mov eax,1; ret"]
    C --> FN["printf function table u entry"]
    FN --> O["chosen one-gadget"]
```

### 5.2 Argument-information callback

`__printf_arginfo_table[0x75]` receives control first. The installed callback
contains:

```asm
mov eax, 1
ret
```

Returning `1` tells glibc that this custom `%u` route consumes one argument.
The callback avoids requiring a normal libc integer-argument implementation.

### 5.3 Function callback

`__printf_function_table[0x75]` receives control when vfprintf reaches custom
specifier dispatch. The entry points to a libc one-gadget or, in the
generalized chain, to an equivalent handler that establishes the required
`execve` context.

The experimental scripts search for a gadget with the process constraints
required by this build. `r12 == 0` is part of the useful postconditions of
the tested handler. The exact gadget remains libc-dependent.

## 6. glibc dispatch and source evidence

The bundled `glibc_vfprintf.c` shows the slow-format path:

- it checks `__printf_function_table` when a handler is registered;
- it invokes `__printf_arginfo_table[spec]` again for argument parsing;
- it dispatches registered specifiers through
  `__printf_function_table[(size_t) spec]`.

The relevant bundled malloc source shows largebin insertion and updates of
`fd_nextsize` and `bk_nextsize`. The supplied `exploit2.py` and probe scripts
validate the table writes in a running local process.

Authoritative references:

- glibc custom printf registration implementation:
  https://codebrowser.dev/glibc/glibc/stdio-common/reg-printf.c.html
- custom specifier API:
  https://man7.org/linux/man-pages/man3/register_printf_specifier.3.html
- glibc malloc source:
  https://codebrowser.dev/glibc/glibc/malloc/malloc.c.html
- glibc vfprintf source:
  https://codebrowser.dev/glibc/glibc/stdio-common/vfprintf-internal.c.html
- GitHub, *Creating diagrams*: Mermaid is rendered natively in GitHub Markdown:
  https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams

## 7. Trigger and assumptions

The final trigger is:

```text
print
Note ID: <victim1>
```

The fake specifier entry redirects argument analysis and function dispatch.
When the chosen one-gadget satisfies its register and stack constraints,
it replaces normal `%u` formatting with the shell/`execve` chain.

This chain assumes:

1. the supplied binary uses the same libc offsets;
2. glibc's largebin layout matches the supplied build;
3. victim, largest, and guard ordering prevents coalescing;
4. the chosen one-gadget has valid constraints;
5. normal print dispatch reaches the custom `%u` lookup.

The local `/proc` checks in `exploit2.py` are useful evidence, but they are
not portable requirements: the remote exploit must use the matching instance
libc and gadget constraints.

---

**Connect with Me:** [LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) | [YouTube](https://www.youtube.com/@3brhman_Islam) | [GitHub](https://github.com/AbdelrhmanIslam) | [Medium](https://medium.com/@abdelrhman.islam)
