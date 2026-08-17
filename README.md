# CRS Proof-of-Concept — AI Kavach Submission

A minimal, real, reproducible run of a Cyber Reasoning System pipeline:
**static analysis → fuzzing → crash → root-cause reasoning → patch → adversarial verification.**

This is a proof-of-concept demonstrating the pipeline mechanics on a small
representative target — not a claim of production readiness or coverage of
real defence infrastructure.

## Target

`target.c` — a synthetic "device config packet parser" (representative of
embedded/legacy C code — **not real defence software**), containing a seeded
CWE-121 stack buffer overflow. See inline comments for the bug/fix.

## Pipeline stages & actual results (single run, 59s fuzz budget)

| Stage | Result |
|---|---|
| Static analysis (`cppcheck`) | Ran clean — **missed the bug** (motivates the fuzzing/dynamic layer) |
| Fuzzing (`AFL++`, coverage-guided) | 3 real crashes found in 59s, 29% edge coverage, ASan-confirmed stack-buffer-overflow in `parse_field` (`target.c:41`) |
| Root cause | `strcpy` into a 32-byte buffer with no length check, inconsistent with the bounds-checked `key` field right above it |
| Patch | Bounded `strncpy` + explicit null-termination — 2-line minimal diff |
| Verification | 3/3 original crashes clean post-patch · 4/4 regression tests pass · 3/3 novel adversarial boundary-length inputs pass (confirms the fix generalizes, not overfit to the crashing input) |

## Reproduce

Requires `afl++` and `cppcheck` (`apt install afl++ cppcheck` on Debian/Ubuntu).

```bash
# 1. Static analysis pass
cppcheck --enable=all --std=c11 target.c

# 2. Build fuzz harness with sanitizers
afl-clang-fast -fsanitize=address,undefined -g -DFUZZ_HARNESS -c target.c -o target.o
afl-clang-fast -fsanitize=address,undefined -g -o fuzz_target fuzz_main.c target.o

# 3. Fuzz (Ctrl+C once findings/default/crashes/ has entries)
afl-fuzz -i seeds -o findings -- ./fuzz_target @@

# 4. Reproduce a crash + get the ASan trace
./fuzz_target findings/default/crashes/id:000000*

# 5. Regression check (after applying the patch in target.c)
gcc -fsanitize=address,undefined -g -o target_regress target.c
for f in regression_tests/*.txt; do ./target_regress "$f"; done
```

`sample_crashes/crash_sample_1.bin` is one of the three crash inputs found
during our run, included so the crash can be reproduced without re-fuzzing.

## Why this matters for the CRS pitch

Most automated-repair systems accept any patch that passes the existing test
suite — a known failure mode called **patch overfitting**. Step 5 above
(adversarial inputs beyond the original crash/regression set) is the part of
the pipeline built specifically to catch that: a patch is only trusted once it
survives inputs it was never directly optimized against.

## Scope & honesty notes

- Target is synthetic, chosen to demonstrate the pipeline mechanics — not
  reverse-engineered or derived from any real system.
- The "LLM reasoning" step (root cause analysis + patch generation) in this
  run was performed by an LLM in an interactive session, not yet a scripted
  API call invoked autonomously by the pipeline — automating that step is
  explicitly in scope for the finale build.
