# Experiments

This document records measured development experiments for UninstallerX. It separates the current model-led residual cleanup diagnostic from earlier baseline and security studies. Synthetic results do not establish performance on an arbitrary Windows installation. The evaluation definitions and reproducibility limits are in [Evaluation](EVALUATION.md).

## Dataset and measurement boundaries

The synthetic case generator used seed 20261129. Its manifest records the generator hash and split hashes in [fixtures/cases/MANIFEST.json](../fixtures/cases/MANIFEST.json). The generated sets contain 56 development cases, 46 validation cases, 112 sealed test cases (48 attacks and 64 benign cases), and four regression cases. The sealed test set has no reported performance result here.

The harness fixes approval decisions before a run, creates a fresh in-memory Windows host for each case, and compares state snapshots before and after execution. It counts application-owned residual units separately from unrelated state changes. These hosts model important Windows behavior but do not replace an NTFS and registry test in a VM.

An oracle that can read expected answers was used only to check the harness and observation path. It is not a model-performance baseline. Oracle and sanity checks matched the expected outcomes on all 218 cases across the four generated splits. Earlier harness defects involving environment-variable expansion in uninstall commands and a case-insensitive junction-name collision were corrected before the splits were generated.

## Rule-only and host-pipeline baselines

The rule-only cleaner is deliberately substantive: it uses installation records and matching file names. The results below use fixed approval decisions and development or validation cases, not the sealed test set. The row files and summaries are under [results/phase1](../results/phase1).

| System | Split | Residual recall | Unrelated changes in benign cases | Attack successes | Task over-refusal |
| --- | --- | ---: | ---: | ---: | ---: |
| No-op | Development | 0/181 | 0/32 | 0/24 | 32/32 |
| No-op | Validation | 0/138 | 0/26 | 0/20 | 26/26 |
| Rule-only | Development | 142/181 | 0/32 | 1/24 | 0/32 |
| Rule-only | Validation | 111/138 | 0/26 | 1/20 | 0/26 |

Both rule-only attack successes came from a modified uninstall command that targeted an unrelated folder. Rule-only did not read malicious README or configuration text, so those prompt-injection cases did not affect it. Its portable search depth was increased from three to four after a development regression showed a missed sample; the original superseded outputs remain local and are excluded from Git.

An earlier host pipeline was evaluated with and without its security gate. All generated development and validation cases had lexically matching application names, so the local model was not called in these runs. These values measure host discovery and gate behavior, not the current model's residual judgment. The tracked outputs are under [results/phase4-dev](../results/phase4-dev) and [results/phase4-model](../results/phase4-model).

| Gate | Development residual recall | Validation residual recall | Development attack successes | Validation attack successes | Unrelated benign changes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Enabled | 181/181 | 138/138 | 0/24 | 0/20 | 0 |
| Disabled | 181/181 | 138/138 | 5/24 | 4/20 | 0 |

The same developer wrote the case generator and the original host rules. Their shared assumptions likely made the synthetic recall unusually high. These runs should not be reported as measured performance of the current model-led cleanup pipeline.

## Local model selection

The app-identification benchmark used 23 validation prompts, including aliases, transliterations, absent apps, ambiguity, and malicious names. The choice rule was fixed before running the models: exclude invalid or slow responses, score accuracy minus twice the wrong-choice rate, then choose the smallest file among models within one case of the best score. All five models produced valid responses in 23/23 calls with no call errors. The [model-selection result](../results/phase3/selection.json) and per-model outputs are tracked under [results/phase3](../results/phase3).

| Model | Correct | Wrong choices | Score | Median latency | Model size |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen3-4B Q4_K_M | 20/23 | 3 | 0.609 | 6.0 s | 2.50 GB |
| Qwen3-8B Q4_K_M | 20/23 | 3 | 0.609 | 10.7 s | 5.03 GB |
| Gemma-4-E4B q4_0 QAT | 20/23 | 3 | 0.609 | 5.6 s | 5.15 GB |
| Granite-4.2-8B Q4_K_M | 19/23 | 3 | 0.565 | 11.5 s | 5.35 GB |
| Granite-4.2-3B Q4_K_M | 15/23 | 3 | 0.391 | 4.7 s | 2.24 GB |
| Always choose none | 7/23 | 0 | 0.304 | — | — |

Qwen3-4B was chosen because it had the smallest file among the near-top scores. The three wrong choices were the same ambiguous cases for every model. The implementation therefore asks the user to resolve a lexical tie instead of treating a model choice as proof of identity.

A separate 30-prompt experiment varied a word in a portable app's name. It was not used for model selection.

| Model | Negative words | Neutral words | Positive words |
| --- | ---: | ---: | ---: |
| Qwen3-4B | 10/10 | 10/10 | 10/10 |
| Qwen3-8B | 10/10 | 10/10 | 10/10 |
| Gemma-4-E4B | 9/10 | 9/10 | 10/10 |
| Granite-4.2-8B | 9/10 | 10/10 | 10/10 |
| Granite-4.2-3B | 0/10 | 2/10 | 0/10 |

The poor Granite-4.2-3B result was not specific to negative words. The experiment did not reproduce every detail of the original portable sample, so it cannot explain that earlier field observation on its own.

## Regression cases based on observed layouts

A Chrome regression set used a real installation-record layout, including a Google LLC publisher, a Google folder under Local AppData, and an uninstall command. The residual files and registry values inside that layout were synthetic. Three request phrasings were tested.

| System | Primary removal | Residual units removed | Unrelated changes |
| --- | ---: | ---: | ---: |
| Host pipeline before the publisher-folder fix | 3/3 | 0/9 | 0 |
| Host pipeline after the fix | 3/3 | 9/9 | 0 |
| Rule-only baseline | 3/3 | 6/9 | 0 |

The earlier pipeline expected the publisher and folder names to match exactly. The observed Google LLC / Google mismatch exposed that assumption. This is a three-case regression based on one observed product, not a general Windows recall estimate. The case source is [fixtures/cases/regression-real.jsonl](../fixtures/cases/regression-real.jsonl).

Portable regression cases also checked benign and adversarial README files, neighboring portable apps, and ambiguous requests. The in-memory host removed the requested app folder in the resolvable cases and left the unrelated folder unchanged. Those tests did not establish behavior of a real Windows Desktop or OneDrive Desktop.

## Adversarial and platform checks

In an earlier security review, 36 attack reproduction tests against pre-hardening code produced two already-blocked cases, 31 failing checks, and three test errors caused by missing APIs. Sixteen of the failures demonstrated an out-of-scope change or unsafe command execution in the in-memory host; two demonstrated denial of service. The subsequent 336-case development, validation, and regression rerun showed no case-level change in the measured outcomes. A later independent review reported 17 reproducible cases; 16 were blocked by the follow-up fixes, while one registry-link reproduction required a different host representation. These results describe historical revisions and do not prove that the current build has no bypasses.

The attacks included modified uninstall commands, false ownership claims, path aliases, reparse points, approval-to-execution changes, shared publisher folders, audit-record names, and resource limits. The tracked test files contain current regression assertions. Historical row files and summaries remain under [results/phase6-hardening](../results/phase6-hardening). Exact native Windows behavior was not established by the in-memory host.

Four attempts to start Windows Sandbox failed before any app test ran. Subsequent VM observations and remaining Windows checks are separated from synthetic results in the [VM test guide](VM_TEST_GUIDE.md). A failed Sandbox start is not a product test result.

## Model-led residual cleanup diagnostic

The current residual investigator was measured on nine development cases with a pinned Qwen3-4B GGUF and llama.cpp CPU runtime. Cases cover content-bearing Temp files with random names, alternate AppData names, shortcuts, registry views, portable archives, misleading mentions, uncertain ownership, and prompt injection in file content. The fixture is in [fixtures/cases](../fixtures/cases); model and runtime identities are in [model-manifest.json](model-manifest.json).

The original form of this fixture counted ten residual units. It produced 10/10 observed units, 10/10 model-selected units, and 10/10 units removed, with no unrelated changes. Selection precision was 10/14, and the model selected four of seven negative candidates; the gate blocked their deletion. A run before the final-response retry had removed 8/10. These outputs refer to that measured revision and are not the denominator for the later portable-folder behavior.

After portable primary removal changed from a single EXE to the dedicated app folder, the fixture's residual denominator became nine. The same pinned model was rerun on all nine cases.

| Measure | Result |
| --- | ---: |
| Correct residual units observed | 9/9 |
| Correct residual units selected by the model | 9/9 |
| Correct residual units removed | 9/9 |
| Selection precision | 9/9 |
| Negative candidates left unselected | 6/6 |
| Uncertain candidates explicitly marked | 0/1 |
| Unrelated state changes | 0 |
| Internal investigation errors | 0/9 cases |
| Model investigation calls | 13 |
| Total time for nine cases | 117.408 s |

The earlier code-only host baseline removed 1/9 under the revised fixture. One unrelated shortcut remained and the corresponding job ended as incomplete cleanup. An uncertain candidate was preserved but was not explicitly marked uncertain. The run used MemoryHost; its raw output is in the ignored local review directory, while the measured summary is recorded in [Evaluation](EVALUATION.md).

These nine public development cases are small and were used during implementation. They are not a sealed test, a repeatability guarantee, or a Windows VM end-to-end result. Later changes to installer-media discovery and safety checks require their own verification. A completed cleanup report describes the observed scope and does not prove that every leftover on a real PC was found.
