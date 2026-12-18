# Fine-tuning attempt (stopped)

Goal: make the local 7B/14B model better at the discovery stage by fine-tuning (QLoRA, trained on Kaggle because
the development laptop has no Nvidia GPU) on PHP vulnerable/fixed code pairs from CrossVul (later also CVEfixes).
The training scripts, datasets, adapters and models are not in this repository.

What was measured (file level, test labs DVWA and sqli_lab, never used for training):

| Model | sqli_lab precision / recall | DVWA precision / recall |
|---|---|---|
| 7B fine-tuned (round 1) | 0.93 / 0.77 | 0.54 / 0.74 |
| 14B fine-tuned (round 2) | 0.86 / 0.92 | 0.55 / 0.89 |

Recall went up on the 14B model, but precision on DVWA stayed low (about 0.55), and a yes/no score step on the
plain 7B model gave a better precision/recall balance without training (see `RESULTS.md`).

Why it was stopped: the training labels were not reliable enough. A manual spot check of 25 random vulnerable
training rows found that the evidence line showed the labeled bug in only 10 of 25 cases (CSRF: 6 of 18). The check was
done by an AI assistant, not by a second human, and the sample is small (95% interval about 23 to 59%).
CrossVul gives the changed lines of a fix but not the exact vulnerable line, source, sink or description, so the answers
had to be filled with defaults.

A yes/no (vulnerable or safe) training set was prepared but never trained.
