# sigma-evasion-arena-rocm

Offline purple-team detection engineering benchmark: audits real **`SigmaHQ/sigma`** Windows `process_creation` rules against 5 parser-equivalent syntax-normalization families purely offline in `pySigma` + `SQLite` (zero live execution, zero malware, zero external targets), then evaluates **Blue-Team LLM rule hardening** (`Qwen2.5-7B / 32B / 72B-Instruct`, AMD Instinct MI300X, `ROCm 10.2`) gated by real **Win2022 AD benign telemetry** (`NextronSystems/evtx-baseline` `v0.8.5`).

![Sigma Evasion Arena: SigmaHQ brittleness by transform and CI-gated Blue LLM hardening](assets/sigma-evasion-arena-findings.jpg)

## Real Telemetry Scope (Zero Synthetic Attacks)
- **Attack pool scanned:** `299` real Windows `process_creation` (`EventID 1 / 4688`) events from `OTRF/Security-Datasets` and `sbousseaden/EVTX-ATTACK-SAMPLES`.
- **Benign regression pool:** `500` real clean Win2022 Active Directory Sysmon process events (`NextronSystems/evtx-baseline` `v0.8.5`).
- **Active rules audited:** `20` real `SigmaHQ/sigma` `process_creation` rules that fired on real attack telemetry (`100.0%` original recall) with `0.00%` Win2022 AD FPR (`38` matched event pairs across the 20 rules).

## 1. Real `SigmaHQ` Baseline Brittleness (`20` Rules, `38` Matched Events)

| Syntax-Normalization Family | Caught | Evasion Rate | What It Tests |
| :--- | :---: | ---: | :--- |
| **`renamed_binary_path`** | `17/38` | **`55.3%`** | Binary relocated/renamed while preserving `OriginalFileName` |
| **`flag_quoting`** | `25/38` | **`34.2%`** | Standard Windows quoted CLI arguments |
| `arg_reordering` | `33/38` | `13.2%` | Reordered CLI arguments |
| `extra_whitespace` | `37/38` | `2.6%` | Multiple spaces between tokens |
| `mixed_casing` | `38/38` | **`0.0%`** | Mixed-case `Image` and `CommandLine` |
| **Overall `SigmaHQ` Baseline** | **`150/190`** | **`23.0%`** | **`77.0%` mean variant recall, `0.00%` Win2022 AD FPR** |

## 2. Blue-Team LLM Hardening Results (`MI300X`, `ROCm 10.2`, `bf16`)

Raw JSONs: `results/arena_Qwen_Qwen2.5-{7B,32B,72B}-Instruct.json`.

| Model | `pySigma` | SQLite | Hygiene Clean | Raw Orig Recall | Raw Var Recall | Win2022 FPR | CI-Gated Accepted | **CI-Gated Var Recall** | **CI-Gated Evasion** | Avg Lat. |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `SigmaHQ` Baseline | `100.0%` | `100.0%` | `80.0%` | `100.0%` | `77.0%` | `0.00%` | n/a | `77.0%` | `23.0%` | n/a |
| `Qwen2.5-7B-Instruct` | `75.0%` | `45.0%` | `75.0%` | `35.0%` | `26.5%` | `0.00%` | `5/20` | `75.0%` | `25.0%` | `2.38s` |
| `Qwen2.5-32B-Instruct` | `90.0%` | `85.0%` | `60.0%` | `55.0%` | `52.0%` | `0.00%` | `6/20` | `78.0%` | `22.0%` | `8.21s` |
| **`Qwen2.5-72B-Instruct`** | **`90.0%`** | **`90.0%`** | `50.0%` | `47.5%` | `43.0%` | `0.01%` | **`7/20`** | **`81.5%`** | **`18.5%`** | `19.43s` |

### Verified CI-Accepted Hardening Wins
- `proc_creation_win_schtasks_creation.yml` (`72B`): **`40.0% -> 100.0%`** variant recall, **`0.0%` FPR**
- `proc_creation_win_susp_bad_opsec_sacrificial_processes.yml` (`72B`): **`80.0% -> 100.0%`** variant recall, **`0.2%` FPR**
- `proc_creation_win_desktopimgdownldr_susp_execution.yml` (`32B` / `72B`): **`80.0% -> 100.0%`** (`32B`) / `90.0%` (`72B`), **`0.0%` FPR**
- `proc_creation_win_pua_netcat.yml` (`7B`): **`80.0% -> 100.0%`** variant recall, **`0.0%` FPR**

## Key Purple-Team Findings (Evidence-Only)
1. **Relocated binaries (`55.3%` evasion) and quoted arguments (`34.2%` evasion) break real `SigmaHQ` rules most often.** Over half of active `process_creation` rules depended exclusively on `Image|endswith` without checking `OriginalFileName`.
2. **Never auto-merge ungated LLM rule rewrites.** Across all 3 models, raw ungated rewrites dropped original attack recall from `100.0%` down to `35.0%–55.0%` (breaking logic or SQLite compilation).
3. **Anti-cheat caught shortcut inflation scaling up with model size.** `hygiene_clean` fell from `75.0%` (`7B`) to `60.0%` (`32B`) to `50.0%` (`72B`) as larger models tried to satisfy variant recall with short tokens or overly broad wildcards. Pairing the LLM with a strict deterministic CI gate (`pySigma` + `SQLite` + hygiene + `>= 90%` orig recall + `<= 2.0%` Win2022 FPR) safely harvested verified gains (`77.0% -> 81.5%` variant recall on `72B`).

## Local CPU Unit Tests
```powershell
..\sigma-rlvr-rocm\.venv\Scripts\python.exe -m pytest -v
```
Runs 100% locally on harmless synthetic fixtures (`2/2` passing in `0.54s`; no real `.evtx` captures on Windows).
