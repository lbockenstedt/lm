# Antigravity Coordinator Setup & Rules Replication Guide

**Canonical master runbook location:** [`ab/docs/COORDINATOR_SETUP_AND_RULES_REPLICATION_GUIDE.md`](../../ab/docs/COORDINATOR_SETUP_AND_RULES_REPLICATION_GUIDE.md)

This document outlines the rules, invariants, model tiers, and automated provisioning steps to replicate the Coordinator environment on any machine across the fleet.

---

## 1. System Invariants Summary

1. **Gemini Flash Coordinator Invariant:** The interactive orchestration session runs permanently on `gemini-3.8-flash-high`.
2. **Absolute Local-First Coding Invariant:** All initial code implementation, tests, and verifications run on Local GPU Ollama (`qwen3.8-27b`, `qwen3.5:35b`) at **$0 token cost**.
3. **Local GPU Lock (`/tmp/agy_ollama_gpu.lock`):** Prevents memory contention on Ollama across concurrent processes.
4. **Cloud Escalation Barrier:** Cloud models (Claude Opus/Sonnet, OpenAI GPT) are single-shot and only authorized after local failures ($N \ge 1$) or explicit user mandate.
5. **Two-Failure Coordinator Takeover:** Direct mutations by the coordinator session are strictly blocked until a task fails twice in a row (`router.py check_guard`).
6. **Fleet Commit Standards:** Branching model `dev -> qa -> main`, `VERSION` branch-owned, full Intent, Problem Statement, and Remediation in commit messages.
7. **Context Headroom Invariant:** `num_ctx = 32,768` tokens (~131k chars); all audit slices (~2.8k tokens) and PR diffs (<15k tokens) utilize `<50%` of context window for 100% prompt recall.
8. **Replication Sync Invariant (GitHub Rule Lock):** Setup changes, router updates, sizing rules, and coordinator rules must be committed and pushed to GitHub (`ab/setup/coordinator_env/` and replication documentation) as soon as verified working.

---

## 2. Fast Machine Replication Runbook

To duplicate this setup on another machine:

```bash
# 1. Clone repositories
git clone https://github.com/lbockenstedt/ab.git ~/vscode/ab
git clone https://github.com/lbockenstedt/lm.git ~/vscode/lm

# 2. Run automated setup script from ab
bash ~/vscode/ab/setup/coordinator_env/setup_coordinator.sh

# 3. Pull required Ollama models
ollama pull gemma2:9b        # Tier 1 Scout
ollama pull qwen2.5:32b      # Tier 2 Coding (or qwen3.5:35b-coding)
ollama pull deepseek-r1:70b  # Tier 3 Frontier Reasoning

# 4. Verify environment
python3 ~/.gemini/config/registry/router.py status
python3 -m ab.codebase_audit.cli test
python3 -m ab.codebase_audit.cli sizing
```

See [`ab/docs/COORDINATOR_SETUP_AND_RULES_REPLICATION_GUIDE.md`](../../ab/docs/COORDINATOR_SETUP_AND_RULES_REPLICATION_GUIDE.md) for full configuration details.
