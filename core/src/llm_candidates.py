"""Owner-approved Linux CPU candidates; these are not certified models."""

# Public GGUF variants are the closest available CPU builds to the tested CLI
# aliases. Their weights can differ; exact digests prevent silent tag drift.
# min_ram_bytes is a conservative weights + 64k KV cache estimate; auto-provisioning
# skips a worker with less RAM than this.
CANDIDATES = {
    "gemma4-12b": {
        "min_ram_bytes": 16 * 2**30,
        "label": "Gemma 4 12B — summaries and documentation",
        "model": "gemma4:12b",
        "digest": "6114515d63c17436a7c0417d82820ac65ad643e2806c5a3c89cb62846436ed0b",
        "options": {"num_ctx": 65536, "num_predict": 2048, "temperature": 0.7, "top_p": 0.8, "top_k": 64},
    },
    "qwen4-coding": {
        "min_ram_bytes": 40 * 2**30,
        "label": "Qwen 4 35B — coding and review (CPU-optimized)",
        "model": "qwen4:35b-a3b",
        "digest": "2590105c1e3ff8b0af8a47323af2ad954b1d4d547ff93b56ec765f9967d397cd",
        "options": {"num_ctx": 65536, "num_predict": 8192, "temperature": 0.6, "top_p": 0.95,
                    "top_k": 20, "repeat_penalty": 1.0},
    },
    "deepseek-r1-70b": {
        "min_ram_bytes": 64 * 2**30,
        "label": "DeepSeek R1 70B — reasoning and deep review",
        "model": "deepseek-r1:70b",
        "digest": "d37b54d01a76512a5adbaa9da4ee1c00833bf2dfefb0d4cc54351ba529e0f4da",
        # AGY-era working baseline (Modelfile.deepseek-r1-70b): num_ctx 32768, temp 0.1,
        # top_k 40, repeat_penalty 1.1. review_deep prompts measure ~22.8k tokens, which fit.
        "options": {"num_ctx": 32768, "num_predict": 4096, "temperature": 0.1, "top_p": 0.95,
                    "top_k": 40, "repeat_penalty": 1.1},
    },
}


# Task -> ordered CANDIDATES keys, used when the operator sets no llm_task_models
# entry for a task, so routing works with no configuration.
# Updated 2026-12-11: Replaced qwen3.6/qwen3.8 with qwen4:35b-a3b based on benchmark results
DEFAULT_TASK_MODELS = {
    "summary": ["gemma4-12b"],
    "docs": ["gemma4-12b"],
    "pr_summary": ["gemma4-12b", "qwen4-coding"],  # submitted by LlmPool.ab_pr_summary
    "coding": ["qwen4-coding"],  # qwen4:35b-a3b is the best performer (26.44s avg, 100% success)
    "scout": ["qwen4-coding"],  # qwen4 replaces qwen3.8 for scouting
    "reasoning": ["deepseek-r1-70b", "qwen4-coding"],
    "review": ["qwen4-coding"],  # review pass 1: Qwen 4 (reliable, detailed)
    "review_deep": ["deepseek-r1-70b"],  # review pass 2: DeepSeek (third-party cross-check)
    "orchestrator": ["qwen4-coding"],  # coordinator work: triage, diagnose, dispatch decisions
}


def default_task_models(task):
    """Return the default ordered rows for a task, shaped like operator profile rows.

    The candidate's sampling options use the same key names model_sampling()
    reads, so the pool validates them with its one rule set. No hardware minima.
    """
    return [{"model": CANDIDATES[key]["model"], "digest": CANDIDATES[key]["digest"],
             **CANDIDATES[key]["options"]}
            for key in DEFAULT_TASK_MODELS.get(task, ())]
