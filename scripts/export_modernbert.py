from __future__ import annotations

import argparse
import os
from pathlib import Path

import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import (
    AutoConfig,
    AutoModel,
    AutoModelForSequenceClassification,
    AutoModelForTokenClassification,
    AutoTokenizer,
)

DEFAULT_MODELS = {
    "guard": {
        "repo_id": "siberiancat/modernbert-prompt-injection",
        "task": "seq",
        "out_dir": "models/guard",
    },
    "ner_ru": {
        "repo_id": "deepvk/RuModernBERT-base",
        "task": "ner",
        "out_dir": "models/ner_ru",
    },
    "router": {
        "repo_id": "nomic-ai/modernbert-embed-base",
        "task": "embed",
        "out_dir": "models/router",
    },
}

MODEL_CLASS_MAP = {
    "seq": AutoModelForSequenceClassification,
    "ner": AutoModelForTokenClassification,
    "embed": AutoModel,
}

OUTPUT_NAMES_MAP = {
    "seq": ["logits"],
    "ner": ["logits"],
    "embed": ["last_hidden_state"],
}

def export_and_quantize_slot(
    name: str,
    repo_id: str,
    task: str,
    out_dir: str,
    keep_fp32: bool = False,
) -> None:
    target_path = Path(out_dir)
    target_path.mkdir(parents=True, exist_ok=True)

    fp32_path = target_path / "model_fp32.onnx"
    int8_path = target_path / "model_quantized.onnx"

    print(f"[{name}] Loading '{repo_id}' (task={task})...")
    tokenizer = AutoTokenizer.from_pretrained(repo_id)
    config = AutoConfig.from_pretrained(repo_id)
    model = MODEL_CLASS_MAP[task].from_pretrained(repo_id, config=config)
    model.eval()

    tokenizer.save_pretrained(target_path)
    config.save_pretrained(target_path)

    dummy = tokenizer("Safe proxy initialization sample text", return_tensors="pt")
    input_ids = dummy["input_ids"]
    attention_mask = dummy["attention_mask"]

    out_names = OUTPUT_NAMES_MAP[task]
    dynamic_axes = {
        "input_ids": {0: "batch", 1: "seq"},
        "attention_mask": {0: "batch", 1: "seq"},
        out_names[0]: {0: "batch", 1: "seq"} if task in ("ner", "embed") else {0: "batch"},
    }

    print(f"[{name}] Exporting to ONNX ({fp32_path})...")
    with torch.no_grad():
        torch.onnx.export(
            model,
            (input_ids, attention_mask),
            str(fp32_path),
            input_names=["input_ids", "attention_mask"],
            output_names=out_names,
            dynamic_axes=dynamic_axes,
            opset_version=17,
            do_constant_folding=True,
        )

    print(f"[{name}] Quantizing to INT8 ({int8_path})...")
    quantize_dynamic(
        model_input=str(fp32_path),
        model_output=str(int8_path),
        weight_type=QuantType.QInt8,
    )

    if not keep_fp32 and fp32_path.exists():
        fp32_path.unlink()

    size_mb = int8_path.stat().st_size / (1024 * 1024)
    print(f"[{name}] Ready: {int8_path} ({size_mb:.1f} MB)")

def main() -> None:
    parser = argparse.ArgumentParser(description="Export and INT8-quantize ModernBERT models without optimum")
    parser.add_argument("--only", choices=["all", "guard", "ner_ru", "router"], default="all")
    parser.add_argument("--guard-repo", default=os.getenv("GUARD_MODEL_REPO", DEFAULT_MODELS["guard"]["repo_id"]))
    parser.add_argument("--ner-repo", default=os.getenv("NER_MODEL_REPO", DEFAULT_MODELS["ner_ru"]["repo_id"]))
    parser.add_argument("--router-repo", default=os.getenv("ROUTER_MODEL_REPO", DEFAULT_MODELS["router"]["repo_id"]))
    parser.add_argument("--keep-fp32", action="store_true")
    args = parser.parse_args()

    repos = {"guard": args.guard_repo, "ner_ru": args.ner_repo, "router": args.router_repo}
    slots = list(DEFAULT_MODELS.keys()) if args.only == "all" else [args.only]

    for slot in slots:
        spec = DEFAULT_MODELS[slot]
        export_and_quantize_slot(
            name=slot,
            repo_id=repos[slot],
            task=spec["task"],
            out_dir=spec["out_dir"],
            keep_fp32=args.keep_fp32,
        )

if __name__ == "__main__":
    main()
