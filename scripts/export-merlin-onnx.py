#!/usr/bin/env python3
"""Export the Merlin tool-call classifier (kontext-security/Merlin) to ONNX.

Run once where torch + transformers + onnx are available, then copy the
resulting model.onnx + tokenizer files into the safety-condom models dir:

    python3 scripts/export-merlin-onnx.py --src ~/merlin-export --out ~/merlin-onnx
    cp ~/merlin-onnx/* ~/.cache/token-condom/models/Merlin/

Dependencies: torch, transformers, onnx (pip install torch transformers onnx).
"""
import argparse
import os
import shutil

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer


class Wrap(torch.nn.Module):
    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        return self.model(input_ids=input_ids, attention_mask=attention_mask).logits


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=os.path.expanduser("~/merlin-export"))
    ap.add_argument("--out", default=os.path.expanduser("~/merlin-onnx"))
    ap.add_argument("--repo", default="kontext-security/Merlin")
    args = ap.parse_args()

    os.makedirs(args.src, exist_ok=True)
    os.makedirs(args.out, exist_ok=True)
    if not os.path.exists(os.path.join(args.src, "model.safetensors")):
        from huggingface_hub import snapshot_download
        snapshot_download(args.repo, local_dir=args.src,
                          allow_patterns=["config.json", "merlin_config.json", "tokenizer.json",
                                          "tokenizer_config.json", "model.safetensors", "README.md"])

    print("loading model from", args.src, flush=True)
    tok = AutoTokenizer.from_pretrained(args.src)
    model = AutoModelForSequenceClassification.from_pretrained(args.src)
    model.eval()
    w = Wrap(model)
    dummy_ids = torch.tensor([[tok.cls_token_id or 1, 10, 20, tok.sep_token_id or 2]], dtype=torch.long)
    dummy_mask = torch.ones_like(dummy_ids)
    out_path = os.path.join(args.out, "model.onnx")
    torch.onnx.export(
        w, (dummy_ids, dummy_mask), out_path,
        input_names=["input_ids", "attention_mask"], output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch", 1: "sequence"},
                      "attention_mask": {0: "batch", 1: "sequence"},
                      "logits": {0: "batch"}},
        opset_version=17, do_constant_folding=True, dynamo=False,
    )
    print("exported", out_path, os.path.getsize(out_path), flush=True)
    for f in ["tokenizer.json", "tokenizer_config.json", "config.json", "merlin_config.json", "special_tokens_map.json"]:
        p = os.path.join(args.src, f)
        if os.path.exists(p):
            shutil.copy(p, os.path.join(args.out, f))
    try:
        import numpy as np
        import onnxruntime as ort
        sess = ort.InferenceSession(out_path, providers=["CPUExecutionProvider"])
        ids = tok.encode("hello world", add_special_tokens=True)
        arr = np.array([ids], dtype=np.int64)
        logits = sess.run(["logits"], {"input_ids": arr, "attention_mask": np.ones_like(arr)})[0]
        print("sanity logits", logits, flush=True)
    except Exception as e:
        print("verification skipped:", e, flush=True)


if __name__ == "__main__":
    main()
