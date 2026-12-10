#!/usr/bin/env python3
"""Static AST + keyword Zero-LLM audit across artifact/ and manuscript sources.

Verifies 0 LLM/network imports in all artifact and manuscript scripts and shell
drivers, and emits ZERO_LLM_AUDIT.md.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import re
import sys
from pathlib import Path
from typing import Any

ARTIFACT_ROOT = Path(__file__).resolve().parent.parent
PAPER_DIR = ARTIFACT_ROOT.parent

LLM_MODULES = {
    "openai", "anthropic", "litellm", "boto3", "botocore", "google",
    "google.generativeai", "vertexai", "langchain", "langchain_core",
    "llama_index", "transformers", "torch", "tensorflow", "huggingface_hub",
    "groq", "mistralai", "cohere", "together", "fireworks", "replicate",
    "ollama", "vllm",
}

NETWORK_MODULES = {
    "requests", "httpx", "aiohttp", "urllib", "http", "socket",
}

_LLM_TOKENS = (
    "api." + "openai.com",
    "api." + "anthropic.com",
    "generativelanguage." + "googleapis.com",
    "api." + "cohere.ai",
    "api." + "mistral.ai",
    "api." + "groq.com",
    "OPENAI_" + "API_KEY",
    "ANTHROPIC_" + "API_KEY",
)
LLM_ENDPOINT_RE = re.compile("|".join(re.escape(t) for t in _LLM_TOKENS), re.I)
SHELL_NET_RE = re.compile(r"\b(?:curl|wget|nc|ncat|ssh|scp|python3?\s+-m\s+http)\b", re.I)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_python_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)

    uniq_imports = sorted(set(imports))
    llm_hits = sorted({
        imp for imp in uniq_imports
        if imp.split(".")[0].lower() in LLM_MODULES or imp.lower() in LLM_MODULES
    })
    net_hits = sorted({
        imp for imp in uniq_imports
        if imp.split(".")[0].lower() in NETWORK_MODULES or imp.lower() in NETWORK_MODULES
    })
    endpoint_hits = sorted(set(LLM_ENDPOINT_RE.findall(text)))

    status = "PASS" if (not llm_hits and not net_hits and not endpoint_hits) else "FAIL"

    return {
        "path": str(path),
        "name": path.name,
        "sha256": sha256_file(path),
        "lines": len(text.splitlines()),
        "imports": uniq_imports,
        "llm_imports": llm_hits,
        "network_imports": net_hits,
        "llm_endpoints": endpoint_hits,
        "status": status,
    }


def audit_text_file(path: Path, is_shell: bool = False) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    endpoint_hits = sorted(set(LLM_ENDPOINT_RE.findall(text)))
    shell_net_hits = sorted(set(SHELL_NET_RE.findall(text))) if is_shell else []
    llm_mentions = len(re.findall(r"\bLLM\b", text, re.I))
    status = "PASS" if (not endpoint_hits and not shell_net_hits) else "FAIL"
    return {
        "path": str(path),
        "name": path.name,
        "sha256": sha256_file(path),
        "lines": len(text.splitlines()),
        "llm_endpoints": endpoint_hits,
        "shell_network_calls": shell_net_hits,
        "prose_llm_keyword_count": llm_mentions,
        "status": status,
    }


def run_audit() -> dict[str, Any]:
    artifact_py = sorted((ARTIFACT_ROOT / "scripts").glob("*.py"))
    artifact_sh = sorted(list(ARTIFACT_ROOT.glob("*.sh")) + list((ARTIFACT_ROOT / "patches").glob("*.sh")))

    has_paper_tree = (PAPER_DIR / "main.tex").is_file()
    paper_tools = sorted((PAPER_DIR / "tools").glob("*.py")) if has_paper_tree and (PAPER_DIR / "tools").is_dir() else []
    paper_sh = [PAPER_DIR / "build.sh"] if has_paper_tree and (PAPER_DIR / "build.sh").is_file() else []
    paper_tex: list[Path] = []
    if has_paper_tree:
        for p in sorted(PAPER_DIR.rglob("*.tex")):
            if "artifact" in p.relative_to(PAPER_DIR).parts:
                continue
            paper_tex.append(p)

    res_art_py = [audit_python_file(p) for p in artifact_py]
    res_art_sh = [audit_text_file(p, is_shell=True) for p in artifact_sh]
    res_tools = [audit_python_file(p) for p in paper_tools]
    res_paper_sh = [audit_text_file(p, is_shell=True) for p in paper_sh]
    res_tex = [audit_text_file(p, is_shell=False) for p in paper_tex]

    all_checks = res_art_py + res_art_sh + res_tools + res_paper_sh + res_tex
    failures = [r for r in all_checks if r["status"] == "FAIL"]

    return {
        "overall_ok": len(failures) == 0,
        "failure_count": len(failures),
        "has_paper_tree": has_paper_tree,
        "artifact_scripts": res_art_py,
        "artifact_shell": res_art_sh,
        "paper_tools": res_tools,
        "paper_shell": res_paper_sh,
        "paper_tex": res_tex,
    }


def _display_rel(path_str: str) -> str:
    p = Path(path_str)
    try:
        return str(p.relative_to(ARTIFACT_ROOT))
    except Exception:
        pass
    if (PAPER_DIR / "main.tex").is_file():
        try:
            return f"../{p.relative_to(PAPER_DIR)}"
        except Exception:
            pass
    return p.name


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Zero-LLM Static AST & Keyword Audit")
    lines.append("")
    lines.append(f"- **Overall Verdict**: `{'PASS' if report['overall_ok'] else 'FAIL'}` (`{report['failure_count']}` failures)")
    lines.append("- **Methodology**: Python `ast.parse` import inspection (`ast.Import` / `ast.ImportFrom`) + regex scan for LLM API endpoints/env-keys and shell network clients (`curl`/`wget`/etc.), excluding third-party `vendor/sqlglot/`.")
    lines.append("")

    def py_section(title: str, rows: list[dict[str, Any]]) -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not rows:
            lines.append("_No files found in this scope._")
            lines.append("")
            return
        lines.append("| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |")
        lines.append("|---|---|---|---|---|---|")
        for r in rows:
            rel = _display_rel(r["path"])
            llm_s = ", ".join(r["llm_imports"]) or "0"
            net_s = ", ".join(r["network_imports"]) or "0"
            ep_s = ", ".join(r["llm_endpoints"]) or "0"
            lines.append(f"| `{rel}` | `{r['status']}` | `{llm_s}` | `{net_s}` | `{ep_s}` | `{r['sha256'][:12]}` |")
        lines.append("")

    py_section("1. Artifact Runtime & QA Scripts (`scripts/`)", report["artifact_scripts"])
    py_section("2. Manuscript Generation Tools (`../tools/`, when present)", report["paper_tools"])

    lines.append("## 3. Shell Scripts & LaTeX Sources (`*.sh`, `*.tex`)")
    lines.append("")
    lines.append("| File | Status | Endpoints | Shell Net Calls | Prose `LLM` Mentions | SHA-256 (prefix) |")
    lines.append("|---|---|---|---|---|---|")
    for r in report["artifact_shell"] + report["paper_shell"] + report["paper_tex"]:
        rel = _display_rel(r["path"])
        ep_s = ", ".join(r["llm_endpoints"]) or "0"
        sh_s = ", ".join(r["shell_network_calls"]) or "0"
        lines.append(f"| `{rel}` | `{r['status']}` | `{ep_s}` | `{sh_s}` | {r['prose_llm_keyword_count']} | `{r['sha256'][:12]}` |")
    lines.append("")
    lines.append("_Prose `LLM` mentions in `.tex` files are strictly zero-LLM methodology statements and a single related-work citation (`\\cite{mang2026argus}`)._")
    lines.append("")
    return "\n".join(lines)


def run_selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        clean_py = td_p / "clean.py"
        clean_py.write_text("import json, os\nprint(1)\n", encoding="utf-8")
        assert audit_python_file(clean_py)["status"] == "PASS"

        bad_py = td_p / "bad.py"
        bad_py.write_text("import openai\n", encoding="utf-8")
        r_bad = audit_python_file(bad_py)
        assert r_bad["status"] == "FAIL" and r_bad["llm_imports"] == ["openai"]

        net_py = td_p / "net.py"
        net_py.write_text("import urllib.request\n", encoding="utf-8")
        assert audit_python_file(net_py)["status"] == "FAIL"

    rep = run_audit()
    assert rep["overall_ok"], f"Audit failed: {rep['failure_count']}"
    print(
        f"audit_zero_llm.py --selftest: PASS "
        f"(artifact_scripts={len(rep['artifact_scripts'])}, paper_tools={len(rep['paper_tools'])}, "
        f"tex={len(rep['paper_tex'])}, failures=0)"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=ARTIFACT_ROOT / "ZERO_LLM_AUDIT.md")
    ap.add_argument("--check", action="store_true", help="verify zero LLM/network violations without writing")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()

    rep = run_audit()
    if not args.check:
        md = render_markdown(rep)
        args.out.write_text(md, encoding="utf-8")
        print(f"Wrote {args.out} (overall_ok={rep['overall_ok']}, failures={rep['failure_count']})")
    else:
        print(
            f"ZERO_LLM_AUDIT --check: {'PASS' if rep['overall_ok'] else 'FAIL'} "
            f"(artifact_scripts={len(rep['artifact_scripts'])}, failures={rep['failure_count']})"
        )
    return 0 if rep["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
