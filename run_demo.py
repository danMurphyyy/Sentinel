"""Run the whole pipeline on the simulated company, Stage 3 to the AI layer, and print the results.
Usage: python run_demo.py [--no-ai]   (the AI layer needs Ollama with qwen3:4b for the reviewer)"""
import subprocess
import sys
from pathlib import Path

COMPANY = ["company/customer-dashboard", "company/internal-analytics", "company/payment-api"]
STEPS = [
    ("Stage 3: dependency map", ["-m", "kb.stage3_demo"]),
    ("Stage 4: compromise detection", ["-m", "detect", *COMPANY, "--offline", "--json", "data/stage4_findings.json"]),
    ("Stage 5: sandbox on routed findings", ["-m", "sandbox.from_stage4"]),
    ("Stage 6: risk scoring", ["-m", "risk", "--offline", "--sandbox", "data/stage5_verdicts.json"]),
    ("Stage 7: analyst summary", ["-m", "analyst.summary"]),
    ("AI layer: colour-utils updates", ["-m", "ai.pipeline", "colour-utils", "1.2.0",
                                        "1.2.1", "1.2.1-rewritten", "1.2.1-injection", "1.3.0"]),
]


def main():
    steps = STEPS[:-1] if "--no-ai" in sys.argv else STEPS
    Path("data").mkdir(exist_ok=True)
    if not Path("data/kb.sqlite").exists():
        print("note: no knowledge base (python -m kb.collect --all builds it, ~14 min); "
              "skipping the Stage 3 printout and the KB matches")
        steps = steps[1:]
    for title, args in steps:
        print(f"\n{'=' * 78}\n{title}\n{'=' * 78}", flush=True)
        subprocess.run([sys.executable, *args])  # Stage 4 exits 1 when it finds something: not an error
    print("\nOutputs: data/risk_report.json, data/stage7_summary.md, data/ai_findings.json")


if __name__ == "__main__":
    main()
