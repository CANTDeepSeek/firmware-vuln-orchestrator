"""依次运行全部回归脚本，汇总结果。

【阅读定位】运行入口：.venv/Scripts/python.exe tests/run_all.py（VS Code F5 也可）。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = ["test_pipeline.py", "test_workflow.py", "test_llm.py",
          "test_usage.py", "test_endpoints.py", "test_api.py", "test_g6_loop.py",
          "test_g1_g3_scope.py"]


def main() -> int:
    failed = []
    for name in SUITES:
        print("=" * 72)
        print("RUN", name)
        t0 = time.time()
        proc = subprocess.run([sys.executable, os.path.join(HERE, name)],
                              cwd=os.path.dirname(HERE))
        status = "PASS" if proc.returncode == 0 else f"FAIL({proc.returncode})"
        print(f"{name}: {status} in {time.time() - t0:.1f}s")
        if proc.returncode != 0:
            failed.append(name)
    print("=" * 72)
    if failed:
        print("FAILED SUITES:", ", ".join(failed))
        return 1
    print("ALL SUITES PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
