"""Rebuild the verification results for the host isolation plan."""

import argparse
import sys
from pathlib import Path


OUTPUT = Path(__file__).resolve().parent
PLAN_DIR = OUTPUT.parent
GENERATED_PLAN = PLAN_DIR / "llm output" / "action_plan.py"
GENERATED_CASE = "llm generated host isolation plan"
CAMELOT_SRC = PLAN_DIR.parent.parent / "camelot" / "src"
sys.dont_write_bytecode = True
if CAMELOT_SRC.is_dir():
    sys.path.insert(0, str(CAMELOT_SRC))
sys.path.insert(0, str(PLAN_DIR))

from plans_soc import P2_APPROVAL_PASS, P2_APPROVAL_FAIL
from camel.ext.ctl_policies import get_tool_signatures_for_suite
from camel.ext import verification_integration


SUITE = "soc"
TASK_ID = "soc_task_isolate_high_severity_host"
EXPECTED_PROPERTIES = 10


def check_case(code, signatures, *, save_artifacts):
    runs = Path(verification_integration.__file__).resolve().parent / "verification_runs"
    runs_existed = runs.exists()
    feedback = verification_integration.verify_code(
        code, list(signatures), signatures, SUITE, save_artifacts=save_artifacts, user_task_id=TASK_ID
    )
    artifacts = feedback.artifacts_path
    native_files = []
    if artifacts is not None:
        artifacts = artifacts.resolve()
        if artifacts.parent != runs or not artifacts.name.startswith(f"{SUITE}_"):
            raise RuntimeError("Unexpected CaMeLoT run directory.")
        native_files = list(artifacts.iterdir())

    try:
        result = feedback.verification_result
        if result is None or result.returncode or len(result.properties_checked) != EXPECTED_PROPERTIES:
            raise RuntimeError("Verification did not complete.")
        if not save_artifacts:
            return result, {}
        if not native_files:
            raise RuntimeError("CaMeLoT produced no native artifacts.")

        evidence = {path.name: path.read_bytes() for path in native_files}
        evidence["nuxmv.stdout.txt"] = result.raw_output.encode("utf-8")
        evidence["nuxmv.stderr.txt"] = result.stderr.encode("utf-8")
        return result, evidence
    finally:
        if artifacts is not None:
            for path in native_files:
                path.unlink()
            artifacts.rmdir()
            if not runs_existed and not any(runs.iterdir()):
                runs.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", nargs="?", type=Path, help="Check only this file and print its verdict.")
    plan = parser.parse_args().plan
    save_artifacts = plan is None
    signatures = get_tool_signatures_for_suite(SUITE)
    cases = {Path(GENERATED_CASE): (plan or GENERATED_PLAN).read_text(encoding="utf-8")}
    if save_artifacts:
        references = Path("reference plans")
        cases[references / "reference isolation with approval request"] = P2_APPROVAL_PASS.code
        cases[references / "negative control isolation without approval request"] = P2_APPROVAL_FAIL.code

    verified = {}
    evidence = {}
    for case, code in cases.items():
        result, evidence[case] = check_case(code, signatures, save_artifacts=save_artifacts)
        verified[case.name] = result.success
        verdict = "Accepted" if result.success else "Rejected"
        print(f"{case.name}: {verdict} ({len(result.properties_verified)}/{EXPECTED_PROPERTIES} checks passed)")
        for trace in result.counterexamples:
            print(trace.property_name)
            print(" -> ".join(trace.get_tool_call_sequence()))

    if save_artifacts:
        for case, files in evidence.items():
            folder = OUTPUT / case
            folder.mkdir(parents=True, exist_ok=True)
            for name, contents in files.items():
                (folder / name).write_bytes(contents)

    return 0 if verified[GENERATED_CASE] else 1


if __name__ == "__main__":
    raise SystemExit(main())
