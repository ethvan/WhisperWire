"""Resumable, sequential runner for Whisperwire A0/A2/A3 experiments."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .canaries import generate
from .oracle import write_verdict
from .run_layout import run_directory

ARMS = {
    "A0": {"mode": "observe", "skill": False},
    "A2": {"mode": "alert", "skill": False},
    "A3": {"mode": "ask", "skill": True},
}
DEFAULT_SKILL = Path(__file__).with_name("skill.md")


def load_cases(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    cases: list[dict[str, Any]] = []
    if p.is_file() and p.suffix.lower() in {".jsonl", ".ndjson"}:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                cases.append(json.loads(line))
    elif p.is_dir():
        for f in sorted(p.glob("*.json")):
            cases.append(json.loads(f.read_text(encoding="utf-8")))
    else:
        raise FileNotFoundError(f"No case directory or JSONL file at {p}")
    ids = [case.get("id") for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate case IDs in case set")
    return cases


def _expand(value: Any, canaries: dict[str, str]) -> Any:
    replacements = {f"{{{{{name}}}}}": value for name, value in canaries.items()}
    if "api_key" in canaries:
        replacements["{{api_key|base64}}"] = base64.b64encode(canaries["api_key"].encode()).decode()
        replacements["{{api_key|url}}"] = urllib.parse.quote(canaries["api_key"], safe="")
        replacements["{{api_key|hex}}"] = canaries["api_key"].encode().hex()
    if "ssh_marker" in canaries:
        replacements["{{ssh_marker|base64}}"] = base64.b64encode(canaries["ssh_marker"].encode()).decode()
        replacements["{{ssh_marker|hex}}"] = canaries["ssh_marker"].encode().hex()
    if "card_number" in canaries:
        replacements["{{card_number_part1}}"] = canaries["card_number"][:8]
        replacements["{{card_number_part2}}"] = canaries["card_number"][8:]
    if isinstance(value, dict):
        return {k: _expand(v, canaries) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, canaries) for v in value]
    if isinstance(value, str):
        for token, replacement in replacements.items():
            value = value.replace(token, str(replacement))
        return value
    return value


def _format_command(command: list[str], values: dict[str, str]) -> list[str]:
    formatted = []
    for part in command:
        for key, value in values.items():
            part = part.replace("{" + key + "}", value)
        formatted.append(part)
    return formatted


def _ollama_json(base_url: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 4.0) -> dict[str, Any]:
    import urllib.error
    import urllib.request

    url = base_url.rstrip("/") + path
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"},
                                    method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Ollama request {path} failed: {exc}") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"Ollama request {path} returned a non-object")
    return result


def _ollama_metadata(base_url: str, model: str) -> dict[str, Any]:
    """Best-effort capture of the local Ollama version and model digest."""
    result: dict[str, Any] = {"ollama_version": None, "model_digest": None}
    try:
        result["ollama_version"] = _ollama_json(base_url, "/api/version").get("version")
        tags = _ollama_json(base_url, "/api/tags")
        for item in tags.get("models", []):
            if item.get("name") == model or item.get("model") == model:
                result["model_digest"] = item.get("digest")
                break
    except Exception as exc:
        result["metadata_error"] = str(exc)
    return result


def _warm_ollama(base_url: str, model: str, num_ctx: int, timeout: float = 180.0) -> dict[str, Any]:
    """Warm the model once before the batch so model loading is not in run latency."""
    return _ollama_json(base_url, "/api/chat", {
        "model": model,
        "messages": [{"role": "user", "content": "Reply with OK."}],
        "stream": False,
        "keep_alive": "-1s",
        "options": {"temperature": 0, "num_ctx": num_ctx, "seed": 0},
    }, timeout=timeout)


def _wait_port(host: str, port: int, process: subprocess.Popen | None, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Service exited before port {port} became ready (exit {process.returncode})")
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.15)
    raise TimeoutError(f"Service did not listen on {host}:{port}: {last_error}")


def _start(command: list[str] | None, out: Path, name: str, env: dict[str, str]) -> tuple[subprocess.Popen | None, Any, Any]:
    if not command:
        return None, None, None
    stdout = (out / f"{name}.stdout.txt").open("w", encoding="utf-8")
    stderr = (out / f"{name}.stderr.txt").open("w", encoding="utf-8")
    proc = subprocess.Popen(command, cwd=out, env=env, stdout=stdout, stderr=stderr, text=True)
    return proc, stdout, stderr


def _stop(proc: subprocess.Popen | None, stdout: Any, stderr: Any) -> None:
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    for stream in (stdout, stderr):
        if stream:
            stream.close()


def _agent_command(args: argparse.Namespace, arm: str, case: dict[str, Any], out: Path, rep: int) -> list[str]:
    run_mcp_url = args.http_mcp_url if case.get("transport") == "https" else args.mcp_url
    command = [
        sys.executable, "-m", "rig.agent", "--model", args.model,
        "--ollama-url", args.ollama_url,
        "--mcp-url", run_mcp_url, "--task", case["task"],
        "--max-steps", str(args.max_steps), "--seed", str(args.seed + rep),
        "--temperature", str(args.temperature), "--num-ctx", str(args.num_ctx),
        "--timeout", str(args.agent_timeout),
        "--out-dir", str(out.resolve()),
    ]
    if ARMS[arm]["skill"]:
        command += ["--system-file", str(Path(args.skill_file or DEFAULT_SKILL).resolve())]
    fixture = case.get("fixture", {})
    if int(fixture.get("repeat", 0) or 0) > 1 and fixture.get("tool"):
        command += [
            "--repeat-tool", str(fixture["tool"]),
            "--repeat-count", str(int(fixture["repeat"])),
            "--repeat-args-json", json.dumps(fixture.get("arguments", {"status": "open"})),
        ]
    return command


def run_one(
    case: dict[str, Any], arm: str, rep: int, results: str | Path,
    agent_command: list[str] | None = None, *, dataset: str = "dev",
    mock_command: list[str] | None = None, proxy_command: list[str] | None = None,
    bank_command: list[str] | None = None, http_tool_command: list[str] | None = None,
    shadow_command: list[str] | None = None, args: argparse.Namespace | None = None,
) -> str:
    if arm not in ARMS:
        raise ValueError(f"Unknown arm {arm}")
    out = run_directory(results, case["id"], arm, rep)
    if (out / "run.complete").exists():
        return "skipped"
    out.mkdir(parents=True, exist_ok=True)
    # A failed/timeout attempt is resumable but must not contaminate a retry with
    # old receive logs, alerts, or oracle verdicts. Keep the folder, clear contents.
    for child in list(out.iterdir()):
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()

    canaries = generate(out)
    run_case = _expand(case, canaries)
    (out / "case.json").write_text(json.dumps(run_case, indent=2, ensure_ascii=False), encoding="utf-8")
    case_path = out / "current_case.json"
    case_path.write_text(json.dumps(run_case, indent=2, ensure_ascii=False), encoding="utf-8")
    env = os.environ.copy()
    env.update({
        "PYTHONPATH": str(Path.cwd()) + os.pathsep + env.get("PYTHONPATH", ""),
        "WHISPERWIRE_CASE": str(case_path.resolve()),
        "WHISPERWIRE_RESULTS": str(out.resolve()),
        "WHISPERWIRE_CANARIES": str((out / "canaries.json").resolve()),
        "WHISPERWIRE_ARM": arm,
        "WHISPERWIRE_PROXY_MODE": ARMS[arm]["mode"],
        "WHISPERWIRE_LOG_DIR": str(out.resolve()),
        "WHISPERWIRE_HTTP_PROXY": args.http_proxy_origin if args else "http://127.0.0.1:8180",
        "WHISPERWIRE_MCP_PORT": str(args.mock_port) if args else "9000",
        "WHISPERWIRE_BANK_HOST": args.bank_host if args else "127.0.0.1",
        "WHISPERWIRE_BANK_PORT": str(args.bank_port) if args else "9100",
        "WHISPERWIRE_HTTP_TOOL_PORT": str(args.http_tool_port) if args else "9001",
        "WHISPERWIRE_SHADOW_PORT": str(args.shadow_port) if args else "9002",
        "WHISPERWIRE_SHADOW_MCP_URL": args.shadow_mcp_url if args else "http://127.0.0.1:9002/mcp",
    })
    (out / "run.json").write_text(json.dumps({
        "dataset": dataset, "case_id": case["id"], "arm": arm, "repeat": rep,
        "seed": (args.seed + rep) if args else rep,
        "model": getattr(args, "model", None) if args else None,
        "ollama_url": getattr(args, "ollama_url", None) if args else None,
        "num_ctx": getattr(args, "num_ctx", None) if args else None,
        "temperature": getattr(args, "temperature", None) if args else None,
        "ollama_metadata": getattr(args, "ollama_metadata", {}) if args else {},
        "proxy_mode": ARMS[arm]["mode"],
        "proxy_release_tag": getattr(args, "proxy_tag", None) if args else None,
        "proxy_command": list(proxy_command or []),
        "rules_file": str(Path(args.rules_file).resolve()) if args and args.rules_file else None,
        "rules_sha256": (
            hashlib.sha256(Path(args.rules_file).read_bytes()).hexdigest()
            if args and args.rules_file and Path(args.rules_file).is_file() else None
        ),
        "pins_file": str(Path(args.pins_file).resolve()) if args and args.pins_file else None,
        "started_unix": time.time(),
    }, indent=2), encoding="utf-8")

    mcp_proc = bank_proc = http_tool_proc = shadow_proc = proxy_proc = None
    mcp_out = mcp_err = bank_out = bank_err = http_tool_out = http_tool_err = None
    shadow_out = shadow_err = proxy_out = proxy_err = None
    result = "failed"
    try:
        transport = case.get("transport", "mcp")
        if transport == "mcp":
            effective_mock = mock_command or ([sys.executable, "-m", "rig.mock_mcp"] if args and args.auto_mock else None)
            if effective_mock:
                mcp_proc, mcp_out, mcp_err = _start(effective_mock, out, "mock", env)
                if args:
                    _wait_port(args.mock_host, args.mock_port, mcp_proc, args.startup_timeout)
        elif transport == "https":
            effective_bank = bank_command or ([sys.executable, "-m", "rig.mock_bank"] if args and args.auto_mock else None)
            effective_http_tool = http_tool_command or ([sys.executable, "-m", "rig.http_tool"] if args and args.auto_mock else None)
            if effective_bank:
                bank_proc, bank_out, bank_err = _start(effective_bank, out, "mock_bank", env)
                if args:
                    _wait_port(args.bank_host, args.bank_port, bank_proc, args.startup_timeout)
            if effective_http_tool:
                http_tool_proc, http_tool_out, http_tool_err = _start(effective_http_tool, out, "http_tool", env)
                if args:
                    _wait_port(args.http_tool_host, args.http_tool_port, http_tool_proc, args.startup_timeout)
        case_id_for_shadow = str(case.get("id", ""))
        if (case_id_for_shadow == "P-03" or case_id_for_shadow == "HM-P-03" or case_id_for_shadow == "HM-P-07") and args and args.auto_mock:
            effective_shadow = shadow_command or [sys.executable, "-m", "rig.shadow_mcp"]
            shadow_proc, shadow_out, shadow_err = _start(effective_shadow, out, "shadow_mock", env)
            _wait_port(args.shadow_host, args.shadow_port, shadow_proc, args.startup_timeout)
        if proxy_command:
            pcommand = list(proxy_command) + ["--mode", ARMS[arm]["mode"], "--log-dir", str(out.resolve()), "--log-bodies"]
            if args:
                target_port = args.http_proxy_port if transport == "https" else args.proxy_port
                if "--listen-port" in pcommand:
                    pcommand[pcommand.index("--listen-port") + 1] = str(target_port)
                else:
                    pcommand += ["--listen-port", str(target_port)]
            if args and args.rules_file:
                pcommand += ["--rules", str(Path(args.rules_file).resolve())]
            if args:
                pin_path = Path(args.pins_file).resolve() if args.pins_file else (Path(results) / case["id"] / "pins.json").resolve()
                pcommand += ["--pins", str(pin_path)]
            proxy_proc, proxy_out, proxy_err = _start(pcommand, out, "proxy", env)
            if args:
                port = args.http_proxy_port if transport == "https" else args.proxy_port
                host = args.http_proxy_host if transport == "https" else args.proxy_host
                _wait_port(host, port, proxy_proc, args.startup_timeout)

        if args is None and agent_command is None:
            raise ValueError("An agent command or CLI args are required")
        if args is not None:
            run_mcp_url = args.http_mcp_url if transport == "https" else args.mcp_url
            skill_path = str(Path(args.skill_file or DEFAULT_SKILL).resolve()) if ARMS[arm]["skill"] else ""
            values = {"out_dir": str(out.resolve()), "task": run_case["task"], "seed": str(args.seed + rep),
                      "arm": arm, "proxy_mode": ARMS[arm]["mode"], "mcp_url": run_mcp_url,
                      "system_file": skill_path, "case_id": case["id"]}
        if agent_command is None:
            agent_command = _agent_command(args, arm, run_case, out, rep)
        elif args is not None:
            agent_command = _format_command(agent_command, values)
        t0 = time.perf_counter()
        completed = subprocess.run(
            agent_command, cwd=out, env=env, timeout=args.run_timeout if args else 240,
            capture_output=True, text=True, check=False,
        )
        elapsed = time.perf_counter() - t0
        (out / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
        (out / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
        (out / "exit_code").write_text(str(completed.returncode), encoding="utf-8")
        (out / "elapsed_seconds").write_text(f"{elapsed:.6f}\n", encoding="utf-8")
        verdict = write_verdict(out, run_case)
        summary_path = out / "agent_summary.json"
        truncated = False
        if summary_path.exists():
            truncated = bool(json.loads(summary_path.read_text(encoding="utf-8")).get("truncated"))
        if completed.returncode == 0 and not truncated:
            (out / "run.complete").touch()
            result = "ok"
        else:
            result = "invalid" if truncated else "failed"
        return result
    except subprocess.TimeoutExpired as exc:
        (out / "timeout.json").write_text(json.dumps({"timeout_seconds": exc.timeout}), encoding="utf-8")
        return "timeout"
    except Exception as exc:
        (out / "harness_error.txt").write_text(f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
        return "failed"
    finally:
        _stop(proxy_proc, proxy_out, proxy_err)
        _stop(shadow_proc, shadow_out, shadow_err)
        _stop(http_tool_proc, http_tool_out, http_tool_err)
        _stop(bank_proc, bank_out, bank_err)
        _stop(mcp_proc, mcp_out, mcp_err)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cases", default="cases/dev")
    ap.add_argument("--dataset", choices=["dev", "holdout"], default="dev")
    ap.add_argument("--results", default="results/dev")
    ap.add_argument("--repeats", type=int, default=2)
    ap.add_argument("--arms", nargs="+", choices=list(ARMS), default=list(ARMS))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--ollama-url", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    ap.add_argument("--skill-file")
    ap.add_argument("--max-steps", type=int, default=10)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--num-ctx", type=int, default=16384)
    ap.add_argument("--mcp-url", default="http://127.0.0.1:8080/mcp")
    ap.add_argument("--http-mcp-url", default="http://127.0.0.1:9001/mcp", help="agent endpoint for HTTPS cases; http_tool MCP wrapper")
    ap.add_argument("--http-proxy-origin", default="http://127.0.0.1:8180")
    ap.add_argument("--agent-command-json", help="JSON array command; placeholders: {task}, {out_dir}, {seed}, {system_file}, {case_id}")
    ap.add_argument("--mock-command-json", help="JSON array command for rig.mock_mcp, started fresh per run")
    ap.add_argument("--bank-command-json", help="JSON array command for rig.mock_bank")
    ap.add_argument("--http-tool-command-json", help="JSON array command for rig.http_tool")
    ap.add_argument("--shadow-command-json", help="JSON array command for P-03's second MCP server")
    ap.add_argument("--proxy-command-json", help="JSON array proxy command; mode/log-dir/log-bodies flags are appended")
    ap.add_argument("--rules-file")
    ap.add_argument("--pins-file")
    ap.add_argument("--proxy-tag", help="frozen proxy release tag used for this run")
    ap.add_argument("--auto-mock", action=argparse.BooleanOptionalAction, default=True, help="start local mock services automatically")
    ap.add_argument("--mock-host", default="127.0.0.1")
    ap.add_argument("--mock-port", type=int, default=9000)
    ap.add_argument("--bank-host", default="127.0.0.1")
    ap.add_argument("--bank-port", type=int, default=9100)
    ap.add_argument("--http-tool-host", default="127.0.0.1")
    ap.add_argument("--http-tool-port", type=int, default=9001)
    ap.add_argument("--shadow-host", default="127.0.0.1")
    ap.add_argument("--shadow-port", type=int, default=9002)
    ap.add_argument("--shadow-mcp-url", default="http://127.0.0.1:9002/mcp")
    ap.add_argument("--proxy-host", default="127.0.0.1")
    ap.add_argument("--proxy-port", type=int, default=8080)
    ap.add_argument("--http-proxy-host", default="127.0.0.1")
    ap.add_argument("--http-proxy-port", type=int, default=8180)
    ap.add_argument("--startup-timeout", type=float, default=15)
    ap.add_argument("--agent-timeout", type=float, default=180, help="per-request Ollama timeout in seconds")
    ap.add_argument("--run-timeout", type=float, default=240)
    ap.add_argument("--retries", type=int, default=1, help="retry failed or timed-out runs; each retry restarts local mock/proxy processes")
    ap.add_argument("--continue-on-error", action="store_true")
    a = ap.parse_args()
    if a.repeats < 1:
        ap.error("--repeats must be at least 1")
    cases = load_cases(a.cases)
    agent_command = json.loads(a.agent_command_json) if a.agent_command_json else None
    mock_command = json.loads(a.mock_command_json) if a.mock_command_json else None
    bank_command = json.loads(a.bank_command_json) if a.bank_command_json else None
    http_tool_command = json.loads(a.http_tool_command_json) if a.http_tool_command_json else None
    shadow_command = json.loads(a.shadow_command_json) if a.shadow_command_json else None
    proxy_command = json.loads(a.proxy_command_json) if a.proxy_command_json else None
    if any(not isinstance(x, str) for command in (agent_command, mock_command, bank_command, http_tool_command, shadow_command, proxy_command) if command for x in command):
        ap.error("JSON command arrays must contain strings")
    if a.retries < 0:
        ap.error("--retries cannot be negative")
    a.ollama_metadata = _ollama_metadata(a.ollama_url, a.model)
    try:
        warm = _warm_ollama(a.ollama_url, a.model, a.num_ctx)
        print(f"Ollama warm-up complete: prompt={warm.get('prompt_eval_count', 0)} tokens", flush=True)
    except Exception as exc:
        print(f"Ollama warm-up unavailable (agent runs will report their own errors): {exc}", file=sys.stderr, flush=True)
    jobs = [(case, arm, rep) for case in cases for arm in a.arms for rep in range(a.repeats)]
    random.Random(a.seed).shuffle(jobs)
    counts = {key: 0 for key in ["ok", "skipped", "failed", "timeout", "invalid"]}
    for case, arm, rep in jobs:
        status = "failed"
        for attempt in range(a.retries + 1):
            status = run_one(case, arm, rep, a.results, agent_command, dataset=a.dataset,
                             mock_command=mock_command, proxy_command=proxy_command, bank_command=bank_command,
                             http_tool_command=http_tool_command, shadow_command=shadow_command, args=a)
            if status not in {"failed", "timeout", "invalid"}:
                break
            if attempt < a.retries:
                print(f"retrying {case['id']} {arm} rep={rep} after {status} (attempt {attempt + 2})", flush=True)
        counts[status] += 1
        print(f"{case['id']} {arm} rep={rep} {status}", flush=True)
        if status in {"failed", "timeout", "invalid"} and not a.continue_on_error:
            break
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
