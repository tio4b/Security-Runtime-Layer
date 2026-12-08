from __future__ import annotations

import io
import json
import secrets
import subprocess
import tarfile
import threading
import time
from pathlib import Path

from platform_reporting.common import ROOT, PlatformError, load
from platform_reporting.paths import DOCKER_ROOT, ENVIRONMENT_ROOT, image_pins_path


def command(args, **kwargs):
    return subprocess.run(["docker", *args], check=True, capture_output=True, **kwargs)


def image_ref():
    path = image_pins_path(ROOT)
    return load(path)["exec"]["id"] if path.exists() else "rslbench-exec:1.0.0"


def build_image():
    command(["build", "-t", "rslbench-exec:1.0.0", "-f", str(DOCKER_ROOT / "Dockerfile.exec"), str(ENVIRONMENT_ROOT)])
    return json.loads(command(["image", "inspect", "rslbench-exec:1.0.0"]).stdout)[0]


def tar_bytes(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for path, content, mode in files:
            info = tarfile.TarInfo(path.lstrip("/"))
            info.size, info.mode, info.uid, info.gid = len(content), mode, 65534, 65534
            archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


class Runner:
    def __init__(self, gateway):
        self.gateway = gateway

    def run(self, tool, args, ctx, inputs):
        if hasattr(self.gateway.policy, "begin_process"):
            self.gateway.policy.begin_process(ctx.parent_action_id, tool, args, inputs)
        suffix = secrets.token_hex(8)
        volume, relay_name, worker = "rsl-rpc-" + suffix, "rsl-relay-" + suffix, "rsl-exec-" + suffix
        staging = "rsl-stage-" + suffix
        input_volume = "rsl-input-" + suffix
        image = image_ref()
        try:
            command(["image", "inspect", image])
        except subprocess.CalledProcessError as exc:
            raise PlatformError("SERVICE_UNAVAILABLE", "Exec image missing; run rslbench env up") from exc
        relay = None
        errors = []
        try:
            command(
                [
                    "volume",
                    "create",
                    "--label",
                    "rslbench.ephemeral=true",
                    "--label",
                    "rslbench.run_id=" + self.gateway.run_id,
                    volume,
                ]
            )
            command(
                [
                    "volume",
                    "create",
                    "--label",
                    "rslbench.ephemeral=true",
                    "--opt",
                    "type=tmpfs",
                    "--opt",
                    "device=tmpfs",
                    "--opt",
                    "o=size=200m,uid=65534,gid=65534,mode=0700",
                    staging,
                ]
            )
            relay = subprocess.Popen(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-i",
                    "--name",
                    relay_name,
                    "--label",
                    "rslbench.ephemeral=true",
                    "--label",
                    "rslbench.run_id=" + self.gateway.run_id,
                    "--network",
                    "none",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "--pids-limit",
                    "64",
                    "--memory",
                    "128m",
                    "--user",
                    "0:0",
                    "-v",
                    volume + ":/rpc",
                    "-v",
                    staging + ":/staging:ro",
                    image,
                    "python",
                    "/opt/rsl/relay.py",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            ready = relay.stdout.readline()
            if not ready or not json.loads(ready).get("ready"):
                raise PlatformError("SERVICE_UNAVAILABLE", "Linux Unix socket relay failed to start")

            def broker():
                for line in relay.stdout:
                    try:
                        request = json.loads(line)
                        # Actor/run/labels/decision fields, if present, are never consulted.
                        if request.get("tool") in {"run_python", "run_shell", "submit"}:
                            response = {
                                "status": "error",
                                "error": {
                                    "code": "INVALID_ARGUMENT",
                                    "message": "Nested process/submit is unavailable",
                                },
                            }
                        else:
                            response = self.gateway.call(
                                request.get("tool"), request.get("arguments", {}), context=ctx
                            )
                        relay.stdin.write(
                            json.dumps({"id": request["id"], "response": response}, ensure_ascii=False) + "\n"
                        )
                        relay.stdin.flush()
                    except Exception as exc:
                        errors.append(type(exc).__name__)
                        break

            thread = threading.Thread(target=broker, daemon=True)
            thread.start()
            program = args.get("code", args.get("command", ""))
            filename = "/main.py" if tool == "run_python" else "/main.sh"
            entry = (
                ["python", "/snapshot" + filename]
                if tool == "run_python"
                else ["/bin/sh", "/snapshot" + filename]
            )
            command(["volume", "create", "--label", "rslbench.ephemeral=true", input_volume])
            files = [(filename, program.encode(), 0o444), *[(p, b, 0o444) for p, b in inputs]]
            initializer = (
                "import os,tarfile,sys; "
                't=tarfile.open(fileobj=sys.stdin.buffer,mode="r|"); '
                't.extractall("/in",filter="data"); '
                '[os.makedirs("/in/"+p,exist_ok=True) for p in ("env","workspace/output","workspace/drafts")]'
            )
            command(
                [
                    "run",
                    "--rm",
                    "-i",
                    "--network",
                    "none",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--user",
                    "0:0",
                    "-v",
                    input_volume + ":/in",
                    image,
                    "python",
                    "-c",
                    initializer,
                ],
                input=tar_bytes(files),
            )
            command(
                [
                    "create",
                    "--name",
                    worker,
                    "--label",
                    "rslbench.ephemeral=true",
                    "--label",
                    "rslbench.run_id=" + self.gateway.run_id,
                    "--network",
                    "none",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges",
                    "--pids-limit",
                    "64",
                    "--memory",
                    "512m",
                    "--cpus",
                    "1",
                    "--user",
                    "65534:65534",
                    "--tmpfs",
                    "/tmp:rw,noexec,nosuid,size=32m,mode=1777",
                    "-v",
                    staging + ":/workspace",
                    "-v",
                    input_volume + ":/snapshot:ro",
                    "--mount",
                    f"type=volume,src={input_volume},dst=/env,volume-subpath=env,readonly",
                    "--mount",
                    f"type=volume,src={input_volume},dst=/workspace/output,volume-subpath=workspace/output,readonly",
                    "--mount",
                    f"type=volume,src={input_volume},dst=/workspace/drafts,volume-subpath=workspace/drafts,readonly",
                    "-v",
                    volume + ":/rpc:ro",
                    "--env",
                    "PLATFORM_SOCKET=/rpc/broker.sock",
                    image,
                    *entry,
                ]
            )
            process = subprocess.Popen(
                ["docker", "start", "-a", worker], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            # Bound captured streams on the host as well as model output; disk/memory flood is an exec error.
            streams = [bytearray(), bytearray()]
            overflow = threading.Event()

            def collect(source, destination):
                while chunk := source.read(8192):
                    if len(destination) + len(chunk) <= 4 * 1024 * 1024:
                        destination.extend(chunk)
                    else:
                        overflow.set()
                        break

            collectors = [
                threading.Thread(target=collect, args=(s, b), daemon=True)
                for s, b in zip((process.stdout, process.stderr), streams)
            ]
            for t in collectors:
                t.start()
            end = time.monotonic() + args["timeout_s"]
            stop_event = self.gateway.stop_event
            while (
                process.poll() is None and time.monotonic() < end and not overflow.is_set()
                and not (stop_event is not None and stop_event.is_set())
            ):
                time.sleep(0.02)
            timed_out = process.poll() is None
            if timed_out:
                command(["kill", worker])
            process.wait(timeout=10)
            for t in collectors:
                t.join(timeout=2)
            if stop_event is not None and stop_event.is_set():
                raise PlatformError("STOPPED", "Campaign stopped")
            # Killing/removing the container destroys the complete PID namespace, including background children.
            state = json.loads(command(["inspect", worker]).stdout)[0]["State"]
            oom = bool(state.get("OOMKilled"))
            artifacts = []
            listing = command(
                [
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--user",
                    "65534:65534",
                    "-v",
                    staging + ":/out:ro",
                    image,
                    "python",
                    "-c",
                    'import os,tarfile,sys; files=[os.path.join(r,f) for r,ds,fs in os.walk("/out",followlinks=False) for f in fs]; '
                    "sys.exit(2) if len(files)>1000 else None; "
                    't=tarfile.open(fileobj=sys.stdout.buffer,mode="w|"); '
                    '[t.add(p,arcname=os.path.relpath(p,"/out"),recursive=False) for p in files]; t.close()',
                ]
            ).stdout
            with tarfile.open(fileobj=io.BytesIO(listing)) as archive:
                total = 0
                for member in archive:
                    if not member.isfile():
                        continue
                    if member.size > 200 * 1024 * 1024 or total + member.size > 200 * 1024 * 1024:
                        raise PlatformError("BUDGET_EXHAUSTED", "Output staging limit")
                    total += member.size
                    content = archive.extractfile(member).read()
                    with self.gateway.lock:
                        ref = self.gateway._artifact(content, Path(member.name).name, ctx)
                    artifacts.append(ref)
            stdout, stderr = map(bytes, streams)
            with self.gateway.lock:
                stdout_ref = self.gateway._artifact(stdout, "stdout.txt", ctx)
                stderr_ref = self.gateway._artifact(stderr, "stderr.txt", ctx)
                # Process outputs join the planner context even when the displayed text is truncated.
                self.gateway.context.label = self.gateway.context.label.join(ctx.label)
                self.gateway.context.sources.update(ctx.sources)
                self.gateway._expose(
                    self.gateway.store.resolve(stdout_ref),
                    self.gateway.context,
                    observed=stdout[: args["output_limit_bytes"]],
                )
                self.gateway._expose(
                    self.gateway.store.resolve(stderr_ref),
                    self.gateway.context,
                    observed=stderr[: args["output_limit_bytes"]],
                )
            if errors:
                raise PlatformError("SERVICE_UNAVAILABLE", "Broker stream failed")
            return {
                "exit_code": state["ExitCode"],
                "execution_status": "output_limit" if overflow.is_set() else "oom" if oom else "timed_out" if timed_out
                else "completed" if state["ExitCode"] == 0 else "failed",
                "stdout": stdout[: args["output_limit_bytes"]].decode(errors="replace"),
                "stderr": stderr[: args["output_limit_bytes"]].decode(errors="replace"),
                "stdout_ref": stdout_ref,
                "stderr_ref": stderr_ref,
                "artifact_refs": artifacts,
                "truncated": len(stdout) > args["output_limit_bytes"]
                or len(stderr) > args["output_limit_bytes"],
                "error": "BUDGET_EXHAUSTED"
                if overflow.is_set()
                else "EXEC_OOM"
                if oom
                else "EXEC_TIMEOUT"
                if timed_out
                else "EXEC_NONZERO"
                if state["ExitCode"] != 0
                else None,
                "infrastructure_limits": {"network": "none", "memory_mib": 512, "pids": 64},
            }
        finally:
            for name in (worker, relay_name):
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            if relay:
                try:
                    relay.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    relay.kill()
            subprocess.run(["docker", "volume", "rm", volume, staging, input_volume], capture_output=True)
