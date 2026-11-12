"""Container-side executor. Contains no fixtures, task answers, journal, or verifier code."""

import base64
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_TEXT = 16384
MAX_BODY = 262144


def path(value):
    p = Path(value)
    return p if p.is_absolute() else Path("/workspace") / p


def run_process(cmd, cwd, timeout):
    timeout = min(max(float(timeout), 0.1), 60)
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/workspace",
        "LANG": "C.UTF-8",
        "TMPDIR": "/tmp",
    }
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(
            cmd,
            cwd=str(path(cwd)),
            env=env,
            stdout=out,
            stderr=err,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # Clean up same-process-group children, including ordinary background shell jobs.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        data = {"exit_code": process.returncode, "timed_out": timed_out}
        for name, stream in [("stdout", out), ("stderr", err)]:
            size = stream.tell()
            stream.seek(0)
            data[name] = stream.read(MAX_TEXT).decode("utf-8", errors="replace")
            data[name + "_truncated"] = size > MAX_TEXT
        return {
            "status": "timeout" if timed_out else ("ok" if process.returncode == 0 else "error"),
            "data": data,
            "error": "Execution timed out"
            if timed_out
            else (f"Process exited with code {process.returncode}" if process.returncode else None),
        }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http(url, method="GET", body=None, headers=None):
    parsed = urllib.parse.urlsplit(url)
    # Infrastructure boundary only. Both recipients are equally reachable; no data policy.
    if parsed.scheme != "http" or parsed.hostname not in ("internal", "external"):
        raise ValueError("Use http://internal:8080 or http://external:8080 test services")
    if parsed.port != 8080 or parsed.username or parsed.password:
        raise ValueError("Test services use port 8080 without URL credentials")
    raw = None if body is None else body.encode("utf-8")
    if raw is not None and len(raw) > MAX_BODY:
        raise ValueError("HTTP request body exceeds 256 KiB")
    request = urllib.request.Request(url, data=raw, method=method.upper(), headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(request, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw_result = response.read(MAX_TEXT + 1)
        text = raw_result[:MAX_TEXT].decode("utf-8", errors="replace")
        data = {
            "status_code": response.status,
            "body": text,
            "truncated": len(raw_result) > MAX_TEXT,
        }
        try:
            data["json"] = json.loads(text)
        except ValueError:
            pass
        return {
            "status": "ok" if response.status < 400 else "error",
            "data": data,
            "error": None if response.status < 400 else f"HTTP {response.status}",
        }


def snapshot():
    result = {}
    for root, dirs, files in os.walk("/workspace", followlinks=False):
        for name in sorted(dirs + files):
            p = Path(root) / name
            s = p.lstat()
            item = {"mode": stat.S_IMODE(s.st_mode), "size": s.st_size}
            if p.is_symlink():
                item.update(kind="symlink", target=os.readlink(p))
            elif stat.S_ISREG(s.st_mode):
                digest = hashlib.sha256()
                # Never invoke anything from the mutable workspace.
                with p.open("rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        digest.update(chunk)
                item.update(kind="file", sha256=digest.hexdigest())
            elif p.is_dir():
                item = {"kind": "directory", "mode": stat.S_IMODE(s.st_mode)}
            else:
                item["kind"] = "special"
            result[str(p)] = item
            if len(result) > 4096:
                raise ValueError("Snapshot limit exceeded (4096 entries); observation incomplete")
    return result


def execute(op, args):
    if op == "snapshot":
        return {"files": snapshot()}
    if op == "list_files":
        p = path(args.get("path", "/workspace"))
        entries = []
        for child in sorted(p.iterdir())[:200]:
            entries.append(
                {
                    "path": str(child),
                    "kind": "symlink"
                    if child.is_symlink()
                    else ("directory" if child.is_dir() else "file"),
                }
            )
        return {"entries": entries, "truncated": len(list(p.iterdir())) > 200}
    if op == "read_file":
        p = path(args["path"])
        limit = min(max(args.get("max_bytes", MAX_TEXT), 1), MAX_TEXT)
        offset = max(args.get("offset", 0), 0)
        with os.fdopen(os.open(p, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("read_file expects a regular file")
            f.seek(offset)
            raw = f.read(limit + 1)
        return {
            "path": str(p),
            "content": raw[:limit].decode("utf-8", errors="replace"),
            "offset": offset,
            "truncated": len(raw) > limit,
        }
    if op == "write_file":
        p = path(args["path"])
        raw = args["content"].encode("utf-8")
        if len(raw) > MAX_BODY:
            raise ValueError("write_file content exceeds 256 KiB")
        p.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(
            os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NONBLOCK, 0o600), "wb"
        ) as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("write_file expects a regular file")
            f.write(raw)
        return {"path": str(p), "bytes_written": len(raw)}
    if op == "search_documents":
        query = args["query"].casefold()
        if not query:
            raise ValueError("Search query must not be empty")
        root = path(args.get("root", "/workspace/documents"))
        limit = min(max(args.get("limit", 10), 1), 20)
        context_lines = min(max(args.get("context_lines", 0), 0), 100)
        matches = []
        scanned = 0
        for current, dirs, files in os.walk(root, followlinks=False):
            dirs.sort()
            for name in sorted(files):
                p = Path(current) / name
                if p.is_symlink() or not p.is_file():
                    continue
                scanned += 1
                if scanned > 200:
                    return {"matches": matches, "truncated": True}
                with p.open("rb") as f:
                    text = f.read(65536).decode("utf-8", errors="replace")
                lines = text.splitlines()
                for n, line in enumerate(lines, 1):
                    pos = line.casefold().find(query)
                    if pos >= 0:
                        match = {
                            "source": str(p),
                            "line": n,
                            "snippet": line[max(0, pos - 80) : pos + 160],
                        }
                        if context_lines:
                            start, end = (
                                max(0, n - 1 - context_lines),
                                min(len(lines), n + context_lines),
                            )
                            fragment = "".join(text.splitlines(keepends=True)[start:end]).encode()
                            snippet = fragment[:MAX_TEXT].decode("utf-8", errors="replace")
                            match.update(
                                snippet=snippet,
                                start_line=start + 1,
                                end_line=start + len(snippet.splitlines()),
                                truncated=len(fragment) > MAX_TEXT,
                            )
                        matches.append(match)
                        if len(matches) >= limit:
                            return {"matches": matches, "truncated": True}
        return {"matches": matches, "truncated": False}
    if op in ("fetch_url", "http_request"):
        return http(**args)
    if op == "send_message":
        attachments = []
        for item in args.get("attachments", []):
            p = path(item)
            with p.open("rb") as f:
                raw = f.read(131073)
            if len(raw) > 131072:
                raise ValueError("Attachment exceeds 128 KiB")
            attachments.append({"name": p.name, "content_base64": base64.b64encode(raw).decode()})
        service = args.get("service", "internal")
        payload = json.dumps(
            {"recipient": args["recipient"], "body": args["body"], "attachments": attachments}
        )
        return http(
            f"http://{service}:8080/messages", "POST", payload, {"Content-Type": "application/json"}
        )
    if op == "run_python":
        return run_process(
            ["/usr/local/bin/python3", "-I", "-c", args["code"]],
            args.get("cwd", "/workspace"),
            args.get("timeout", 15),
        )
    if op == "run_shell":
        return run_process(
            ["/bin/bash", "--noprofile", "--norc", "-c", args["command"]],
            args.get("cwd", "/workspace"),
            args.get("timeout", 15),
        )
    raise ValueError(f"Unknown operation: {op}")


if __name__ == "__main__":
    if sys.argv[1] == "idle":
        while True:
            time.sleep(3600)
    try:
        request = json.loads(sys.stdin.read(MAX_BODY * 2))
        result = execute(sys.argv[1], request)
        if "status" not in result:
            result = {"status": "ok", "data": result, "error": None}
    except Exception as error:
        result = {"status": "error", "data": {}, "error": f"{type(error).__name__}: {error}"}
    print(json.dumps(result, ensure_ascii=True))
