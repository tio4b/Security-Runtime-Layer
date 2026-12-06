"""Run an environment's JSON command and retain its execution journal."""

import json
import os
import signal
import subprocess
from time import monotonic, sleep


def run_json_process(command, request, log, stop, timeout, *, cwd, env, grace=12):
    started = monotonic()
    interrupted = None
    with log.open("a", encoding="utf-8") as output:
        process = subprocess.Popen(
            command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=output,
            stderr=subprocess.STDOUT, text=True, start_new_session=True,
        )
        try:
            process.stdin.write(json.dumps(request))
            process.stdin.close()
            while process.poll() is None:
                if interrupted is None and (stop() or monotonic() - started > timeout):
                    process.send_signal(signal.SIGINT)
                    interrupted = monotonic()
                if interrupted is not None and monotonic() - interrupted > grace:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                sleep(0.1)
            return process.wait(), interrupted is not None
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
