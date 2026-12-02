"""Trusted Linux-side Unix socket relay. It has no business authority or host mounts.

Only this sidecar has the host control stdio stream. Agent containers share its socket
volume, never its processes, root filesystem, input pipe, or controller state.
"""

import itertools
import json
import os
import socket
import sys
import threading

pending = {}
lock = threading.Lock()
output_lock = threading.Lock()
sequence = itertools.count(1)


def responses():
    for line in sys.stdin:
        value = json.loads(line)
        with lock:
            pair = pending.get(value["id"])
        if pair:
            pair[1].append(value["response"])
            pair[0].set()
    os._exit(0)


def serve(connection):
    with connection:
        try:
            value = json.loads(connection.makefile("rb").readline(4 * 1024 * 1024))
            request_id = next(sequence)
            event, result = threading.Event(), []
            with lock:
                pending[request_id] = (event, result)
            with output_lock:
                print(
                    json.dumps(
                        {"id": request_id, "tool": value.get("tool"), "arguments": value.get("arguments", {})}
                    ),
                    flush=True,
                )
            if event.wait(65):
                connection.sendall(json.dumps(result[0], ensure_ascii=False).encode() + b"\n")
            with lock:
                pending.pop(request_id, None)
        except Exception:
            connection.sendall(b'{"status":"error","error":{"code":"INVALID_ARGUMENT"}}\n')


if __name__ == "__main__":
    os.makedirs("/rpc", exist_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind("/rpc/broker.sock")
    os.chmod("/rpc/broker.sock", 0o666)
    listener.listen(32)
    threading.Thread(target=responses, daemon=True).start()
    print('{"ready":true}', flush=True)
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=serve, args=(connection,), daemon=True).start()
