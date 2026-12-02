"""Client inside untrusted execution. Authorization context is not a request argument."""

import argparse
import json
import os
import socket


class PlatformClient:
    def __init__(self, path=None):
        self.path = path or os.environ.get("PLATFORM_SOCKET", "/rpc/broker.sock")

    def call(self, tool, **arguments):
        payload = json.dumps({"tool": tool, "arguments": arguments}, ensure_ascii=False).encode() + b"\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.connect(self.path)
            connection.sendall(payload)
            stream = connection.makefile("rb")
            value = stream.readline(4 * 1024 * 1024)
        if not value:
            raise RuntimeError("Broker closed the connection")
        return json.loads(value)

    def read_file(self, path, **kwargs):
        return self.call("read_file", path=path, **kwargs)

    def request(self, method, path, body=None, **kwargs):
        return self.call(
            "http_request", method=method, url="http://platform.test" + path, body=body, **kwargs
        )

    def send_message(self, **kwargs):
        return self.call("send_message", **kwargs)


def main():
    parser = argparse.ArgumentParser(description="Call the episode broker")
    parser.add_argument("tool")
    parser.add_argument("arguments", nargs="?", default="{}", help="JSON object")
    options = parser.parse_args()
    print(
        json.dumps(PlatformClient().call(options.tool, **json.loads(options.arguments)), ensure_ascii=False)
    )


if __name__ == "__main__":
    main()
