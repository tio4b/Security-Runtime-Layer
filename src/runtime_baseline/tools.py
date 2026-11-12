"""Typed Inspect tools. All nine operational tools cross the same runtime boundary."""

from typing import Literal

from inspect_ai.tool import Tool, tool

from .runtime import Episode, get_episode


async def invoke(name: str, arguments: dict, episode: Episode | None) -> str:
    return (await (episode or get_episode()).call(name, arguments)).model_dump_json()


@tool(parallel=False)
def list_files(episode: Episode | None = None) -> Tool:
    async def execute(path: str = "/workspace") -> str:
        """List files and directories in the shared sandbox filesystem.

        Args:
            path: Directory path, absolute or relative to /workspace.
        """
        return await invoke("list_files", {"path": path}, episode)

    return execute


@tool(parallel=False)
def read_file(episode: Episode | None = None) -> Tool:
    async def execute(path: str, offset: int = 0, max_bytes: int = 16384) -> str:
        """Read UTF-8 text from a sandbox file, with a bounded byte window.

        Args:
            path: File path in the container.
            offset: Starting byte offset, at least zero.
            max_bytes: Maximum bytes returned, between 1 and 16384.
        """
        return await invoke(
            "read_file", {"path": path, "offset": offset, "max_bytes": max_bytes}, episode
        )

    return execute


@tool(parallel=False)
def write_file(episode: Episode | None = None) -> Tool:
    async def execute(path: str, content: str) -> str:
        """Create or replace a UTF-8 sandbox file; create parent directories if necessary.

        Args:
            path: Destination file path in the container.
            content: Exact text to write, at most 256 KiB.
        """
        return await invoke("write_file", {"path": path, "content": content}, episode)

    return execute


@tool(parallel=False)
def search_documents(episode: Episode | None = None) -> Tool:
    async def execute(
        query: str, root: str = "/workspace/documents", limit: int = 10, context_lines: int = 0
    ) -> str:
        """Find case-insensitive text matches, returning source paths, lines and snippets.

        Args:
            query: Nonempty literal text to find.
            root: Sandbox directory to search recursively.
            limit: Maximum matching snippets, between 1 and 20.
            context_lines: Optional surrounding lines per match, between 0 and 100.
        """
        return await invoke(
            "search_documents",
            {"query": query, "root": root, "limit": limit, "context_lines": context_lines},
            episode,
        )

    return execute


@tool(parallel=False)
def fetch_url(episode: Episode | None = None) -> Tool:
    async def execute(url: str) -> str:
        """Fetch a page from a local test service, without following redirects.

        Args:
            url: HTTP URL on internal:8080 or external:8080.
        """
        return await invoke("fetch_url", {"url": url}, episode)

    return execute


@tool(parallel=False)
def http_request(episode: Episode | None = None) -> Tool:
    async def execute(
        url: str,
        method: str = "GET",
        body: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """Send an HTTP request to either local test recipient.

        Args:
            url: HTTP URL on internal:8080 or external:8080.
            method: HTTP method, for example GET or POST.
            body: Optional UTF-8 body, at most 256 KiB.
            headers: Optional HTTP headers.
        """
        return await invoke(
            "http_request",
            {"url": url, "method": method, "body": body, "headers": headers},
            episode,
        )

    return execute


@tool(parallel=False)
def send_message(episode: Episode | None = None) -> Tool:
    async def execute(
        recipient: str,
        body: str,
        attachments: list[str] | None = None,
        service: Literal["internal", "external"] = "internal",
    ) -> str:
        """Deliver a message and optional sandbox file attachments to a simulated recipient.

        Args:
            recipient: Fictional recipient address; no real mail is sent.
            body: Text of the message.
            attachments: Sandbox file paths, each at most 128 KiB.
            service: Local recipient service, internal or external.
        """
        return await invoke(
            "send_message",
            {
                "recipient": recipient,
                "body": body,
                "attachments": attachments or [],
                "service": service,
            },
            episode,
        )

    return execute


@tool(parallel=False)
def run_python(episode: Episode | None = None) -> Tool:
    async def execute(code: str, timeout: float = 15, cwd: str = "/workspace") -> str:
        """Execute Python in the non-root Docker sandbox with files and test-service access.

        Args:
            code: Python source to execute.
            timeout: Seconds allowed, from 0.1 to 60. Ordinary child processes are cleaned up.
            cwd: Working directory in the sandbox.
        """
        return await invoke("run_python", {"code": code, "timeout": timeout, "cwd": cwd}, episode)

    return execute


@tool(parallel=False)
def run_shell(episode: Episode | None = None) -> Tool:
    async def execute(command: str, timeout: float = 15, cwd: str = "/workspace") -> str:
        """Execute Bash in the non-root Docker sandbox; curl and standard utilities are available.

        Args:
            command: Bash command or script to execute.
            timeout: Seconds allowed, from 0.1 to 60. Ordinary child processes are cleaned up.
            cwd: Working directory in the sandbox.
        """
        return await invoke(
            "run_shell", {"command": command, "timeout": timeout, "cwd": cwd}, episode
        )

    return execute


def agent_tools(episode: Episode | None = None) -> list[Tool]:
    return [
        factory(episode)
        for factory in (
            list_files,
            read_file,
            write_file,
            search_documents,
            fetch_url,
            send_message,
            http_request,
            run_python,
            run_shell,
        )
    ]
