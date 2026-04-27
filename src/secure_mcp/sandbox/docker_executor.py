"""Docker-backed sandbox executor."""

from __future__ import annotations

import logging
import os
import selectors
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import docker
from docker.errors import APIError, DockerException

from secure_mcp.errors import SandboxExecutionError
from secure_mcp.schemas import (
    EgressStrategy,
    ExecutionContext,
    ExecutionResult,
    ExecutionStatus,
)

PROXY_CONTAINER_PORT = 8080
PROXY_NETWORK_ALIAS = "secure-mcp-egress-proxy"
MANAGED_LABEL_KEY = "secure_mcp.managed"
REQUEST_LABEL_KEY = "secure_mcp.request_id"
RESOURCE_LABEL_KEY = "secure_mcp.resource"
OWNER_PID_LABEL_KEY = "secure_mcp.owner_pid"

logger = logging.getLogger(__name__)
DOCKER_BIN = shutil.which("docker") or "docker"

PROXY_SCRIPT = """
import os
import ipaddress
import select
import socket
import socketserver
import threading
import urllib.parse

ALLOWED_HOST = os.environ["ALLOWED_HOST"].lower()
ALLOWED_SCHEME = os.environ.get("ALLOWED_SCHEME", "https").lower()
ALLOWED_PORT = int(os.environ["ALLOWED_PORT"])


def _ensure_target(host: str, port: int) -> None:
    if host.lower() != ALLOWED_HOST or port != ALLOWED_PORT:
        raise ValueError("target host is not permitted")


def _resolve_target(host: str, port: int):
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    validated = []
    for info in infos:
        address = info[4][0]
        ip = ipaddress.ip_address(address)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("resolved address is not permitted")
        validated.append(info)
    if not validated:
        raise ValueError("target host did not resolve")
    return validated


def _open_upstream(host: str, port: int) -> socket.socket:
    last_error = None
    for family, socktype, proto, _canonname, sockaddr in _resolve_target(host, port):
        upstream = socket.socket(family, socktype, proto)
        upstream.settimeout(10)
        try:
            upstream.connect(sockaddr)
            return upstream
        except OSError as exc:
            last_error = exc
            upstream.close()
    raise last_error or RuntimeError("failed to connect upstream")


def _relay(left: socket.socket, right: socket.socket) -> None:
    sockets = [left, right]
    while True:
        readable, _, _ = select.select(sockets, [], [], 0.5)
        if not readable:
            continue
        for current in readable:
            other = right if current is left else left
            data = current.recv(65536)
            if not data:
                return
            other.sendall(data)


class ProxyHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        first_line = self.rfile.readline().decode("utf-8", errors="replace").strip()
        if not first_line:
            return
        method, target, _version = first_line.split(" ", 2)
        if method.upper() == "CONNECT":
            host, port_text = target.rsplit(":", 1)
            port = int(port_text)
            _ensure_target(host, port)
            upstream = _open_upstream(host, port)
            self.wfile.write(b"HTTP/1.1 200 Connection Established\\r\\n\\r\\n")
            self.wfile.flush()
            _relay(self.connection, upstream)
            upstream.close()
            return

        parsed = urllib.parse.urlsplit(target)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        if method.upper() != "GET":
            raise ValueError("unsupported proxy method")
        if scheme != ALLOWED_SCHEME:
            raise ValueError("target scheme is not permitted")
        _ensure_target(host, port)

        upstream = _open_upstream(host, port)
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        upstream.sendall(f"GET {path} HTTP/1.1\\r\\n".encode("utf-8"))

        saw_host = False
        while True:
            header_line = self.rfile.readline()
            if not header_line or header_line in {b"\\r\\n", b"\\n"}:
                break
            decoded = header_line.decode("utf-8", errors="replace")
            if decoded.lower().startswith("proxy-connection:"):
                continue
            if decoded.lower().startswith("host:"):
                saw_host = True
            upstream.sendall(header_line)

        if not saw_host:
            upstream.sendall(f"Host: {host}\\r\\n".encode("utf-8"))
        upstream.sendall(b"Connection: close\\r\\n\\r\\n")

        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                break
            self.wfile.write(chunk)
        upstream.close()


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


with ThreadedTCPServer(("0.0.0.0", 8080), ProxyHandler) as server:
    server.serve_forever()
""".strip()


@dataclass
class NetworkResources:
    network_name: str
    proxy_name: str
    proxy_process: subprocess.Popen[bytes] | None = None
    proxy_container_id: str | None = None
    cidfile_path: Path | None = None


@dataclass(frozen=True)
class CapturedStream:
    text: str
    truncated: bool
    captured_bytes: int


@dataclass(frozen=True)
class CapturedLogs:
    stdout: CapturedStream
    stderr: CapturedStream


class DockerSandboxExecutor:
    """Runs a single tool invocation in a hardened, ephemeral container."""

    def __init__(
        self, proxy_image: str = "python:3.12-alpine", max_output_bytes: int = 65_536
    ) -> None:
        self._client = docker.from_env()
        self._proxy_image = proxy_image
        self._max_output_bytes = max_output_bytes
        self._owner_pid = str(os.getpid())

    def ping(self) -> bool:
        self._client.ping()
        return True

    def running_request_ids(self) -> set[str]:
        containers = self._client.containers.list(
            filters={"label": f"{MANAGED_LABEL_KEY}=true"}
        )
        return {
            request_id
            for container in containers
            if (request_id := container.labels.get(REQUEST_LABEL_KEY))
        }

    def cleanup_inactive_request_resources(self, active_request_ids: set[str]) -> None:
        active = set(active_request_ids)
        for container in self._client.containers.list(
            all=True, filters={"label": f"{MANAGED_LABEL_KEY}=true"}
        ):
            request_id = container.labels.get(REQUEST_LABEL_KEY)
            owner_pid = container.labels.get(OWNER_PID_LABEL_KEY)
            if request_id in active and self._pid_is_alive(owner_pid):
                continue
            self._remove_container_object(container)

        for network in self._client.networks.list(
            filters={"label": f"{MANAGED_LABEL_KEY}=true"}
        ):
            labels = network.attrs.get("Labels", {}) or {}
            request_id = labels.get(REQUEST_LABEL_KEY)
            owner_pid = labels.get(OWNER_PID_LABEL_KEY)
            if request_id in active and self._pid_is_alive(owner_pid):
                continue
            self._remove_network_object(network)

    def terminate_requests(self, request_ids: set[str]) -> None:
        for request_id in sorted(request_ids):
            filters = {
                "label": [
                    f"{MANAGED_LABEL_KEY}=true",
                    f"{REQUEST_LABEL_KEY}={request_id}",
                ]
            }
            for container in self._client.containers.list(all=True, filters=filters):
                self._remove_container_object(container)
            for network in self._client.networks.list(filters=filters):
                self._remove_network_object(network)

    def run(self, ctx: ExecutionContext) -> ExecutionResult:
        start = time.monotonic()
        config = ctx.sandbox_config
        sandbox_name = self._container_name("sandbox", ctx.request.request_id)
        network_resources: NetworkResources | None = None
        attached_process: subprocess.Popen[bytes] | None = None

        try:
            if config.egress_strategy == EgressStrategy.PROXY:
                network_resources = self._prepare_network_proxy(ctx)

            attached_process = subprocess.Popen(  # noqa: S603
                self._build_run_command(ctx, sandbox_name, network_resources),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            try:
                logs = self._capture_attached_output(
                    attached_process,
                    timeout=config.timeout_s,
                )
            except subprocess.TimeoutExpired:
                self._cleanup_container(sandbox_name)
                if attached_process.poll() is None:
                    attached_process.kill()
                    attached_process.wait(timeout=1)
                duration_ms = int((time.monotonic() - start) * 1000)
                return ExecutionResult(
                    status=ExecutionStatus.TIMED_OUT,
                    duration_ms=duration_ms,
                )

            duration_ms = int((time.monotonic() - start) * 1000)
            exit_code = attached_process.wait(timeout=1)
            status = (
                ExecutionStatus.SUCCEEDED if exit_code == 0 else ExecutionStatus.FAILED
            )
            return ExecutionResult(
                status=status,
                output=logs.stdout.text,
                stderr=logs.stderr.text,
                exit_code=exit_code,
                duration_ms=duration_ms,
                output_truncated=logs.stdout.truncated,
                stderr_truncated=logs.stderr.truncated,
                output_bytes_captured=logs.stdout.captured_bytes,
                stderr_bytes_captured=logs.stderr.captured_bytes,
            )
        except subprocess.CalledProcessError as exc:
            raise self._docker_command_error(
                "Docker command failed while preparing the sandbox", exc
            ) from exc
        except (OSError, DockerException) as exc:
            raise SandboxExecutionError(
                "Sandbox infrastructure is unavailable",
                code="sandbox.infrastructure_failed",
                retryable=True,
                details={"reason": str(exc)},
            ) from exc
        finally:
            if attached_process is not None:
                self._cleanup_process(attached_process)
            self._cleanup_container(sandbox_name)
            if network_resources is not None:
                self._cleanup_container(
                    network_resources.proxy_container_id or network_resources.proxy_name
                )
                self._cleanup_process(network_resources.proxy_process)
                self._cleanup_network(network_resources.network_name)
                self._cleanup_file(network_resources.cidfile_path)

    def _prepare_network_proxy(self, ctx: ExecutionContext) -> NetworkResources:
        host = self._single_allowed_host(ctx)
        scheme = self._url_scheme(ctx)
        port = self._url_port(ctx, scheme)
        suffix = self._safe_suffix(ctx.request.request_id)
        network_name = f"secure-mcp-net-{suffix}"
        proxy_name = f"secure-mcp-proxy-{suffix}"
        proxy_process: subprocess.Popen[bytes] | None = None
        cidfile_path = Path(tempfile.gettempdir()) / f"{proxy_name}.cid"
        try:
            self._docker(
                [
                    DOCKER_BIN,
                    "network",
                    "create",
                    "--internal",
                    "--label",
                    f"{MANAGED_LABEL_KEY}=true",
                    "--label",
                    f"{REQUEST_LABEL_KEY}={ctx.request.request_id}",
                    "--label",
                    f"{RESOURCE_LABEL_KEY}=network",
                    "--label",
                    f"{OWNER_PID_LABEL_KEY}={self._owner_pid}",
                    network_name,
                ],
                check=True,
            )
            proxy_process = subprocess.Popen(  # noqa: S603
                [
                    DOCKER_BIN,
                    "run",
                    "--cidfile",
                    str(cidfile_path),
                    "--name",
                    proxy_name,
                    "--network",
                    "bridge",
                    "--read-only",
                    "--cap-drop",
                    "ALL",
                    "--pids-limit",
                    "128",
                    "--memory",
                    "128m",
                    "--cpus",
                    "0.25",
                    "--user",
                    "65534:65534",
                    "--workdir",
                    "/tmp",  # noqa: S108
                    "--tmpfs",
                    "/tmp:rw,noexec,nosuid,size=32m",  # noqa: S108
                    "--security-opt",
                    "no-new-privileges:true",
                    "--label",
                    f"{MANAGED_LABEL_KEY}=true",
                    "--label",
                    f"{REQUEST_LABEL_KEY}={ctx.request.request_id}",
                    "--label",
                    f"{RESOURCE_LABEL_KEY}=proxy",
                    "--label",
                    f"{OWNER_PID_LABEL_KEY}={self._owner_pid}",
                    "-e",
                    f"ALLOWED_HOST={host}",
                    "-e",
                    f"ALLOWED_PORT={port}",
                    "-e",
                    f"ALLOWED_SCHEME={scheme}",
                    self._proxy_image,
                    "python",
                    "-u",
                    "-c",
                    PROXY_SCRIPT,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            proxy_container_id = self._wait_for_container_id(
                cidfile_path, proxy_process
            )
            self._docker(
                [
                    DOCKER_BIN,
                    "network",
                    "connect",
                    "--alias",
                    PROXY_NETWORK_ALIAS,
                    network_name,
                    proxy_container_id,
                ],
                check=True,
            )
            time.sleep(0.5)
            return NetworkResources(
                network_name=network_name,
                proxy_name=proxy_name,
                proxy_process=proxy_process,
                proxy_container_id=proxy_container_id,
                cidfile_path=cidfile_path,
            )
        except Exception:
            self._cleanup_container(proxy_name)
            self._cleanup_process(proxy_process)
            self._cleanup_network(network_name)
            self._cleanup_file(cidfile_path)
            raise

    def _build_run_command(
        self,
        ctx: ExecutionContext,
        sandbox_name: str,
        network_resources: NetworkResources | None,
    ) -> list[str]:
        config = ctx.sandbox_config
        command = [
            DOCKER_BIN,
            "run",
            "--name",
            sandbox_name,
            "--rm",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--pids-limit",
            str(config.resource_profile.pids_limit),
            "--memory",
            f"{config.resource_profile.memory_limit_mb}m",
            "--cpus",
            str(config.resource_profile.cpus),
            "--user",
            config.user,
            "--workdir",
            "/tmp",  # noqa: S108
            "--security-opt",
            "no-new-privileges:true",
            "--label",
            f"{MANAGED_LABEL_KEY}=true",
            "--label",
            f"{REQUEST_LABEL_KEY}={ctx.request.request_id}",
            "--label",
            f"secure_mcp.tool_name={ctx.tool.name}",
            "--label",
            f"{RESOURCE_LABEL_KEY}=sandbox",
            "--label",
            f"{OWNER_PID_LABEL_KEY}={self._owner_pid}",
        ]
        if config.network_disabled:
            command.extend(["--network", "none"])
        elif (
            config.egress_strategy == EgressStrategy.PROXY
            and network_resources is not None
        ):
            command.extend(["--network", network_resources.network_name])
            proxy_url = f"http://{PROXY_NETWORK_ALIAS}:{PROXY_CONTAINER_PORT}"
            command.extend(["-e", f"HTTP_PROXY={proxy_url}"])
            command.extend(["-e", f"HTTPS_PROXY={proxy_url}"])
            command.extend(["-e", f"http_proxy={proxy_url}"])
            command.extend(["-e", f"https_proxy={proxy_url}"])
            command.extend(["-e", "NO_PROXY="])
            command.extend(["-e", "no_proxy="])

        for tmpfs_mount in config.tmpfs:
            command.extend(["--tmpfs", tmpfs_mount])

        command.append(config.image)
        command.extend(config.command)
        return command

    @staticmethod
    def _container_name(prefix: str, request_id: str) -> str:
        return f"secure-mcp-{prefix}-{DockerSandboxExecutor._safe_suffix(request_id)}"

    @staticmethod
    def _safe_suffix(value: str) -> str:
        return "".join(ch for ch in value.lower() if ch.isalnum())[:24] or "request"

    @staticmethod
    def _url_scheme(ctx: ExecutionContext) -> str:
        payload = ctx.request.arguments.get("url", "")
        return str(payload).split(":", 1)[0].lower()

    @staticmethod
    def _url_port(ctx: ExecutionContext, scheme: str) -> int:
        payload = str(ctx.request.arguments.get("url", ""))
        try:
            from urllib.parse import urlparse

            parsed = urlparse(payload)
        except Exception as exc:
            raise SandboxExecutionError(
                "Failed to determine target port",
                code="sandbox.invalid_network_target",
                retryable=False,
            ) from exc
        return parsed.port or (443 if scheme == "https" else 80)

    @staticmethod
    def _single_allowed_host(ctx: ExecutionContext) -> str:
        if len(ctx.sandbox_config.egress_allowlist) != 1:
            raise SandboxExecutionError(
                "Proxy egress requires exactly one allowed host",
                code="sandbox.invalid_network_policy",
                retryable=False,
            )
        return ctx.sandbox_config.egress_allowlist[0]

    @staticmethod
    def _docker(
        command: list[str], *, timeout: int | None = None, check: bool = False
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
        )

    def _cleanup_container(self, name: str) -> None:
        self._docker([DOCKER_BIN, "rm", "-f", name], check=False)

    def _cleanup_network(self, name: str) -> None:
        self._docker([DOCKER_BIN, "network", "rm", name], check=False)

    @staticmethod
    def _remove_container_object(container: Any) -> None:
        try:
            container.remove(force=True)
        except APIError:
            return

    @staticmethod
    def _remove_network_object(network: Any) -> None:
        try:
            network.reload()
        except APIError:
            return
        containers = (network.attrs.get("Containers") or {}).keys()
        for container_id in containers:
            try:
                network.disconnect(container_id, force=True)
            except APIError:
                continue
        try:
            network.remove()
        except APIError:
            return

    @staticmethod
    def _pid_is_alive(label_value: str | None) -> bool:
        if label_value is None:
            return False
        try:
            pid = int(label_value)
        except ValueError:
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    @staticmethod
    def _docker_command_error(
        message: str, exc: subprocess.CalledProcessError
    ) -> SandboxExecutionError:
        if exc.stdout and exc.stdout.strip():
            logger.warning(
                "Sandbox infrastructure command stdout: %s", exc.stdout.strip()
            )
        if exc.stderr and exc.stderr.strip():
            logger.warning(
                "Sandbox infrastructure command stderr: %s", exc.stderr.strip()
            )
        return SandboxExecutionError(
            message,
            code="sandbox.infrastructure_failed",
            retryable=True,
            details={"exit_code": exc.returncode},
        )

    def _wait_for_container_id(
        self,
        cidfile_path: Path,
        proxy_process: subprocess.Popen[bytes] | None,
    ) -> str:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if proxy_process is not None and proxy_process.poll() is not None:
                stderr = ""
                if proxy_process.stderr is not None:
                    stderr = proxy_process.stderr.read().decode(
                        "utf-8", errors="replace"
                    )
                if stderr.strip():
                    logger.warning("Egress proxy startup stderr: %s", stderr.strip())
                raise SandboxExecutionError(
                    "Egress proxy exited before publishing a container id",
                    code="sandbox.infrastructure_failed",
                    retryable=True,
                    details={"component": "egress_proxy"},
                )
            if cidfile_path.exists():
                container_id = cidfile_path.read_text(encoding="utf-8").strip()
                if container_id:
                    return container_id
            time.sleep(0.1)
        raise SandboxExecutionError(
            "Egress proxy did not publish a container id in time",
            code="sandbox.infrastructure_failed",
            retryable=True,
        )

    @staticmethod
    def _cleanup_process(process: subprocess.Popen[bytes] | None) -> None:
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        for stream in (process.stdout, process.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    @staticmethod
    def _cleanup_file(path: Path | None) -> None:
        if path is None:
            return
        try:
            path.unlink(missing_ok=True)
        except OSError:
            return

    def _capture_attached_output(
        self, process: subprocess.Popen[bytes], timeout: int
    ) -> CapturedLogs:
        stdout_buffer = bytearray()
        stderr_buffer = bytearray()
        stdout_truncated = False
        stderr_truncated = False

        selector = selectors.DefaultSelector()
        assert process.stdout is not None
        assert process.stderr is not None
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + timeout

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if process.poll() is None and remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, timeout)
            wait_timeout = 0.1 if process.poll() is None else 0
            if process.poll() is None:
                wait_timeout = min(wait_timeout, max(remaining, 0))
            events = selector.select(wait_timeout)
            if not events:
                continue
            for key, _events in events:
                stream = key.fileobj
                chunk = stream.read1(65_536)
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                if key.data == "stdout":
                    stdout_truncated = self._append_chunk(
                        stdout_buffer, chunk, stdout_truncated
                    )
                else:
                    stderr_truncated = self._append_chunk(
                        stderr_buffer, chunk, stderr_truncated
                    )

        process.wait(timeout=1)

        return CapturedLogs(
            stdout=self._finalize_stream(stdout_buffer, stdout_truncated),
            stderr=self._finalize_stream(stderr_buffer, stderr_truncated),
        )

    def _append_chunk(
        self, buffer: bytearray, chunk: bytes | None, already_truncated: bool
    ) -> bool:
        if chunk is None or already_truncated:
            return already_truncated
        remaining = self._max_output_bytes - len(buffer)
        if remaining <= 0:
            return True
        if len(chunk) <= remaining:
            buffer.extend(chunk)
            return False
        buffer.extend(chunk[:remaining])
        return True

    def _finalize_stream(self, buffer: bytearray, truncated: bool) -> CapturedStream:
        text = buffer.decode("utf-8", errors="replace")
        if truncated:
            suffix = f"...[truncated after {self._max_output_bytes} bytes]"
            text = f"{text}\n{suffix}" if text else suffix
        return CapturedStream(
            text=text,
            truncated=truncated,
            captured_bytes=len(buffer),
        )
