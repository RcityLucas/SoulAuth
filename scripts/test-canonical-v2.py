"""Run the real ingress handler against a fresh loopback SurrealDB 3.3.0."""
import os
import secrets
import socket
import subprocess
import sys
import time

with socket.socket() as free:
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]

password = secrets.token_hex(32)
server = subprocess.Popen(
    [sys.argv[1], "start", "--bind", f"127.0.0.1:{port}", "memory"],
    env={**os.environ, "SURREAL_USER": "root", "SURREAL_PASS": password},
    stdout=subprocess.DEVNULL,
)
try:
    for _ in range(100):
        if server.poll() is not None:
            raise RuntimeError("isolated database exited")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise TimeoutError("isolated database startup timed out")
    subprocess.run(
        ["cargo", "test", "--locked", "--bin", "soulauth",
         "canonical_node::tests::real_registration_and_lost_reply", "--", "--ignored", "--nocapture"],
        env={**os.environ, "TEST_CANONICAL_PORT": str(port), "TEST_CANONICAL_PASS": password},
        check=True,
    )
finally:
    server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
