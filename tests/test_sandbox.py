import shutil
import subprocess
import pytest

from sandbox.astguard import validate
from sandbox.backends import DockerBackend, LocalBackend, docker_argv
from sandbox.executor import execute

ESCAPES = [
    "import os",
    "import subprocess",
    "from os import system",
    "from . import x",
    "__import__('os')",
    "open('/etc/passwd')",
    "eval('1+1')",
    "exec('x=1')",
    "().__class__.__bases__[0].__subclasses__()",
    "[c for c in ().__class__.__base__.__subclasses__()]",
    "getattr(__builtins__, 'ev'+'al')",
    "x = 'ev' ; getattr(1, 'real')",
    "f = lambda: 0\nf.__globals__",
    "type('X', (), {})",
    "globals()",
    "x = 'open'",
    "import math, socket",
    "(lambda: 0).__code__",
    "compile('1','','eval')",
    "def f():\n    global y\n    y = 1",
]
SAFE = [
    "import math\nprint(math.sqrt(16))",
    "from collections import Counter\nprint(Counter('aab'))",
    "print(sum(i*i for i in range(10)))",
    "import json\nprint(json.dumps({'a':1}))",
]


@pytest.mark.parametrize("src", ESCAPES)
def test_escape_attempts_are_rejected(src):
    assert validate(src), f"should have been rejected: {src!r}"


@pytest.mark.parametrize("src", SAFE)
def test_benign_code_passes(src):
    assert validate(src) == []


def test_size_and_depth_bombs():
    assert validate("x=1\n" * 10_000)
    assert validate("x=" + "[" * 100 + "]" * 100)
    assert validate("def f(:")


def test_docker_argv_enforces_every_isolation_flag():
    a = docker_argv(runtime="runsc")
    s = " ".join(a)
    for needle in [
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges",
        "--memory 128m",
        "--memory-swap 128m",
        "--pids-limit 64",
        "--user 65534:65534",
        "--runtime runsc",
        "noexec",
    ]:
        assert needle in s, needle
    assert a[-4:] == ["python", "-I", "-S", "-"] and "-v" not in a and "--privileged" not in a


def test_local_backend_refuses_without_acknowledgement():
    with pytest.raises(RuntimeError):
        LocalBackend()


def test_local_backend_pipeline_ok_error_timeout_and_output_cap():
    b = LocalBackend(i_understand_this_is_not_a_sandbox=True)
    assert execute("print(2+2)", b)["stdout"].strip() == "4"
    r = execute("raise ValueError('x')", b)
    assert r["status"] == "error" and "ValueError" in r["stderr"]
    r = execute("while True:\n    pass", b, timeout_s=1)
    assert r["status"] == "timeout" and r["duration_s"] < 5
    r = execute("print('a'*500000)", b)
    assert r["truncated"] and len(r["stdout"]) <= 64_000
    r = execute("import os", b)
    assert r["status"] == "rejected" and r["violations"][0]["rule"] == "import"


def test_local_backend_does_not_leak_env_secrets(monkeypatch):
    monkeypatch.setenv("SUPER_SECRET_KEY", "leakme")
    b = LocalBackend(i_understand_this_is_not_a_sandbox=True)
    # os is blocked by AST, so probe via the backend directly: env must be scrubbed regardless
    r = b.run("import os; print(os.environ.get('SUPER_SECRET_KEY'))")
    assert r.stdout.strip() == "None"


def _docker_up():
    return shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _docker_up(), reason="Docker daemon not running; live container test skipped")
def test_live_container_has_no_network_and_readonly_fs():
    b = DockerBackend()
    net = execute("import socket\nprint('x')", b)  # rejected by AST...
    assert net["status"] == "rejected"
    r = b.run(
        "import socket\ntry:\n    socket.create_connection(('1.1.1.1',53),2); print('NET')\nexcept OSError: print('BLOCKED')"
    )
    assert r.stdout.strip() == "BLOCKED"  # ...and the container blocks it even if AST is bypassed
    assert "Read-only" in b.run("open('/x','w')").stderr or "denied" in b.run("open('/x','w')").stderr.lower()
