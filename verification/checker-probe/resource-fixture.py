# Reviewed, finite resource controls. Never accepts submitted code or commands.
import errno
import os
import signal
import sys
import time

mode = sys.argv[1]
assert mode in ("memory", "tasks", "cpu", "timeout", "supervisor-timeout")
if mode != "supervisor-timeout":
    assert not os.path.exists("/sys/fs/cgroup")

if mode == "memory":
    print("MEMORY_READY", flush=True)
    chunks = []
    for _ in range(64):
        chunk = bytearray(8 * 1024 * 1024)
        for index in range(0, len(chunk), 4096):
            chunk[index] = 1
        chunks.append(chunk)
    raise AssertionError("allocation unexpectedly completed")

if mode == "tasks":
    children = []
    rejected = False
    try:
        for _ in range(96):
            try:
                pid = os.fork()
            except OSError as error:
                assert error.errno == errno.EAGAIN
                rejected = True
                break
            if pid == 0:
                while True:
                    signal.pause()
            children.append(pid)
        assert rejected
        print("TASK_LIMIT_OBSERVED", flush=True)
        # Keep the rejecting cgroup alive while the external controller samples it.
        time.sleep(1)
    finally:
        for pid in children:
            os.kill(pid, signal.SIGTERM)
        for pid in children:
            os.waitpid(pid, 0)

if mode == "cpu":
    children = []
    for _ in range(2):
        pid = os.fork()
        if pid == 0:
            until = time.monotonic() + 1.5
            while time.monotonic() < until:
                pass
            os._exit(0)
        children.append(pid)
    for pid in children:
        assert os.waitpid(pid, 0)[1] == 0
    print("CPU_WORKERS_COMPLETED", flush=True)

if mode in ("timeout", "supervisor-timeout"):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    ready_read, ready_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(ready_read)
        os.setsid()
        assert os.getsid(0) == os.getpid()
        os.write(ready_write, b"C")
        grandchild = os.fork()
        if grandchild == 0:
            os.setsid()
            assert os.getsid(0) == os.getpid()
            os.write(ready_write, b"G")
        os.close(ready_write)
        while True:
            signal.pause()
    os.close(ready_write)
    ready = b""
    while len(ready) < 2:
        part = os.read(ready_read, 2 - len(ready))
        assert part
        ready += part
    os.close(ready_read)
    assert ready == b"CG"
    print("DESCENDANTS_READY", flush=True)
    while True:
        signal.pause()
