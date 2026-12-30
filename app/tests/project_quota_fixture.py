"""Socket contract fixture only. Real kernel quotas have native acceptance."""
from pathlib import Path
import re
import socketserver
import tempfile
import threading
from tenant_storage import ProjectQuotaStorage


class FakeAllocator:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / "owners").mkdir(parents=True)
        (self.root / ".runtime.lock").touch()
        self.projects = {}
        self.tmp = tempfile.TemporaryDirectory(prefix="mq-")
        self.socket = Path(self.tmp.name) / "q.sock"
        fixture = self
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline(72)
                if line == b"PING\n":
                    self.wfile.write(b"OK\n")
                else:
                    m = re.fullmatch(rb"ALLOC ([0-9a-f]{64})\n", line)
                    if not m:
                        self.wfile.write(b"ERR\n")
                        return
                    owner = m.group(1).decode()
                    project = fixture.projects.setdefault(owner, len(fixture.projects)+1)
                    (fixture.root/"owners"/owner).mkdir(exist_ok=True)
                    self.wfile.write(f"OK {project}\n".encode())
        self.server = socketserver.UnixStreamServer(str(self.socket), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def project(self, path):
        owner = path.relative_to(self.root/"owners").parts[0]
        return self.projects[owner]

    def storage(self):
        return ProjectQuotaStorage(self.root, allocator_socket=self.socket,
                                   verify_mount=False, project_check=self.project)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
