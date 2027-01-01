#!/usr/bin/env python3
"""The updater against a stand-in for GitHub and the console's payload loader."""
import argparse, base64, hashlib, http.server, json, os, signal, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path

NEW = b"\x7fELF" + os.urandom(300000)


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class Key:
    def __init__(self, folder, name):
        self.path = folder / name
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.path))
        self.public = base64.b64encode(openssl("ec", "-in", str(self.path), "-pubout", "-outform", "DER")).decode()
    def note(self, version="99.0.0", file=NEW, size=None):
        line = f"mcd2-server {version} {len(file) if size is None else size} {hashlib.sha256(file).hexdigest()}".encode()
        return line + b"\n" + base64.b64encode(openssl("dgst", "-sha256", "-sign", str(self.path), data=line)) + b"\n"


class GitHub(http.server.ThreadingHTTPServer):
    def __init__(self, note, file=NEW, elsewhere=None, fail_first=0):
        self.seen, github = [], self
        base = "/bizkut/mcd2-multiplayer/releases"
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def do_GET(self):
                github.seen.append(self.path)
                to = {f"{base}/latest/download/mcd2-server.update": "/signed/note?sig=" + "x" * 1500,
                      f"{base}/download/v99.0.0/mcd2-server.elf": "/signed/file"}.get(self.path)
                body = note if self.path.startswith("/signed/note") else file if self.path == "/signed/file" else None
                if len(github.seen) <= fail_first: to = body = None
                self.send_response(302 if to else 200 if body is not None else 404)
                if to: self.send_header("Location", f"https://{elsewhere or '127.0.0.1:%d' % github.server_port}{to}")
                self.send_header("Content-Security-Policy", "x" * 5000)
                self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
            def log_message(self, *_): pass
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()
    def files(self): return [p for p in self.seen if p.endswith(".elf") or p == "/signed/file"]


class Payload:
    def __init__(self, folder, key, github, loader=True, update="true", game=False):
        self.game = folder / "game"; self.game.unlink(missing_ok=True)
        if game: self.game.touch()
        self.received = None
        listener = socket.create_server(("127.0.0.1", 0)); self.listener = listener
        loader_port = listener.getsockname()[1]
        if not loader: listener.close()
        else: threading.Thread(target=self.load, daemon=True).start()
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]
        config = folder / "server.conf"; config.touch(0o600)
        config.write_text(f"bind=127.0.0.1\nport={self.port}\ndata_dir={folder}/data\npatch=false\ntracker=\nupdate={update}\n")
        self.proc = subprocess.Popen([SERVER, "--config", str(config)], stdout=subprocess.DEVNULL, stderr=(folder / "log").open("wb"),
                                     env={**os.environ, "MCD_TEST_UPDATE_KEY": key.public, "MCD_TEST_UPDATE_SITE": f"127.0.0.1:{github.server_port}",
                                          "MCD_TEST_UPDATE_LOADER": str(loader_port), "MCD_TEST_GAME_OPEN": str(self.game)})
    def load(self):
        try: client, _ = self.listener.accept()
        except OSError: return
        data = b""
        while part := client.recv(65536): data += part
        self.received = data
    def call(self, method, path):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
            s.sendall(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while part := s.recv(4096): data += part
        head, body = data.split(b"\r\n\r\n", 1)
        return int(head.split()[1]), json.loads(body)
    def state(self): return self.call("GET", "/status")[1]["update"]
    def until(self, want, seconds=8):
        end = time.monotonic() + seconds; last = None
        while time.monotonic() < end:
            try: last = want()
            except OSError: last = None
            if last: return last
            time.sleep(.03)
        raise AssertionError(f"waited in vain, update={self.state()}")
    def stop(self):
        began = time.monotonic(); self.proc.send_signal(signal.SIGTERM); self.proc.wait(10); self.listener.close()
        assert time.monotonic() - began < 4, "stops too slowly for the next payload"


def main():
    with tempfile.TemporaryDirectory(dir=Path(SERVER).parent, prefix="update-") as temp:
        folder = Path(temp); ours, other = Key(folder, "ours"), Key(folder, "other")
        def run(name, github, test, **options):
            payload = Payload(folder, ours, github, **options)
            try: test(payload, github)
            except Exception: print("FAILED:", name, github.seen, (folder / "log").read_text()); raise
            finally: payload.stop(); github.shutdown(); github.server_close()
            print("ok  ", name)
        def installed(p, g): p.until(lambda: p.received is not None); assert p.received == NEW and p.state() == "installing"
        def untouched(p, g):
            p.until(lambda: g.seen and p.state() == "idle"); time.sleep(.3); assert p.received is None
        def no_download(p, g): untouched(p, g); assert not g.files(), g.seen
        run("a newer release", GitHub(ours.note()), installed)
        version = subprocess.run(["grep", "-o", "MCD_VERSION \"[0-9.]*", str(Path(__file__).parent.parent / "src/mcd.h")], capture_output=True, text=True).stdout.split('"')[1].strip()
        run("the same release", GitHub(ours.note(version)), no_download)
        run("an older release", GitHub(ours.note("0.0.9")), no_download)
        run("signed by somebody else", GitHub(other.note()), no_download)
        run("another version over a real signature", GitHub(ours.note("0.0.9").replace(b"0.0.9", b"99.0.0")), no_download)
        run("no signature", GitHub(ours.note().split(b"\n")[0] + b"\n"), no_download)
        run("rubbish", GitHub(b"<html>not found</html>"), no_download)
        run("another file than the signed one", GitHub(ours.note(), file=NEW[:-1] + b"?"), untouched)
        run("a shorter file", GitHub(ours.note(), file=NEW[:-1]), untouched)
        run("a file that claims to be huge", GitHub(ours.note(size=1 << 40)), no_download)
        run("sent to another site", GitHub(ours.note(), elsewhere="example.com"), lambda p, g: (untouched(p, g), None)[1])
        run("no payload loader", GitHub(ours.note()), lambda p, g: p.until(lambda: g.files() and p.state() == "idle"), loader=False)
        run("GitHub answers only later", GitHub(ours.note(), fail_first=1), installed)
        def after_the_game(p, g):
            p.until(lambda: p.state() == "waiting"); time.sleep(1); assert p.received is None and p.state() == "waiting"
            p.game.unlink(); closed = time.monotonic(); installed(p, g); assert time.monotonic() - closed > .9, "too soon after the game"
        run("not while the game is open", GitHub(ours.note()), after_the_game, game=True)
        def launcher(p, g):
            p.until(lambda: p.state() == "waiting"); p.game.unlink()
            assert p.call("POST", "/launcher/update")[0] == 202
            asked = time.monotonic(); installed(p, g); assert time.monotonic() - asked < .9
        run("the launcher does not wait after a game", GitHub(ours.note()), launcher, game=True)
        def again(p, g):
            no_download(p, g); before = len(g.seen)
            assert p.call("POST", "/launcher/update") == (202, {"update": "checking"})
            p.until(lambda: len(g.seen) > before and p.state() == "idle")
        run("the launcher asks again", GitHub(ours.note(version)), again)
        def off(p, g):
            p.until(lambda: p.state() == "idle"); assert p.call("POST", "/launcher/update") == (202, {"update": "idle"})
            time.sleep(.5); assert not g.seen and p.call("GET", "/launcher/update")[0] == 405
        run("switched off", GitHub(ours.note()), off, update="false")
    print("PASS: updates")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(); parser.add_argument("--server", required=True)
    SERVER = str(Path(parser.parse_args().server).resolve())
    main()
