import argparse
import json
import logging
import re
import socket
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

import paramiko

BASE = Path(__file__).resolve().parent
CFG = json.loads((BASE / "config.json").read_text())
KEY_FILE = BASE / "host.key"

logger = logging.getLogger("caspiantrap")
slots = threading.BoundedSemaphore(50)
recent = defaultdict(deque)
failures = defaultdict(int)


def setup_logging():
    logging.getLogger("paramiko").addHandler(logging.NullHandler())
    logging.getLogger("paramiko").propagate = False
    logger.setLevel(logging.INFO)
    to_file = RotatingFileHandler(BASE / "attempts.jsonl", maxBytes=1_000_000, backupCount=5)
    logger.addHandler(to_file)
    logger.addHandler(logging.StreamHandler())


def log(event, ip, **data):
    now = datetime.now(timezone.utc).isoformat()
    logger.info(json.dumps({"time": now, "event": event, "ip": ip, **data}))


def too_many(ip):
    now = time.time()
    times = recent[ip]
    while times and now - times[0] > 60:
        times.popleft()
    if len(times) >= CFG["max_connections_per_minute"]:
        return True
    times.append(now)
    return False


def run_one(words, user):
    name, args = words[0], words[1:]
    host = CFG["hostname"]
    files = CFG["files"]
    if name == "whoami":
        return user, 0
    if name == "id":
        uid = 0 if user == "root" else 1000
        return f"uid={uid}({user}) gid={uid}({user}) groups={uid}({user})", 0
    if name == "hostname":
        return host, 0
    if name == "pwd":
        return home(user), 0
    if name == "uname":
        if "-a" in args:
            return f"Linux {host} {CFG['kernel']} x86_64 x86_64 x86_64 GNU/Linux", 0
        if "-r" in args:
            return CFG["kernel"].split()[0], 0
        return "Linux", 0
    if name == "echo":
        return " ".join(args).replace('"', "").replace("'", ""), 0
    if name == "ls":
        return "  ".join(sorted(files)), 0
    if name == "cat":
        out = [files.get(f, f"cat: {f}: No such file or directory") for f in args]
        return "\n".join(out), int(any(f not in files for f in args))
    if name in ("cd", "export", "unset", "history"):
        return "", 0
    return f"-bash: {name}: command not found", 127


def home(user):
    return "/root" if user == "root" else f"/home/{user}"


def run(command, user):
    output, status = [], 0
    for part in re.split(r";|&&", command):
        words = part.split()
        if words:
            text, status = run_one(words, user)
            if text:
                output.append(text)
    return "".join(line + "\r\n" for line in "\n".join(output).splitlines()), status


class FakeSSH(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip
        self.command = None
        self.user = "root"
        self.ready = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = failures[self.ip] >= CFG["accept_after"] - 1
        if not ok:
            failures[self.ip] += 1
        log("login", self.ip, username=username[:100], password=password[:100], accepted=ok)
        if ok:
            self.user = re.sub(r"[^a-z0-9_-]", "", username.lower())[:32] or "root"
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode(errors="replace")[:500]
        self.ready.set()
        return True


def shell(chan, ip, user):
    sign = "#" if user == "root" else "$"
    prompt = f"{user}@{CFG['hostname']}:~{sign} "
    chan.send(CFG["motd"].replace("\n", "\r\n") + "\r\n" + prompt)
    line, escape, last = "", "", ""
    end = time.time() + 180
    while time.time() < end:
        data = chan.recv(1)
        if not data:
            return
        char = data.decode(errors="ignore")
        previous, last = last, char
        if escape:
            escape += char
            if len(escape) > 2 and (char.isalpha() or char == "~"):
                escape = ""
            elif len(escape) == 2 and char not in "[O":
                escape = ""
        elif char == "\x1b":
            escape = char
        elif char == "\x03":
            line = ""
            chan.send("^C\r\n" + prompt)
        elif char == "\x04" and not line:
            chan.send("logout\r\n")
            return
        elif char == "\n" and previous == "\r":
            continue
        elif char in ("\r", "\n"):
            chan.send("\r\n")
            command, line = line.strip(), ""
            if command:
                log("command", ip, command=command)
            if command in ("exit", "logout"):
                chan.send("logout\r\n")
                return
            chan.send(run(command, user)[0] + prompt)
        elif char in ("\x7f", "\b"):
            if line:
                line = line[:-1]
                chan.send("\b \b")
        elif char.isprintable() and len(line) < 500:
            line += char
            chan.send(char)


def handle(client, ip, key):
    transport = None
    try:
        transport = paramiko.Transport(client)
        transport.local_version = CFG["banner"]
        transport.add_server_key(key)
        server = FakeSSH(ip)
        transport.start_server(server=server)
        chan = transport.accept(60)
        if chan is None:
            return
        chan.settimeout(60)
        if not server.ready.wait(10):
            return
        if server.command:
            log("command", ip, command=server.command)
            output, status = run(server.command, server.user)
            chan.sendall(output)
            chan.send_exit_status(status)
        else:
            shell(chan, ip, server.user)
            chan.send_exit_status(0)
        chan.close()
    except Exception as e:
        log("error", ip, error=str(e))
    finally:
        if transport:
            transport.close()
        client.close()
        slots.release()


def main():
    parser = argparse.ArgumentParser(description="CaspianTrap SSH honeypot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2222)
    args = parser.parse_args()

    setup_logging()
    if not KEY_FILE.exists():
        paramiko.RSAKey.generate(2048).write_private_key_file(str(KEY_FILE))
    key = paramiko.RSAKey(filename=str(KEY_FILE))

    server = socket.create_server((args.host, args.port))
    print(f"CaspianTrap listening on {args.host}:{args.port}")
    try:
        while True:
            client, (ip, *_) = server.accept()
            if too_many(ip) or not slots.acquire(blocking=False):
                client.close()
                continue
            threading.Thread(target=handle, args=(client, ip, key), daemon=True).start()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
