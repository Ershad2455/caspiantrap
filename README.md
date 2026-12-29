CaspianTrap
===========

A low-interaction SSH honeypot written in Python with Paramiko. It presents itself as a backup server, records login attempts, grants access after repeated tries and logs the commands entered in an emulated shell. Commands are never executed on the host.

Features
--------

- Credential and command logging in JSON Lines format
- Emulated shell with decoy files
- Per-IP connection limit and log rotation
- Summary of top IPs, usernames, passwords and commands

Usage
-----

    python -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt
    python honeypot.py

In another terminal:

    ssh -p 2222 root@127.0.0.1
    python analyze.py

Settings are in `config.json`.

Limitations
-----------

An experienced attacker can identify it, for example through Paramiko's SSH handshake and the small command set. SFTP and port forwarding are not supported.

Deployment
----------

It listens on localhost by default. For public exposure, use an isolated VPS, an unprivileged user and restricted outbound traffic. Logs contain IP addresses and passwords, so anonymize them before sharing.
