import json
from collections import Counter
from pathlib import Path

events = []
for path in Path(__file__).resolve().parent.glob("attempts.jsonl*"):
    for line in path.read_text().splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass

for title, kind, field in [
    ("Top IPs", "login", "ip"),
    ("Top usernames", "login", "username"),
    ("Top passwords", "login", "password"),
    ("Top commands", "command", "command"),
]:
    counts = Counter(e[field] for e in events if e.get("event") == kind)
    print(f"\n{title}")
    for value, n in counts.most_common(5):
        print(f"  {n:>5}  {value!r}")
