"""Interruption test (written 2026-12-05): what does one unrelated request cost a long conversation?

Agent clients (Claude Code, Hermes, OpenCode) send side requests between turns: a title, a summary, a sub-agent's question.
If the server keeps only one conversation in memory, each side request throws the long one away and the next turn reads
the whole document again. This test measures exactly that:
  1. a document of about LINES x 24.7 tokens plus a question            -> first read (time to first token)
  2. a follow-up on the same conversation                               -> should start from cache (a second or two)
  3. an unrelated short request                                         -> the interruption
  4. another follow-up on the long conversation                         -> from cache if the server parked it, else a full re-read
  5. two unrelated requests in a row, then a third follow-up            -> the same with more pressure
usage: py interrupt_test.py BASE MODEL OUT.json [LINES, default 1300 = about 32K tokens]
"""
import json, random, sys, time, urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
BASE, MODEL, OUT = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
LINES = int(sys.argv[4]) if len(sys.argv) > 4 else 1300
W = "amber basin cedar delta ember fjord garnet harbor iris juniper kelp lantern meadow nickel orchard pebble quartz river saffron timber umber valley willow yarrow zinc copper marble thistle canyon glacier".split()

def call(messages, max_tokens=300):
    body = json.dumps({"model": MODEL, "messages": messages, "max_tokens": max_tokens, "temperature": 0.6, "stream": True, "stream_options": {"include_usage": True}}).encode()
    req = urllib.request.Request(BASE + "/v1/chat/completions", body, {"Content-Type": "application/json"})
    t0 = time.time(); first = None; text = ""; usage = {}
    with urllib.request.urlopen(req, timeout=3600) as r:
        for line in r:
            line = line.decode("utf-8", "replace").strip()
            if not line.startswith("data:") or line.endswith("[DONE]"): continue
            ev = json.loads(line[5:])
            if ev.get("usage"): usage = ev["usage"]
            for c in ev.get("choices", []):
                d = c.get("delta", {}); piece = d.get("content") or ""; rp = d.get("reasoning_content") or d.get("reasoning") or ""
                if (piece or rp) and first is None: first = time.time() - t0
                text += piece
    return {"prompt": usage.get("prompt_tokens"), "cached": (usage.get("prompt_tokens_details") or {}).get("cached_tokens"), "out": usage.get("completion_tokens"),
            "ttft": round(first, 2) if first is not None else None, "wall": round(time.time() - t0, 1), "text": text}

R = random.Random(11)
doc = "\n".join(f"Record {10000 + i}: the {R.choice(W)} {R.choice(W)} moved {R.randint(10, 999)} units toward the {R.choice(W)} {R.choice(W)}." + ("\nNOTICE: the harbour master's name is Ilse Varga." if i == LINES // 2 else "") for i in range(LINES))
conv = [{"role": "user", "content": doc + "\n\nWhat is the harbour master's name? Answer in one short sentence."}]
steps = []
def turn(label, msgs, keep=None):
    r = call(msgs); steps.append({"step": label, **{k: r[k] for k in ("prompt", "cached", "out", "ttft", "wall")}})
    print(f"{label:<34} prompt {r['prompt']:>7} cached {str(r['cached']):>7} first token {r['ttft']} s", flush=True)
    if keep is not None: keep.append({"role": "assistant", "content": r["text"] or "(no reply)"})
    return r

turn("1 first read", conv, conv)
conv.append({"role": "user", "content": "How many units did Record 10007 move? One short sentence."}); turn("2 follow-up (nothing in between)", conv, conv)
turn("3 unrelated request", [{"role": "user", "content": "Write a two-line poem about rain."}])
conv.append({"role": "user", "content": "How many units did Record 10012 move? One short sentence."}); turn("4 follow-up after 1 interruption", conv, conv)
turn("5a unrelated request", [{"role": "user", "content": "Give me a title of at most six words for a chat about shipping logs."}])
turn("5b unrelated request", [{"role": "user", "content": "What is 17 times 23? Just the number."}])
conv.append({"role": "user", "content": "How many units did Record 10020 move? One short sentence."}); turn("6 follow-up after 2 interruptions", conv, conv)
json.dump({"model": MODEL, "lines": LINES, "steps": steps}, open(OUT, "w", encoding="utf-8"), indent=1)
