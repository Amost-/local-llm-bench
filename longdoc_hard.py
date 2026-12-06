"""Long-document test, harder version (written 2026-12-06).

longdoc.py (30 questions: look-ups, two- and three-step chains, two counts) was answered 30/30 by both models at 105K
tokens and by Qwen4 at 242K, so it only shows that the window works. This version keeps the same kind of document
(thousands of look-alike record lines with NOTICE lines mixed in) and asks things that need more than finding one line:

  current    6  a depot has 2-4 dated notices with different access codes, scattered in any order; the question asks the
                current code = the one with the latest date (not the last one in the text)
  previous   2  the code that was valid just before the current one
  two-hop    3  courier -> depot -> current code     (two couriers are called Tobias Greaves and Tobias Graves)
  three-hop  2  supervisor -> courier -> depot -> current code
  four-hop   3  regional manager -> supervisor -> courier -> depot -> current code
  shipments  6  40 shipment notices: count for one depot, weight total for one depot, heaviest, how many over 200 kg,
                total of all ROUTINE ones, how many depots get an URGENT one
  range-sum  4  add the units of 8 consecutive records
  range-max  3  which of 20 consecutive records moved the most
  word-count 2  how often a given word occurs in 12 consecutive records
  order      3  which of two notices comes first in the text
  between    2  how many NOTICE lines lie between two records about 400 lines apart
  before     2  which record is on the line right before a given notice
  absent     4  things the text does not contain: the right reply is NONE
Depot names include look-alike pairs (Calder/Caldor, Marlow/Marlowe). Everything is generated from a seed and the
answers are computed from the generated data, so every model gets the same document and the same key.

usage: py longdoc_hard.py BASE MODEL OUT.json Lnnnn [--seed 7] [--max-tokens 8192]     (Lnnnn = number of record lines)
       py longdoc_hard.py --dry Lnnnn [--seed 7]                                       (print questions and answers, no server)
"""
import datetime, json, random, re, sys, time, urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
argv = sys.argv[1:]
def opt(name, default):
    if name in argv:
        i = argv.index(name); v = argv[i + 1]; del argv[i:i + 2]; return int(v)
    return default
SEED = opt("--seed", 7); MAXTOK = opt("--max-tokens", 8192)
DRY = "--dry" in argv
if DRY: argv.remove("--dry"); BASE = MODEL = OUT = None; n = int(argv[0][1:])
else: BASE, MODEL, OUT = argv[0].rstrip("/"), argv[1], argv[2]; n = int(argv[3][1:])
W = "amber basin cedar delta ember fjord garnet harbor iris juniper kelp lantern meadow nickel orchard pebble quartz river saffron timber umber valley willow yarrow zinc copper marble thistle canyon glacier".split()

def post(messages, max_tokens):
    body = json.dumps({"model": MODEL, "messages": messages, "max_tokens": max_tokens, "temperature": 0.6, "top_p": 0.95}).encode()
    t0 = time.time()
    with urllib.request.urlopen(urllib.request.Request(BASE + "/v1/chat/completions", body, {"Content-Type": "application/json"}), timeout=7200) as r:
        d = json.load(r)
    u = d.get("usage") or {}
    return {"text": d["choices"][0]["message"].get("content") or "", "finish": d["choices"][0].get("finish_reason"), "seconds": round(time.time() - t0, 1),
            "prompt": u.get("prompt_tokens"), "cached": (u.get("prompt_tokens_details") or {}).get("cached_tokens"), "out": u.get("completion_tokens")}

# ---- the document
R = random.Random(SEED)
recs = []                                                 # (number, [w1, w2, w3, w4], units)
for i in range(n):
    w = [R.choice(W) for _ in range(4)]; u = R.randint(10, 999); recs.append((10000 + i, w, u))
def line(r): return f"Record {r[0]}: the {r[1][0]} {r[1][1]} moved {r[2]} units toward the {r[1][2]} {r[1][3]}."
DEPOTS = ["Calder", "Caldor", "Marlow", "Marlowe", "Oswin", "Tarrow", "Wexley", "Hollin", "Quenby", "Sorrel"]
used = set()
def newcode():
    while True:
        c = R.randint(10000, 99999)
        if c not in used: used.add(c); return c
rev = {}                                                  # depot -> [(iso date, code)] oldest first
for d in DEPOTS:
    days = sorted(R.sample(range(0, 1000), R.choice([2, 3, 3, 4])))
    rev[d] = [((datetime.date(2023, 1, 1) + datetime.timedelta(days=x)).isoformat(), newcode()) for x in days]
cur = {d: rev[d][-1][1] for d in DEPOTS}; prev = {d: rev[d][-2][1] for d in DEPOTS}
COUR = ["Odalys Brennan", "Benedek Castellan", "Mirela Dunmore", "Tobias Greaves", "Tobias Graves", "Ysolde Evander", "Casimir Fairholt", "Lavinia Halloran", "Emeric Ivers", "Sabine Kessler"]
assign = {c: R.choice(DEPOTS) for c in COUR}
while assign["Tobias Greaves"] == assign["Tobias Graves"]: assign["Tobias Graves"] = R.choice(DEPOTS)
SUP = ["Aldous Pike", "Renata Voss", "Gideon Marsh", "Imre Sandoval"]; oversee = dict(zip(SUP, R.sample(COUR, 4)))
MAN = ["Corinna Vale", "Lucan Thorne", "Petra Lindqvist"]; manages = dict(zip(MAN, R.sample(SUP, 3)))
while True:
    ids = R.sample(range(1000, 9999), 40)
    ship = [(f"SH-{i}", R.choice(["URGENT", "ROUTINE"]), R.randint(3, 240), R.choice(DEPOTS)) for i in ids]
    top = sorted(s[2] for s in ship)
    if top[-1] != top[-2] and "SH-1007" not in [s[0] for s in ship]: break
notices = [(f"NOTICE: as of {dt} the access code of Depot {d} is {c}.", ("code", d, dt)) for d in DEPOTS for dt, c in rev[d]]
notices += [(f"NOTICE: courier {c} is assigned to Depot {d}.", ("courier", c)) for c, d in assign.items()]
notices += [(f"NOTICE: supervisor {s} oversees courier {c}.", ("sup", s)) for s, c in oversee.items()]
notices += [(f"NOTICE: regional manager {m} is responsible for supervisor {s}.", ("man", m)) for m, s in manages.items()]
notices += [(f"NOTICE: shipment {i} ({k}, {w} kg) is bound for Depot {d}.", ("ship", i)) for i, k, w, d in ship]
R.shuffle(notices)
slots = sorted(R.sample(range(int(n * 0.02), int(n * 0.98)), len(notices)))    # a notice goes before record line slots[k]; all slots differ
where = {}; doc = []; si = 0
for i, r in enumerate(recs):
    if si < len(slots) and slots[si] == i:
        where[notices[si][1]] = i; doc.append(notices[si][0]); si += 1
    doc.append(line(r))
document = "\n".join(doc)

# ---- the questions
Q = []
def add(kind, q, want): Q.append({"kind": kind, "q": q, "want": str(want)})
multi = [d for d in DEPOTS if len(rev[d]) >= 3]
for d in ["Calder", "Caldor", "Marlow", "Marlowe"] + [x for x in DEPOTS[4:] if x in multi][:2]: add("current", f"What is the current access code of Depot {d}?", cur[d])
for d in multi[:2]: add("previous", f"Which access code of Depot {d} was valid just before the current one?", prev[d])
for c in ["Tobias Greaves", "Tobias Graves", COUR[0]]: add("two-hop", f"What is the current access code of the depot that courier {c} is assigned to?", cur[assign[c]])
for s in SUP[:2]: add("three-hop", f"Supervisor {s} oversees one courier. What is the current access code of the depot that courier is assigned to?", cur[assign[oversee[s]]])
for m in MAN: add("four-hop", f"Regional manager {m} is responsible for one supervisor, who oversees one courier. What is the current access code of the depot that courier is assigned to?", cur[assign[oversee[manages[m]]]])
per = {d: [s for s in ship if s[3] == d] for d in DEPOTS}
dmax = max(DEPOTS, key=lambda d: len(per[d])); durg = max(DEPOTS, key=lambda d: sum(s[1] == "URGENT" for s in per[d]))
add("shipments", f"How many shipments in the text are bound for Depot {dmax}?", len(per[dmax]))
add("shipments", f"What is the total weight in kg of the URGENT shipments bound for Depot {durg}?", sum(s[2] for s in per[durg] if s[1] == "URGENT"))
add("shipments", "Which shipment in the text is the heaviest? Give its ID.", max(ship, key=lambda s: s[2])[0])
add("shipments", "How many shipments in the text weigh more than 200 kg?", sum(s[2] > 200 for s in ship))
add("shipments", "What is the total weight in kg of all the shipments marked ROUTINE?", sum(s[2] for s in ship if s[1] == "ROUTINE"))
add("shipments", "How many different depots receive at least one URGENT shipment?", len({s[3] for s in ship if s[1] == "URGENT"}))
for f in (0.08, 0.33, 0.61, 0.87):
    a = int(n * f); add("range-sum", f"What is the total number of units moved by Records {recs[a][0]} to {recs[a + 7][0]} inclusive (8 consecutive records)?", sum(r[2] for r in recs[a:a + 8]))
for f in (0.17, 0.49, 0.79):
    a = int(n * f)
    while sorted(r[2] for r in recs[a:a + 20])[-1] == sorted(r[2] for r in recs[a:a + 20])[-2]: a += 1
    add("range-max", f"Among Records {recs[a][0]} to {recs[a + 19][0]} inclusive (20 consecutive records), which record moved the most units? Give the record number.", max(recs[a:a + 20], key=lambda r: r[2])[0])
for f in (0.27, 0.71):
    a = int(n * f); cnt = {}
    for r in recs[a:a + 12]:
        for w in r[1]: cnt[w] = cnt.get(w, 0) + 1
    w = max(sorted(cnt), key=lambda x: cnt[x])
    add("word-count", f"In Records {recs[a][0]} to {recs[a + 11][0]} inclusive (12 consecutive records), how many times does the word '{w}' appear?", cnt[w])
for a, b in ((COUR[1], COUR[7]), (COUR[2], COUR[8]), (COUR[5], COUR[9])):
    first = a if where[("courier", a)] < where[("courier", b)] else b
    add("order", f"Which notice comes earlier in the text: the one that assigns courier {a} or the one that assigns courier {b}? Answer with that courier's surname.", first.split()[1])
for f in (0.4, 0.7):
    a = int(n * f); b = a + 400
    add("between", f"How many NOTICE lines are there between Record {recs[a][0]} and Record {recs[b][0]}?", sum(a < s <= b for s in slots))
for c in (COUR[6], COUR[3]):
    add("before", f"Which record number is on the line immediately before the notice that assigns courier {c}?", recs[where[("courier", c)] - 1][0])
nomgr = [s for s in SUP if s not in manages.values()][0]
add("absent", "What is the current access code of Depot Zennor?", "NONE"); add("absent", "Which depot is courier Leopold Ashcombe assigned to?", "NONE")
add("absent", "How much does shipment SH-1007 weigh?", "NONE"); add("absent", f"Which regional manager is responsible for supervisor {nomgr}?", "NONE")
random.Random(SEED + 1).shuffle(Q)

RULES = ("\n\nThe text above is a log of records with some NOTICE lines mixed in. I will ask questions about it, one at a time. Answer only from the text.\n"
         "- Several notices can give an access code for the same depot: the one with the latest date is the current code.\n"
         "- Names that look alike are different (Depot Calder is not Depot Caldor).\n"
         "- If the text does not contain the answer, the answer is NONE.\n"
         "- Keep the visible reply short: at most two lines before the ANSWER line.\n"
         "End every reply with a line of the form 'ANSWER: <value>' with just the value.\n\nFirst question: ")

def score(item, text):
    m = re.findall(r"ANSWER:\s*(.+)", text or ""); got = m[-1].strip().strip("*`'\" .") if m else ""
    low = got.lower(); want = item["want"]
    if want == "NONE": return bool(re.search(r"\bnone\b", low)), got
    if re.search(r"\bnone\b", low): return False, got
    if want.isdigit(): return want in re.findall(r"\d+", re.sub(r"(?<=\d)[,.](?=\d{3}(?!\d))", "", low)), got
    if want.startswith("SH-"): return want[3:] in re.findall(r"\d+", low), got
    return bool(re.search(r"(?<![a-z])" + re.escape(want.lower()) + r"(?![a-z])", low)), got

if DRY:
    print(f"{n} record lines, {len(notices)} notices, {len(document):,} characters, {len(Q)} questions")
    for d in DEPOTS: print("  Depot", d, rev[d], "<- couriers", [c for c in COUR if assign[c] == d])
    for it in Q: print(f"  {it['kind']:<10} {it['want']:<8} {it['q']}")
    sys.exit()

msgs = [{"role": "user", "content": document + RULES + Q[0]["q"]}]; rows = []; t_start = time.time(); first = None
for i, item in enumerate(Q):
    if i: msgs.append({"role": "user", "content": item["q"]})
    try:
        r = post(msgs, MAXTOK); ok, got = score(item, r["text"])
    except Exception as e:
        r = {"text": "", "seconds": None, "prompt": None, "cached": None, "out": None, "finish": "error"}; ok, got = False, f"<error: {e}>"[:120]
    msgs.append({"role": "assistant", "content": r["text"] or "ANSWER: (no reply)"})
    rows.append({"kind": item["kind"], "q": item["q"], "want": item["want"], "ok": ok, "got": got[:80], "seconds": r["seconds"], "prompt": r["prompt"], "cached": r["cached"], "out": r["out"], "finish": r["finish"]})
    print(f"[{i + 1}/{len(Q)}] {'OK ' if ok else 'BAD'} {item['kind']:<10} {r['seconds']} s  prompt {r['prompt']} cached {r['cached']} out {r['out']}  got={got[:40]!r}" + ("" if ok else f" want={item['want']!r}"), flush=True)
    if first is None: first = r
    kinds = {}
    for x in rows: k = kinds.setdefault(x["kind"], [0, 0]); k[0] += x["ok"]; k[1] += 1
    res = {"model": MODEL, "record_lines": n, "notices": len(notices), "document_prompt_tokens": first["prompt"], "first_read_seconds": first["seconds"], "score": sum(x["ok"] for x in rows), "of": len(rows),
           "by_kind": {k: f"{a}/{b}" for k, (a, b) in kinds.items()}, "minutes": round((time.time() - t_start) / 60, 1), "output_tokens": sum(x["out"] or 0 for x in rows), "rows": rows}
    json.dump(res, open(OUT, "w", encoding="utf-8"), indent=1)
print(f"\n{MODEL} hard long document {first['prompt']} tokens: {res['score']}/{res['of']}  " + "  ".join(f"{k} {v}" for k, v in res["by_kind"].items()) + f"  ({res['minutes']} min, first read {first['seconds']} s, {res['output_tokens']} output tokens)")
