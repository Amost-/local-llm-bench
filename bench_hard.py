"""Harder quality test (written 2026-12-05, after bench.py turned out to be at its ceiling for Gyro-S and Qwen4: 125-126 of 127).

Same rules as bench.py: every expected answer is COMPUTED by this script (or by running reference code), never typed by hand,
so a wrong key is a bug in the script, not a wrong memory. What is harder:
  arith    6-digit x 6-digit products, modular powers, long division, exact fractions (bench.py: 3-4 digit arithmetic)
  hex      32-bit chains (xor, add, rotate, byte swap), two's complement, float32 bit patterns, checksums
  number   divisor counts, Euler phi, k-th prime, modular inverse, Collatz length, base 7
  strings  Vigenere, run-length, longest palindrome, anagram groups: long inputs where one slip loses the answer
  dates    weekdays centuries away, Easter Sunday, ISO weeks, Friday the 13ths
  pyout    15 programs built around Python traps (mutable defaults, late binding, MRO, finally, aliasing, walrus)
  logic    GENERATED puzzles with a solution proven unique by brute force: 6-7 people in a row, knights and knaves,
           water jugs (fewest moves), lattice paths around blocked cells
  word     multi-step problems with exact answers (reduced fractions, cents)
  json     data transformations checked as JSON values
  coding   20 functions at interview "medium/hard" level, each run against hidden tests made from a reference solution
  tools    10 questions that need 10-30 tool calls each on the same small company/files world as bench.py

usage: py bench_hard.py --selfcheck
       py bench_hard.py --base http://127.0.0.1:8094 --model NAME --out results.json [--max-tokens 8192] [--only cat1,cat2]
       py bench_hard.py --compare A.json B.json
"""
import argparse, collections, datetime, fractions, heapq, itertools, json, math, os, random, re, struct, sys, time, contextlib, io

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench as B

Fr = fractions.Fraction
TAIL = "\n\nFinish with a last line of the form: ANSWER: <answer>"
SEED = 20261205

# ---------------------------------------------------------------- small maths helpers
def is_prime(n):
    if n < 2: return False
    i = 2
    while i * i <= n:
        if n % i == 0: return False
        i += 1
    return True
def factorize(n):
    f = {}; d = 2
    while d * d <= n:
        while n % d == 0: f[d] = f.get(d, 0) + 1; n //= d
        d += 1
    if n > 1: f[n] = f.get(n, 0) + 1
    return f
def easter(y):                                  # Gregorian Easter Sunday (anonymous algorithm)
    a = y % 19; b, c = divmod(y, 100); d, e = divmod(b, 4); f = (b + 8) // 25; g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30; i, k = divmod(c, 4); l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451; mo = (h + l - 7 * m + 114) // 31; da = (h + l - 7 * m + 114) % 31 + 1
    return datetime.date(y, mo, da)

WORDS = ("amber basin cedar delta ember fjord garnet harbor iris juniper kelp lantern meadow nickel orchard pebble quartz river saffron timber umber valley "
         "willow yarrow zinc copper marble thistle canyon glacier beacon cipher dagger engine falcon gravel hollow island jasper kernel ladder mirror needle "
         "oracle pillar quiver ribbon signal temple urchin velvet window zephyr").split()
NAMES = ["Ada", "Bruno", "Carla", "Dario", "Elena", "Fabio", "Gina", "Hugo", "Irene", "Jonas", "Kira", "Luca", "Marta", "Nico", "Olga", "Paolo"]

# ---------------------------------------------------------------- question builders
def build_questions():
    out = []
    def add(cat, prompt, want, kind):
        n = sum(1 for i in out if i["cat"] == cat) + 1
        out.append({"id": f"{cat}-{n}", "cat": cat, "prompt": prompt + TAIL, "want": want, "kind": kind})

    # ---- arithmetic
    R = random.Random(SEED + 1)
    for _ in range(4):
        a, b = R.randint(100000, 999999), R.randint(100000, 999999)
        add("arith", f"Compute {a} x {b} exactly. Give just the number.", a * b, "num")
    for m in (997, 7919):
        a, e = R.randint(100, 999), R.randint(60, 300)
        add("arith", f"Compute {a}^{e} mod {m}. Give just the number.", pow(a, e, m), "num")
    n, d = R.randint(10 ** 11, 10 ** 12 - 1), R.randint(10007, 99991)
    add("arith", f"Divide {n} by {d}. Give the integer quotient and the remainder, separated by a space.", [n // d, n % d], "nums")
    add("arith", "Compute the sum of the cubes of all integers from 17 to 43 inclusive. Give just the number.", sum(i ** 3 for i in range(17, 44)), "num")
    fr = Fr(7, 12) + Fr(5, 18) - Fr(11, 45) + Fr(3, 20)
    add("arith", "Compute 7/12 + 5/18 - 11/45 + 3/20 as a single fraction in lowest terms (form a/b).", f"{fr.numerator}/{fr.denominator}", "frac")
    n = R.randint(10 ** 11, 10 ** 12 - 1)
    add("arith", f"What is the integer part of the square root of {n}? Give just the number.", math.isqrt(n), "num")

    # ---- hex and bits
    R = random.Random(SEED + 2)
    r32 = lambda: R.randint(0x10000000, 0xFFFFFFFF)
    a, b, c = r32(), r32(), r32()
    add("hex", f"Compute ((0x{a:08X} XOR 0x{b:08X}) + 0x{c:08X}) modulo 2^32. Answer in hexadecimal.", ((a ^ b) + c) & 0xFFFFFFFF, "hex")
    a, k = r32(), R.choice([5, 7, 11, 13])
    add("hex", f"Rotate the 32-bit value 0x{a:08X} left by {k} bits (bits shifted out on the left come back in on the right). Answer in hexadecimal.", ((a << k) | (a >> (32 - k))) & 0xFFFFFFFF, "hex")
    a = R.randint(2 ** 60, 2 ** 64 - 1)
    add("hex", f"How many bits are set to 1 in the 64-bit value 0x{a:016X}? Give just the number.", bin(a).count("1"), "num")
    a = r32()
    add("hex", f"The 32-bit value 0x{a:08X} is stored little-endian and read back big-endian (its four bytes are reversed). What value is read? Answer in hexadecimal.", int.from_bytes(a.to_bytes(4, "little"), "big"), "hex")
    a = 0xFFFFFFFF - R.randint(1000, 99999)
    add("hex", f"Interpret 0x{a:08X} as a signed 32-bit two's-complement integer. Give its decimal value.", a - 2 ** 32, "num")
    x0 = R.randint(10000, 99999)
    add("hex", f"A generator computes x1 = (x0 * 1103515245 + 12345) mod 2^31 and returns (x1 >> 16) AND 0x7FFF. For x0 = {x0}, what decimal number does it return?", (((x0 * 1103515245 + 12345) % 2 ** 31) >> 16) & 0x7FFF, "num")
    a = R.randint(0x1000, 0xFFFF)
    add("hex", f"Reverse the order of the 16 bits of 0x{a:04X} (bit 0 becomes bit 15, and so on). Answer in hexadecimal.", int(f"{a:016b}"[::-1], 2), "hex")
    a, b, c = r32(), r32(), r32()
    add("hex", f"Compute ((0x{a:08X} AND (NOT 0x{b:08X})) OR (0x{c:08X} >> 4)) as a 32-bit value. Answer in hexadecimal.", ((a & ~b) | (c >> 4)) & 0xFFFFFFFF, "hex")
    fv = R.choice([-12.5, 25.75, -0.15625, 100.5, -6.25])
    add("hex", f"The 32-bit pattern 0x{struct.unpack('>I', struct.pack('>f', fv))[0]:08X} is an IEEE 754 single-precision float. What decimal number is it?", fv, "num")
    s = " ".join(R.sample(WORDS, 3)).title()
    add("hex", f"XOR together the ASCII codes of all the characters of the string \"{s}\" (spaces included). Answer in hexadecimal.", eval("^".join(str(ord(ch)) for ch in s)), "hex")

    # ---- number theory
    R = random.Random(SEED + 3)
    n = 2 ** R.randint(3, 6) * 3 ** R.randint(2, 4) * 5 ** R.randint(1, 2) * R.choice([7, 11, 13]) ** R.randint(1, 2)
    add("number", f"How many positive divisors does {n} have? Give just the number.", math.prod(e + 1 for e in factorize(n).values()), "num")
    n = R.choice([3, 5]) ** 2 * R.choice([7, 11]) * R.choice([13, 17, 19]) * R.choice([23, 29, 31])
    phi = n
    for p in factorize(n): phi = phi // p * (p - 1)
    add("number", f"Compute Euler's totient function phi({n}). Give just the number.", phi, "num")
    k = R.randint(160, 400); primes = [p for p in range(2, 4000) if is_prime(p)]
    add("number", f"What is the {k}th prime number (2 is the 1st)? Give just the number.", primes[k - 1], "num")
    p, q = R.choice([p for p in primes if 150 < p < 320]), R.choice([p for p in primes if 600 < p < 1000])
    add("number", f"{p * q} is the product of two primes. What is the smaller one? Give just the number.", p, "num")
    m = R.choice([p for p in primes if 900 < p < 1100]); a = R.randint(100, 800)
    add("number", f"Find the multiplicative inverse of {a} modulo {m} (the number x with 0 < x < {m} and {a}*x = 1 mod {m}).", pow(a, -1, m), "num")
    lo = R.randint(1000, 3000)
    add("number", f"How many prime numbers are there between {lo} and {lo + 250} inclusive? Give just the number.", sum(is_prime(i) for i in range(lo, lo + 251)), "num")
    n = R.randint(2000, 9000)
    add("number", f"What is the sum of all proper divisors of {n} (all positive divisors except {n} itself)? Give just the number.", sum(i for i in range(1, n) if n % i == 0), "num")
    n = R.randint(200000, 900000); t = ""; x = n
    while x: t = str(x % 7) + t; x //= 7
    add("number", f"Write the decimal number {n} in base 7. Give just the base-7 digits.", t, "exact")
    n = R.choice([97, 171, 231, 313, 327, 649, 703, 871])
    steps = 0; x = n
    while x != 1: x = x // 2 if x % 2 == 0 else 3 * x + 1; steps += 1
    add("number", f"Start with {n}. Repeat: if the number is even halve it, otherwise multiply by 3 and add 1. How many steps does it take to reach 1? Give just the number.", steps, "num")
    g = R.choice([p for p in primes if 1000 < p < 3000]); a, b = g * R.randint(100000, 900000), g * R.randint(100000, 900000)
    add("number", f"What is the greatest common divisor of {a} and {b}? Give just the number.", math.gcd(a, b), "num")

    # ---- strings
    R = random.Random(SEED + 4)
    plain = "the archive opens when the third lantern is lit at midnight"; key = "quartz"; ki = 0; ciph = ""
    for ch in plain:
        if ch.isalpha(): ciph += chr((ord(ch) - 97 + ord(key[ki % len(key)]) - 97) % 26 + 97); ki += 1
        else: ciph += ch
    add("strings", f"This text was encrypted with a Vigenere cipher using the key QUARTZ (A shifts by 0, B by 1, ...; the key advances only on letters, spaces are unchanged). Decrypt it:\n{ciph}\nGive the plaintext.", plain, "text")
    sent = " ".join(R.choice(WORDS) for _ in range(45)); letter = R.choice("rel")
    add("strings", f"How many times does the letter '{letter}' appear in this text?\n{sent}\nGive just the number.", sent.count(letter), "num")
    ws = R.sample(WORDS, 9); rv = ws[::-1]; rv = [w[::-1] if i % 2 else w for i, w in enumerate(rv)]
    add("strings", f"Take the sentence: {' '.join(ws)}\nReverse the order of the words. Then, in the new sentence, reverse the letters of every second word (the 2nd, 4th, 6th and 8th). Give the resulting sentence.", " ".join(rv), "text")
    runs = []; prev = ""
    for _ in range(15):
        ch = R.choice([c for c in "abcd" if c != prev]); runs.append((ch, R.randint(1, 5))); prev = ch
    add("strings", f"Run-length encode this string as each letter followed by the length of its run, including runs of length 1 (example: aaabcc -> a3b1c2):\n{''.join(c * k for c, k in runs)}", "".join(f"{c}{k}" for c, k in runs), "text")
    while True:
        s = "".join(R.choice("abc") for _ in range(36))
        pals = sorted({s[i:j] for i in range(len(s)) for j in range(i + 1, len(s) + 1) if s[i:j] == s[i:j][::-1]}, key=len)
        if len(pals[-1]) >= 7 and len(pals[-2]) < len(pals[-1]): break
    add("strings", f"What is the longest palindromic substring (a contiguous part that reads the same backwards) of this string?\n{s}", pals[-1], "text")
    s = "".join(R.choice("ab") for _ in range(40))
    add("strings", f"How many different substrings of length 4 occur in this string?\n{s}\nGive just the number.", len({s[i:i + 4] for i in range(len(s) - 3)}), "num")
    ws = R.sample(WORDS, 12); srt = sorted(ws, key=lambda w: (w[-1], len(w), w))
    add("strings", f"Sort these words by their LAST letter (a to z); break ties by length (shorter first), then alphabetically:\n{' '.join(ws)}\nWhich word is 7th in the sorted list?", srt[6], "text")
    s = "".join(R.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(48))
    add("strings", f"From this string take every third character, starting with the character at index 2 (indexes start at 0), so indexes 2, 5, 8, ...:\n{s}\nGive the characters joined together.", s[2::3], "text")
    base = R.sample([w for w in WORDS if len(w) == 6], 6); sizes = [4, 3, 2, 2, 1, 1]; ws = []
    for w, k in zip(base, sizes):
        seen = {w}
        while len(seen) < k:
            l = list(w); R.shuffle(l); seen.add("".join(l))
        ws += sorted(seen)
    R.shuffle(ws)
    add("strings", f"Group these 13 strings into sets of anagrams (strings made of exactly the same letters):\n{' '.join(ws)}\nHow many sets contain at least 2 strings, and how many strings are in the largest set? Give the two numbers separated by a space.", [4, 4], "nums")
    ph = " ".join(R.sample(WORDS, 5)); rot = "".join(chr((ord(c) - 97 + 13) % 26 + 97) if c.isalpha() else c for c in ph)
    add("strings", f"Apply ROT13 to this phrase, then reverse the whole result character by character:\n{ph}", rot[::-1], "text")

    # ---- dates
    R = random.Random(SEED + 5)
    DAY = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    for lo, hi in ((1600, 1800), (2100, 2300)):
        d = datetime.date(R.randint(lo, hi), R.randint(1, 12), R.randint(1, 28))
        add("dates", f"What day of the week is {d.day} {d.strftime('%B')} {d.year} in the Gregorian calendar? Give just the day name.", DAY[d.weekday()], "text")
    d1 = datetime.date(R.randint(1890, 1950), R.randint(1, 12), R.randint(1, 28)); d2 = datetime.date(R.randint(2005, 2030), R.randint(1, 12), R.randint(1, 28))
    add("dates", f"How many days are there from {d1.isoformat()} to {d2.isoformat()} (count the days between them: from a date to the next day is 1)? Give just the number.", (d2 - d1).days, "num")
    d = datetime.date(R.randint(1995, 2025), R.randint(1, 12), R.randint(1, 28)); k = R.randint(2500, 9000)
    add("dates", f"What is the date {k} days after {d.isoformat()}? Answer as YYYY-MM-DD.", (d + datetime.timedelta(days=k)).isoformat(), "exact")
    d = datetime.date(R.randint(2027, 2040), R.choice([1, 12]), R.randint(26, 31) if True else 1)
    add("dates", f"What is the ISO 8601 week number of {d.isoformat()}? Give just the number.", d.isocalendar()[1], "num")
    y0 = R.randint(2030, 2060)
    add("dates", f"How many times does the 13th of a month fall on a Friday in the years {y0} to {y0 + 9} inclusive? Give just the number.",
        sum(datetime.date(y, m, 13).weekday() == 4 for y in range(y0, y0 + 10) for m in range(1, 13)), "num")
    y = R.randint(2031, 2070)
    add("dates", f"On what date is Easter Sunday in the year {y} (Western, Gregorian calendar)? Answer as YYYY-MM-DD.", easter(y).isoformat(), "exact")
    y, m = R.randint(2027, 2045), R.randint(1, 12); last = datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1)
    while last.weekday() != 0: last -= datetime.timedelta(days=1)
    add("dates", f"What is the date of the last Monday of {last.strftime('%B')} {y}? Answer as YYYY-MM-DD.", last.isoformat(), "exact")

    # ---- Python output
    for src in PY_SNIPPETS:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf): exec(src, {"__name__": "snippet"})
        add("pyout", "What does this Python 3 program print? Give the exact output on one line.\n\n```python\n" + src.strip() + "\n```", buf.getvalue().strip(), "exact")

    # ---- logic (generated, solution unique by brute force)
    R = random.Random(SEED + 6)
    for n in (6, 6, 6, 7, 7):
        text, order = gen_order(R, n)
        add("logic", text + "\nGive the full order from left to right, names separated by commas.", ", ".join(order), "text")
    for _ in range(3):
        text, knights = gen_knights(R)
        add("logic", text + "\nWho are the knights? Give their names separated by commas, in alphabetical order.", ", ".join(sorted(knights)), "text")
    A, Bj, T = 7, 11, 5
    add("logic", f"You have two unmarked jugs of {A} and {Bj} litres and a tap. One move is: fill a jug completely, empty a jug completely, or pour one jug into the other until the first is empty or the second is full. "
                 f"Starting with both jugs empty, what is the smallest number of moves after which one of the jugs holds exactly {T} litres? Give just the number.", jug_moves(A, Bj, T), "num")
    blocked = set()
    while len(blocked) < 9:
        c = (R.randint(0, 7), R.randint(0, 7))
        if c not in ((0, 0), (7, 7)): blocked.add(c)
    paths = [[0] * 8 for _ in range(8)]
    for r in range(8):
        for c in range(8):
            if (r, c) in blocked: continue
            paths[r][c] = 1 if (r, c) == (0, 0) else (paths[r - 1][c] if r else 0) + (paths[r][c - 1] if c else 0)
    add("logic", "A robot stands on the top-left cell (row 0, column 0) of an 8 x 8 grid and must reach the bottom-right cell (row 7, column 7). Each move goes one cell right or one cell down. "
                 f"These cells are blocked (row, column): {', '.join(str(b) for b in sorted(blocked))}. How many different routes are there? Give just the number.", paths[7][7], "num")

    # ---- word problems (exact)
    t_all = Fr(1, 5) + Fr(1, 8) - Fr(1, 20); left = 1 - 2 * t_all; total = 2 + left / (Fr(1, 8) - Fr(1, 20))
    add("word", "Pipe A fills a tank in 5 hours, pipe B in 8 hours, and an open drain empties the full tank in 20 hours. The tank starts empty with A, B and the drain all open. After 2 hours pipe A is closed; B and the drain stay open. "
                "After how many hours from the start is the tank full? Give the number of hours (a fraction a/b if needed).", f"{total.numerator}/{total.denominator}", "frac")
    deck = [(r, s) for r in range(13) for s in range(4)]
    pr = Fr(sum(1 for x, y in itertools.combinations(deck, 2) if x[0] == y[0] or x[1] == y[1]), math.comb(52, 2))
    add("word", "Two cards are drawn at random without replacement from a standard 52-card deck. What is the probability that they have the same suit or the same rank? Give a fraction in lowest terms (a/b).", f"{pr.numerator}/{pr.denominator}", "frac")
    pr = Fr(sum(1 for d in itertools.product(range(1, 7), repeat=3) if (d[0] * d[1] * d[2]) % 6 == 0), 216)
    add("word", "Three fair six-sided dice are rolled. What is the probability that the product of the three numbers is divisible by 6? Give a fraction in lowest terms (a/b).", f"{pr.numerator}/{pr.denominator}", "frac")
    add("word", "In how many different ways can the letters of the word ASSESSMENT be arranged so that no two letters S are next to each other? Give just the number.", count_no_adjacent("ASSESSMENT", "S"), "num")
    amt = Fr(12500) * (1 + Fr(48, 1000) / 12) ** 30; cents = int(amt * 100 + Fr(1, 2))
    add("word", "12,500 euros are invested at a nominal annual interest rate of 4.8%, compounded monthly. What is the balance after 30 months, rounded to the nearest cent? Give just the amount.", cents / 100, "num")
    head = Fr(90) * Fr(40, 60); meet = head + 90 * (420 - head) / (90 + 120)
    add("word", "Towns A and B are 420 km apart on a straight railway. A train leaves A at 08:00 towards B at 90 km/h. Another train leaves B at 08:40 towards A at 120 km/h. "
                "How far from A do they meet, in km? Give a fraction in lowest terms (a/b).", f"{meet.numerator}/{meet.denominator}", "frac")
    An, Br = 38, 14; assert An - 4 == 3 * (Br - 4) + 4 and An + Br + 20 == 72
    Ca = (An - Br) - 5
    add("word", "Four years ago Anna's age was 4 more than three times Bruno's age at that time. In 10 years the sum of their ages will be 72. Carla is 5 years younger than Anna was on the day Bruno was born. "
                "How old will Carla be when Bruno is as old as Anna is now? Give just the number.", Ca + (An - Br), "num")
    add("word", "Three lighthouses flash every 12, 18 and 40 seconds. They all flash together at time 0. Counting only the instants from second 1 to second 3600 inclusive, at how many instants do at least two of them flash at the same time? Give just the number.",
        sum(1 for t in range(1, 3601) if (t % 12 == 0) + (t % 18 == 0) + (t % 40 == 0) >= 2), "num")
    pr = (Fr(1, 250) * Fr(96, 100)) / (Fr(1, 250) * Fr(96, 100) + Fr(249, 250) * Fr(3, 100))
    add("word", "A disease affects 1 person in 250. A test detects it in 96% of sick people and gives a (false) positive in 3% of healthy people. A randomly chosen person tests positive. "
                "What is the probability that this person is sick? Give a fraction in lowest terms (a/b).", f"{pr.numerator}/{pr.denominator}", "frac")
    bag = ["r"] * 5 + ["b"] * 4 + ["g"] * 3
    pr = Fr(sum(1 for c in itertools.combinations(range(12), 4) if sum(bag[i] == "r" for i in c) == 2 and any(bag[i] == "g" for i in c)), math.comb(12, 4))
    add("word", "A bag holds 5 red, 4 blue and 3 green balls. Four balls are drawn at random without replacement. What is the probability of getting exactly 2 red balls and at least 1 green ball? Give a fraction in lowest terms (a/b).",
        f"{pr.numerator}/{pr.denominator}", "frac")

    # ---- JSON transformations
    R = random.Random(SEED + 7)
    custs = ["acme", "borea", "cinder", "dovetail", "elmtree"]; lines = [[R.choice(custs), R.choice(["bolt", "gear", "pipe", "valve"]), R.randint(1, 12), R.randint(150, 4999)] for _ in range(14)]
    tot = collections.defaultdict(int)
    for c, _, q, p in lines: tot[c] += q * p
    cut = sorted(tot.values())[1] + 1
    add("json", f"Each row is [customer, item, quantity, unit_price_in_cents]:\n{json.dumps(lines)}\nCompute the total in cents per customer and keep only the customers whose total is at least {cut}. "
                "Reply with a JSON object mapping customer to total, on the ANSWER line.", {c: v for c, v in tot.items() if v >= cut}, "jsonv")
    nested = {"id": R.randint(100, 999), "owner": {"name": "Rita", "tags": ["x", "y"], "address": {"city": "Bari", "zip": "70121"}}, "items": [{"sku": "A1", "qty": 2}, {"sku": "B7", "qty": 5, "opts": {"gift": True}}], "active": False}
    def flat(v, pre=""):
        if isinstance(v, dict): return {k2: v2 for k, x in v.items() for k2, v2 in flat(x, f"{pre}{k}.").items()}
        if isinstance(v, list): return {k2: v2 for i, x in enumerate(v) for k2, v2 in flat(x, f"{pre}{i}.").items()}
        return {pre[:-1]: v}
    add("json", f"Flatten this JSON into one object whose keys are dotted paths (list positions as numbers, e.g. \"items.0.sku\") and whose values are the leaf values:\n{json.dumps(nested)}\nReply with the JSON object on the ANSWER line.", flat(nested), "jsonv")
    recs = [{"id": i, "team": R.choice(["red", "blue", "green"]), "score": R.randint(40, 99), "age": R.randint(20, 45)} for i in range(1, 15)]
    sel = [r["id"] for r in sorted((r for r in recs if r["score"] >= 60 and r["team"] != "green"), key=lambda r: (-r["score"], r["age"], r["id"]))]
    add("json", f"Records:\n{json.dumps(recs)}\nKeep the records with score at least 60 whose team is not \"green\". Sort them by score (highest first), then by age (youngest first), then by id. "
                "Reply with the JSON list of their ids in that order, on the ANSWER line.", sel, "jsonv")
    stock = {"north": {"bolt": 40, "gear": 12, "pipe": 7}, "south": {"bolt": 5, "gear": 30, "pipe": 22}}; tx = []; cur = json.loads(json.dumps(stock))
    for _ in range(14):
        kind = R.choice(["in", "out", "move"]); wh = R.choice(["north", "south"]); it = R.choice(["bolt", "gear", "pipe"]); q = R.randint(1, 9)
        if kind == "in": cur[wh][it] += q; tx.append(f"in {wh} {it} {q}")
        elif kind == "out" and cur[wh][it] >= q: cur[wh][it] -= q; tx.append(f"out {wh} {it} {q}")
        elif kind == "move" and cur[wh][it] >= q:
            other = "south" if wh == "north" else "north"; cur[wh][it] -= q; cur[other][it] += q; tx.append(f"move {wh}->{other} {it} {q}")
    add("json", f"Starting stock:\n{json.dumps(stock)}\nApply these transactions in order (\"in\" adds, \"out\" removes, \"move a->b\" transfers):\n" + "\n".join(tx) + "\nReply with the final stock as a JSON object of the same shape, on the ANSWER line.", cur, "jsonv")
    meets = []
    for _ in range(9):
        st = R.randint(8 * 60, 17 * 60); meets.append([st, st + R.choice([20, 30, 45, 60, 90])])
    R.shuffle(meets); mg = []
    for s, e in sorted(meets):
        if mg and s <= mg[-1][1]: mg[-1][1] = max(mg[-1][1], e)
        else: mg.append([s, e])
    hm = lambda t: f"{t // 60:02d}:{t % 60:02d}"
    add("json", "Meetings as [start, end]:\n" + json.dumps([[hm(s), hm(e)] for s, e in meets]) + "\nMerge every group of meetings that overlap or touch (one ends exactly when another starts) into one busy interval. "
                "Reply with the JSON list of busy intervals as [start, end] strings sorted by start, on the ANSWER line.", [[hm(s), hm(e)] for s, e in mg], "jsonv")
    return out

PY_SNIPPETS = ['''
def f(x, acc=[]):
    acc.append(x * len(acc))
    return acc
f(3); f(4)
print(f(5), sum(f(1)))
''', '''
fs = [lambda x, i=i: x + i for i in range(3)] + [lambda x: x * i for i in range(3)]
print([f(10) for f in fs])
''', '''
def g():
    total = 0
    while True:
        x = yield total
        if x is None: break
        total += x * 2
it = g(); next(it)
out = [it.send(v) for v in (1, 2, 3)]
try:
    next(it)
except StopIteration:
    out.append("done")
print(out)
''', '''
class A:
    def who(self): return "A"
    def hi(self): return self.who() + "!"
class B(A):
    def who(self): return "B" + super().who()
class C(A):
    def who(self): return "C" + super().who()
class D(B, C): pass
print(D().hi(), [k.__name__ for k in D.__mro__][:4])
''', '''
s = "abcdefghij"
print(s[::-2], s[-3:1:-1], s[2:8:3], s[8:2:-3])
''', '''
d = {}
for w in "the quick brown fox jumps over the lazy dog the end".split():
    d[len(w)] = d.get(len(w), "") + w[0]
print(sorted(d.items(), key=lambda kv: (-len(kv[1]), kv[0])))
''', '''
calls = 0
def fib(n, memo={}):
    global calls
    calls += 1
    if n < 2: return n
    if n not in memo:
        memo[n] = fib(n - 1) + fib(n - 2)
    return memo[n]
print(fib(12), calls, fib(12), calls)
''', '''
def f(n):
    try:
        if n == 0: raise ValueError
        return "try%d" % n
    except ValueError:
        return "except"
    finally:
        if n == 2: return "finally"
print(f(0), f(1), f(2))
''', '''
a = [[0] * 3] * 2
b = [[0] * 3 for _ in range(2)]
a[0][1] = 5; b[0][1] = 5
c = a[:]; c[1] = [9]; c[0][0] = 7
print(a, b, c)
''', '''
x, n = 0b1011011, 0
while x:
    x &= x - 1
    n += 1
y = 1
for i in range(1, 8):
    y = (y * 3 + i) % 11
print(n, y, -7 // 2, -7 % 3, 7 // -2, round(2.5), round(3.5))
''', '''
def deco(tag):
    def wrap(fn):
        def inner(*a):
            return f"{tag}({fn(*a)})"
        return inner
    return wrap
@deco("a")
@deco("b")
def add(x, y): return x + y
def counter():
    n = 0
    def inc(k=1):
        nonlocal n
        n += k
        return n
    return inc
c1, c2 = counter(), counter()
print(add(1, 2), c1(), c1(5), c2(2), c1())
''', '''
first, *mid, last = range(6)
pairs = list(zip("abcd", mid))
m = {k: v for k, v in pairs if v % 2}
print(first, mid, last, pairs[-1], m, [*m, *m.values()])
''', '''
s = "Mississippi"
print(s.count("ss"), s.find("ssi", 3), s.rsplit("ss", 1), f"{s[:4]:>6}|{len(s):03d}|{3.14159:.2f}|{255:#x}", s.title().swapcase()[:5])
''', '''
from itertools import groupby
words = ["pear", "fig", "plum", "kiwi", "apple", "date", "lime", "nut"]
by = sorted(words, key=len)
print([(k, [w[0] for w in g]) for k, g in groupby(by, key=len)], max(words, key=lambda w: (len(w), w)))
''', '''
data = [5, 3, 8, 1, 9, 2]
seen = []
res = [y for x in data if (y := x * 2) > 6 and not seen.append(y)]
print(res, seen, y, any(v > 17 for v in res), all(seen))
''']

# ---------------------------------------------------------------- puzzle generators
def gen_order(R, n):
    names = R.sample(NAMES, n); truth = names[:]; R.shuffle(truth); pos = {p: i for i, p in enumerate(truth)}
    def cand():
        a, b = R.sample(names, 2); k = R.choice(["left", "adj", "notadj", "between", "end", "notend", "immleft"])
        if k == "left": return (f"{a} sits somewhere to the left of {b}.", lambda p, a=a, b=b: p[a] < p[b])
        if k == "adj": return (f"{a} sits directly next to {b}.", lambda p, a=a, b=b: abs(p[a] - p[b]) == 1)
        if k == "notadj": return (f"{a} does not sit next to {b}.", lambda p, a=a, b=b: abs(p[a] - p[b]) != 1)
        if k == "between":
            d = abs(pos[a] - pos[b]) - 1
            return (f"Exactly {d} {'person sits' if d == 1 else 'people sit'} between {a} and {b}.", lambda p, a=a, b=b, d=d: abs(p[a] - p[b]) - 1 == d)
        if k == "end": return (f"{a} sits at one of the two ends.", lambda p, a=a: p[a] in (0, n - 1))
        if k == "notend": return (f"{a} does not sit at either end.", lambda p, a=a: p[a] not in (0, n - 1))
        return (f"{a} sits immediately to the left of {b}.", lambda p, a=a, b=b: p[a] + 1 == p[b])
    perms = [dict(zip(pm, range(n))) for pm in itertools.permutations(names)]
    clues = []
    while True:
        t, f = cand()
        if not f(pos) or any(t == c[0] for c in clues) or t.startswith("Exactly 0"): continue
        if "immediately" in t and sum("immediately" in c[0] for c in clues) >= 1: continue          # at most one very strong clue
        clues.append((t, f))
        if sum(all(f(p) for _, f in clues) for p in perms) == 1: break
    i = 0
    while i < len(clues):                                                                           # drop clues that are not needed
        rest = clues[:i] + clues[i + 1:]
        if sum(all(f(p) for _, f in rest) for p in perms) == 1: clues = rest
        else: i += 1
    R.shuffle(clues)
    text = f"{n} people sit in a row of {n} seats facing the same way: {', '.join(sorted(names))}.\n" + "\n".join(f"- {t}" for t, _ in clues)
    return text, truth

def gen_knights(R):
    while True:
        names = R.sample(NAMES, 5); kn = {p: R.random() < 0.5 for p in names}
        if not 1 <= sum(kn.values()) <= 4: continue
        worlds = [dict(zip(names, bits)) for bits in itertools.product([True, False], repeat=5)]
        stm = []
        def make(sp):
            for _ in range(200):
                k = R.choice(["is", "same", "count", "atleast"]); others = [p for p in names if p != sp]
                if k == "is":
                    a = R.choice(others); kind = R.choice([True, False])
                    t, f = f"{a} is a {'knight' if kind else 'knave'}.", (lambda w, a=a, kind=kind: w[a] == kind)
                elif k == "same":
                    a, b = R.sample(others, 2); same = R.choice([True, False])
                    t, f = f"{a} and {b} are {'of the same kind' if same else 'of different kinds'}.", (lambda w, a=a, b=b, same=same: (w[a] == w[b]) == same)
                elif k == "count":
                    c = R.randint(1, 4); t, f = f"Exactly {c} of the five of us {'is a knight' if c == 1 else 'are knights'}.", (lambda w, c=c: sum(w.values()) == c)
                else:
                    a, b = R.sample(others, 2); t, f = f"At least one of {a} and {b} is a knave.", (lambda w, a=a, b=b: not (w[a] and w[b]))
                if f(kn) == kn[sp]: return (sp, t, f)                # a knight says something true, a knave something false
        for sp in names: stm.append(make(sp))
        extra = names[:]; R.shuffle(extra)
        ok = lambda w, S: all(f(w) == w[sp] for sp, _, f in S)
        for sp in extra:
            if sum(ok(w, stm) for w in worlds) == 1: break
            stm.append(make(sp))
        if sum(ok(w, stm) for w in worlds) != 1: continue
        text = ("On an island every person is either a knight (every statement true) or a knave (every statement false). Five islanders speak:\n"
                + "\n".join(f"- {sp} says: \"{t}\"" for sp, t, _ in stm))
        return text, [p for p in names if kn[p]]

def jug_moves(A, Bc, T):
    seen = {(0, 0)}; q = collections.deque([((0, 0), 0)])
    while q:
        (a, b), d = q.popleft()
        if a == T or b == T: return d
        pa = min(a, Bc - b); pb = min(b, A - a)
        for s in ((A, b), (a, Bc), (0, b), (a, 0), (a - pa, b + pa), (a + pb, b - pb)):
            if s not in seen: seen.add(s); q.append((s, d + 1))

def count_no_adjacent(word, ch):
    cnt = collections.Counter(word)
    def rec(prev):
        if not any(cnt.values()): return 1
        t = 0
        for c in list(cnt):
            if cnt[c] and not (c == ch and prev == ch):
                cnt[c] -= 1; t += rec(c); cnt[c] += 1
        return t
    return rec("")

# ---------------------------------------------------------------- coding tasks (reference solutions make the expected results)
def _refs():
    def eval_expr(s):
        toks = re.findall(r"\d+|\*\*|[-+*/()]", s); pos = [0]
        peek = lambda: toks[pos[0]] if pos[0] < len(toks) else None
        def take(): pos[0] += 1; return toks[pos[0] - 1]
        def tdiv(a, b):
            q = abs(a) // abs(b); return q if (a >= 0) == (b > 0) else -q
        def expr():
            v = term()
            while peek() in ("+", "-"):
                op = take(); r = term(); v = v + r if op == "+" else v - r
            return v
        def term():
            v = unary()
            while peek() in ("*", "/"):
                op = take(); r = unary(); v = v * r if op == "*" else tdiv(v, r)
            return v
        def unary():
            if peek() == "-": take(); return -unary()
            return power()
        def power():
            v = atom()
            if peek() == "**": take(); return v ** unary()
            return v
        def atom():
            t = take()
            if t == "(": v = expr(); take(); return v
            return int(t)
        return expr()
    def count_lis(nums):
        if not nums: return 0
        n = len(nums); L = [1] * n; C = [1] * n
        for i in range(n):
            for j in range(i):
                if nums[j] < nums[i]:
                    if L[j] + 1 > L[i]: L[i], C[i] = L[j] + 1, C[j]
                    elif L[j] + 1 == L[i]: C[i] += C[j]
        m = max(L); return sum(c for l, c in zip(L, C) if l == m)
    def min_window(s, t):
        need = collections.Counter(t); best = ""
        for i in range(len(s)):
            have = collections.Counter()
            for j in range(i, len(s)):
                have[s[j]] += 1
                if all(have[c] >= k for c, k in need.items()):
                    if not best or j - i + 1 < len(best): best = s[i:j + 1]
                    break
        return best
    def shortest_paths(n, edges, src):
        adj = collections.defaultdict(list)
        for u, v, w in edges: adj[u].append((v, w))
        dist = [-1] * n; pq = [(0, src)]
        while pq:
            d, u = heapq.heappop(pq)
            if dist[u] != -1: continue
            dist[u] = d
            for v, w in adj[u]:
                if dist[v] == -1: heapq.heappush(pq, (d + w, v))
        return dist
    def topo_sort(n, edges):
        indeg = [0] * n; adj = collections.defaultdict(list)
        for u, v in edges: adj[u].append(v); indeg[v] += 1
        pq = [i for i in range(n) if indeg[i] == 0]; heapq.heapify(pq); out = []
        while pq:
            u = heapq.heappop(pq); out.append(u)
            for v in adj[u]:
                indeg[v] -= 1
                if indeg[v] == 0: heapq.heappush(pq, v)
        return out if len(out) == n else []
    def n_queens(n):
        def go(r, cols, d1, d2):
            if r == n: return 1
            return sum(go(r + 1, cols | {c}, d1 | {r - c}, d2 | {r + c}) for c in range(n) if c not in cols and r - c not in d1 and r + c not in d2)
        return go(0, frozenset(), frozenset(), frozenset())
    def word_break_count(s, words):
        ws = set(words); dp = [1] + [0] * len(s)
        for i in range(1, len(s) + 1): dp[i] = sum(dp[j] for j in range(i) if s[j:i] in ws)
        return dp[-1]
    def largest_rectangle(h):
        best = 0
        for i in range(len(h)):
            m = h[i]
            for j in range(i, len(h)): m = min(m, h[j]); best = max(best, m * (j - i + 1))
        return best
    def trap_water(h):
        return sum(max(0, min(max(h[:i + 1]), max(h[i:])) - h[i]) for i in range(len(h)))
    def median_sorted(a, b):
        m = sorted(a + b); k = len(m)
        return float(m[k // 2]) if k % 2 else (m[k // 2 - 1] + m[k // 2]) / 2
    def is_match(s, p):
        return re.fullmatch(p, s) is not None
    def lru(capacity, ops):
        d = collections.OrderedDict(); out = []
        for op in ops:
            if op[0] == "get":
                if op[1] in d: d.move_to_end(op[1]); out.append(d[op[1]])
                else: out.append(-1)
            else:
                if op[1] in d: d.move_to_end(op[1])
                d[op[1]] = op[2]
                if len(d) > capacity: d.popitem(last=False)
        return out
    def skyline(bs):
        xs = sorted({x for l, r, h in bs for x in (l, r)}); out = []; prev = 0
        for x in xs:
            cur = max([h for l, r, h in bs if l <= x < r], default=0)
            if cur != prev: out.append([x, cur]); prev = cur
        return out
    def fraction_addition(e):
        t = sum((Fr(int(a), int(b)) for a, b in re.findall(r"([+-]?\d+)/(\d+)", e)), Fr(0))
        return f"{t.numerator}/{t.denominator}"
    def coin_ways(coins, amount):
        dp = [1] + [0] * amount
        for c in coins:
            for a in range(c, amount + 1): dp[a] += dp[a - c]
        return dp[amount]
    def knapsack(items, cap):
        dp = [0] * (cap + 1)
        for w, v in items:
            for c in range(cap, w - 1, -1): dp[c] = max(dp[c], dp[c - w] + v)
        return dp[cap]
    def max_points(pts):
        if len(pts) < 3: return len(pts)
        best = 2
        for i in range(len(pts)):
            for j in range(i + 1, len(pts)):
                (x1, y1), (x2, y2) = pts[i], pts[j]
                best = max(best, sum(1 for x, y in pts if (x2 - x1) * (y - y1) == (y2 - y1) * (x - x1)))
        return best
    def full_justify(words, width):
        res, line, n = [], [], 0
        for w in words:
            if n + len(w) + len(line) > width:
                gaps = len(line) - 1
                if gaps == 0: res.append(line[0].ljust(width))
                else:
                    q, r = divmod(width - n, gaps)
                    res.append("".join(x + " " * (q + (1 if i < r else 0)) for i, x in enumerate(line[:-1])) + line[-1])
                line, n = [], 0
            line.append(w); n += len(w)
        res.append(" ".join(line).ljust(width))
        return res
    def count_inversions(a):
        return sum(1 for i in range(len(a)) for j in range(i + 1, len(a)) if a[i] > a[j])
    def simplify_path(p):
        st = []
        for part in p.split("/"):
            if part == "..":
                if st: st.pop()
            elif part and part != ".": st.append(part)
        return "/" + "/".join(st)
    return {k: v for k, v in locals().items() if callable(v)}

CODING = [
 ("eval_expr", "eval_expr(s) evaluates an arithmetic expression given as a string and returns an int. It contains non-negative integers, spaces, parentheses and the operators + - * / **. "
               "/ is integer division that truncates toward zero. ** is exponentiation, is right-associative and binds tighter than unary minus (as in Python: -2**2 is -4); exponents are never negative. Unary minus may appear anywhere a value is expected. Do not use eval or exec.",
  [["1 + 2 * 3"], ["(1 + 2) * 3"], ["-2 ** 2"], ["2 ** 3 ** 2"], ["-(3 - 10) / 2"], ["14 / -3"], ["2 * -3 + 10"], ["((7))"], ["10 - 4 - 3"], ["100 / 7 / 2"], ["-(-(-5))"], ["2 ** 0 - 1"], ["(2 + 3) ** 2 * 2 - 7 / 2"], ["-7 / 2 + 7 / -2 * -1"]]),
 ("count_lis", "count_lis(nums) returns how many different longest strictly increasing subsequences the list has (subsequences are different if they use different index positions). An empty list gives 0.",
  [[[1, 3, 5, 4, 7]], [[2, 2, 2, 2, 2]], [[]], [[1]], [[1, 2, 4, 3, 5, 4, 7, 2]], [[5, 4, 3, 2, 1]], [[1, 1, 1, 2, 2, 2, 3, 3, 3]], [[3, 1, 2, 4, 3, 5, 4, 6]]]),
 ("min_window", "min_window(s, t) returns the shortest substring of s that contains every character of t, counting repeats (t is not empty). If several have the same length return the leftmost one; if there is none return ''.",
  [["ADOBECODEBANC", "ABC"], ["a", "a"], ["a", "aa"], ["aaflslflsldkalskaaa", "aaa"], ["abcabdebac", "cda"], ["xyz", "q"], ["bba", "ab"], ["cabwefgewcwaefgcf", "cae"]]),
 ("shortest_paths", "shortest_paths(n, edges, src) takes a directed graph with nodes 0..n-1 and edges [u, v, w] with non-negative weights, and returns the list of shortest distances from src to every node, with -1 for nodes that cannot be reached.",
  [[5, [[0, 1, 4], [0, 2, 1], [2, 1, 2], [1, 3, 1], [2, 3, 5]], 0], [3, [], 1], [4, [[0, 1, 0], [1, 2, 0], [2, 0, 0]], 0], [6, [[0, 1, 7], [0, 2, 9], [0, 5, 14], [1, 2, 10], [1, 3, 15], [2, 3, 11], [2, 5, 2], [3, 4, 6], [5, 4, 9]], 0],
   [4, [[1, 0, 3], [1, 2, 1], [2, 0, 1], [0, 3, 10], [2, 3, 12]], 1], [2, [[0, 1, 5], [0, 1, 2]], 0]]),
 ("topo_sort", "topo_sort(n, edges) takes nodes 0..n-1 and edges [u, v] meaning u must come before v. Return the lexicographically smallest valid order as a list, or [] if there is a cycle.",
  [[4, [[1, 0], [2, 0], [3, 1], [3, 2]]], [3, [[0, 1], [1, 2], [2, 0]]], [1, []], [5, []], [6, [[5, 2], [5, 0], [4, 0], [4, 1], [2, 3], [3, 1]]], [4, [[0, 1], [0, 1], [2, 3]]], [3, [[0, 0]]]]),
 ("n_queens", "n_queens(n) returns the number of ways to place n queens on an n x n chessboard so that no two attack each other.", [[1], [2], [3], [4], [5], [6], [8]]),
 ("word_break_count", "word_break_count(s, words) returns the number of different ways to split the string s into a sequence of words from the list (a word may be used many times).",
  [["catsanddog", ["cat", "cats", "and", "sand", "dog"]], ["pineapplepenapple", ["apple", "pen", "applepen", "pine", "pineapple"]], ["aaaaaaa", ["a", "aa", "aaa"]], ["abc", ["ab", "bc"]], ["", ["a"]], ["abab", ["ab", "a", "b", "abab"]]]),
 ("largest_rectangle", "largest_rectangle(heights) returns the area of the largest rectangle that fits inside a histogram whose bars have width 1 and the given heights. An empty list gives 0.",
  [[[2, 1, 5, 6, 2, 3]], [[2, 4]], [[]], [[6, 2, 5, 4, 5, 1, 6]], [[1, 1, 1, 1, 1]], [[5, 4, 3, 2, 1]], [[0, 9, 0]], [[3, 6, 5, 7, 4, 8, 1, 0]]]),
 ("trap_water", "trap_water(heights) returns how many units of rain water are trapped between bars of width 1 with the given heights.",
  [[[0, 1, 0, 2, 1, 0, 1, 3, 2, 1, 2, 1]], [[4, 2, 0, 3, 2, 5]], [[]], [[3]], [[5, 4, 3, 2, 1]], [[2, 0, 2]], [[9, 6, 8, 8, 5, 6, 3]], [[0, 7, 1, 4, 6]]]),
 ("median_sorted", "median_sorted(a, b) returns the median of all numbers in the two sorted lists, as a float. One list may be empty, never both.",
  [[[1, 3], [2]], [[1, 2], [3, 4]], [[], [5]], [[1, 1, 1], [1, 1]], [[1, 2, 3, 4, 5, 6], [7]], [[-5, 3, 6, 12, 15], [-12, -10, -6, -3, 4, 10]], [[2], []]]),
 ("is_match", "is_match(s, p) returns True if the whole string s matches the pattern p, where '.' matches any single character and '*' means zero or more of the character (or '.') just before it. Do not use the re module.",
  [["aa", "a"], ["aa", "a*"], ["ab", ".*"], ["aab", "c*a*b"], ["mississippi", "mis*is*p*."], ["mississippi", "mis*is*ip*."], ["", "a*b*"], ["ab", ".*c"], ["aaa", "ab*a*c*a"], ["a", "ab*a"], ["bbbba", ".*a*a"], ["abcd", "d*"]]),
 ("lru", "lru(capacity, ops) simulates a least-recently-used cache with the given capacity (at least 1). ops is a list of ['put', key, value] and ['get', key]. A get returns the value or -1 and counts as a use; a put on an existing key updates it and counts as a use; "
         "when a put makes the cache exceed its capacity the least recently used key is removed. Return the list of results of the gets, in order.",
  [[2, [["put", 1, 1], ["put", 2, 2], ["get", 1], ["put", 3, 3], ["get", 2], ["put", 4, 4], ["get", 1], ["get", 3], ["get", 4]]], [1, [["put", 2, 1], ["get", 2], ["put", 3, 2], ["get", 2], ["get", 3]]],
   [2, [["put", 2, 1], ["put", 2, 2], ["get", 2], ["put", 1, 1], ["put", 4, 1], ["get", 2]]], [3, [["get", 5]]], [2, [["put", 1, 10], ["put", 2, 20], ["put", 1, 11], ["put", 3, 30], ["get", 1], ["get", 2], ["get", 3]]]]),
 ("skyline", "skyline(buildings) takes buildings as [left, right, height] (left < right, height > 0) and returns the skyline as a list of key points [x, height]: going left to right, one point every time the height of the outline changes, ending with a point of height 0.",
  [[[[2, 9, 10], [3, 7, 15], [5, 12, 12], [15, 20, 10], [19, 24, 8]]], [[[0, 2, 3], [2, 5, 3]]], [[]], [[[1, 2, 1], [1, 2, 2], [1, 2, 3]]], [[[0, 5, 7], [5, 10, 7], [5, 10, 12], [10, 15, 7], [15, 20, 7], [15, 20, 12], [20, 25, 7]]], [[[1, 10, 4], [2, 3, 9], [4, 5, 2]]]]),
 ("fraction_addition", "fraction_addition(expr) takes a string of fractions joined by + and - such as '-1/2+1/3-1/6' (the first may have a leading sign) and returns the result as a string 'numerator/denominator' in lowest terms, with a positive denominator; a whole number n is 'n/1'.",
  [["-1/2+1/2"], ["-1/2+1/2+1/3"], ["1/3-1/2"], ["5/3+1/3"], ["7/10-3/10-2/5"], ["1/2+1/3+1/7+1/42"], ["-4/6-10/15"], ["10/1"]]),
 ("coin_ways", "coin_ways(coins, amount) returns the number of different combinations of coins (unlimited supply of each distinct denomination, order does not matter) that add up to amount. Amount 0 has 1 way.",
  [[[1, 2, 5], 5], [[2], 3], [[10], 10], [[1, 2, 5], 0], [[3, 5, 7, 8, 9, 10, 11], 500], [[2, 5, 10, 20, 50], 73]]),
 ("knapsack", "knapsack(items, capacity) takes items as [weight, value] (positive integers) and returns the largest total value of a subset whose total weight is at most capacity; each item may be used once.",
  [[[[1, 1], [3, 4], [4, 5], [5, 7]], 7], [[], 10], [[[5, 10]], 4], [[[2, 3], [3, 4], [4, 5], [5, 6]], 5], [[[12, 4], [2, 2], [1, 1], [1, 2], [4, 10]], 15], [[[3, 30], [3, 30], [3, 30], [5, 80]], 9]]),
 ("max_points", "max_points(points) takes a list of distinct points [x, y] with integer coordinates and returns the largest number of them that lie on one straight line.",
  [[[[1, 1], [2, 2], [3, 3]]], [[[1, 1], [3, 2], [5, 3], [4, 1], [2, 3], [1, 4]]], [[[0, 0]]], [[]], [[[0, 0], [1, 0], [2, 0], [0, 1], [0, 2], [0, 3], [5, 5]]], [[[2, 3], [3, 3], [-5, 3], [7, 1], [9, 0], [3, 3 + 1], [5, 2]]], [[[0, 0], [94911151, 94911150], [94911152, 94911151]]]]),
 ("full_justify", "full_justify(words, width) formats the words into lines of exactly width characters: pack as many words as fit in each line, then pad with spaces between words so the line is fully justified; "
                  "extra spaces go to the leftmost gaps first. A line with a single word, and the last line, are left-justified and padded on the right. No word is longer than width. Return the list of lines.",
  [[["This", "is", "an", "example", "of", "text", "justification."], 16], [["What", "must", "be", "acknowledgment", "shall", "be"], 16],
   [["Science", "is", "what", "we", "understand", "well", "enough", "to", "explain", "to", "a", "computer.", "Art", "is", "everything", "else", "we", "do"], 20], [["a"], 1], [["a", "b", "c", "d", "e"], 3], [["ab", "cd", "ef"], 8]]),
 ("count_inversions", "count_inversions(nums) returns the number of pairs of positions i < j with nums[i] > nums[j].",
  [[[2, 4, 1, 3, 5]], [[]], [[1, 2, 3]], [[5, 4, 3, 2, 1]], [[1, 1, 1]], [[3, 1, 2, 3, 1, 2]], [[9, -2, 7, 0, 0, -5, 11, 4]]]),
 ("simplify_path", "simplify_path(path) converts an absolute Unix path to its canonical form: starts with one '/', single slashes between names, no trailing slash, '.' removed, '..' goes up one level (staying at the root if already there). Names like '...' are ordinary names.",
  [["/home/"], ["/../"], ["/home//foo/"], ["/a/./b/../../c/"], ["/a/../../b/../c//.//"], ["/.../a/../b/c/../d/./"], ["/"], ["/a//b////c/d//././/.."]]),
]

def coding_items():
    ref = _refs(); out = []
    for name, spec, tests in CODING:
        exp = [json.loads(json.dumps(ref[name](*json.loads(json.dumps(a))))) for a in tests]
        out.append({"id": f"coding-{len(out) + 1}", "cat": "coding", "name": name, "tests": tests, "want": exp,
                    "prompt": f"Write a Python 3 function: {spec}\n\nUse only the standard library. Reply with one ```python code block containing the complete function (plus any helpers and imports). No tests, no example calls."})
    return out

# ---------------------------------------------------------------- harder tool tasks (same world and tools as bench.py)
def tool_items():
    emp, files, k = B.world(); out = []
    def add(prompt, want, kind):
        out.append({"id": f"tools-{len(out) + 1}", "cat": "tools", "prompt": prompt + " Use the tools; do not guess. The company has employees with ids 1 to 24." + TAIL, "want": want, "kind": kind})
    mgr = lambda e: emp[e["manager_id"]] if e["manager_id"] else None
    def reports(i):
        direct = [e["id"] for e in emp.values() if e["manager_id"] == i]
        return direct + [x for d in direct for x in reports(d)]
    add("How many employees earn more than their own manager?", sum(1 for e in emp.values() if mgr(e) and e["salary"] > mgr(e)["salary"]), "num")
    chain = [24]
    while emp[chain[-1]]["manager_id"]: chain.append(emp[chain[-1]]["manager_id"])
    add("Follow the chain of managers upward from employee 24 until you reach someone with no manager. How many people are in that chain, counting employee 24 and the person at the top?", len(chain), "num")
    x = max((i for i in range(2, 25) if 3 <= len(reports(i)) <= 9), key=lambda i: len(reports(i)))
    add(f"What is the total salary of all employees who report to employee {x} directly or indirectly (not counting employee {x})?", sum(emp[i]["salary"] for i in reports(x)), "num")
    avg = {d: Fr(sum(e["salary"] for e in emp.values() if e["department"] == d), sum(1 for e in emp.values() if e["department"] == d)) for d in ("Sales", "Engineering", "Support", "Finance")}
    best = max(avg, key=avg.get); assert sum(v == avg[best] for v in avg.values()) == 1
    add("Which department has the highest average salary?", best, "text")
    cross = [e for e in emp.values() if mgr(e) and mgr(e)["department"] != e["department"]]; top = max(cross, key=lambda e: e["salary"]); assert sum(e["salary"] == top["salary"] for e in cross) == 1
    add("Among the employees whose manager works in a different department from their own, who has the highest salary? Give the name.", top["name"], "text")
    warn = [l for p, t in files.items() if p.startswith("/logs/") for l in t.split("\n") if " WARN " in l]
    add("Across all the log files in /logs, add up the batch numbers on the lines with level WARN. What is the total?", sum(int(re.search(r"batch (\d+)", l).group(1)) for l in warn), "num")
    cnt = collections.Counter(re.search(r"worker-(\d)", l).group(1) for p, t in files.items() if p.startswith("/logs/") for l in t.split("\n")); (w1, c1), (w2, c2) = cnt.most_common(2)
    if c1 != c2: add("Across all the log files in /logs, which worker number (the N in worker-N) appears on the most lines, and on how many lines? Give the two numbers separated by a space.", [int(w1), c1], "nums")
    else: add("Across all the log files in /logs, on how many lines does worker-3 appear?", cnt["3"], "num")
    add("Read port, max_users and ttl from /config/app.ini and add the three numbers. Multiply the sum by the number of employees whose salary is above 80000. What is the result?",
        (k["port"] + 250 + 300) * sum(1 for e in emp.values() if e["salary"] > 80000), "num")
    dr = collections.Counter(e["manager_id"] for e in emp.values() if e["manager_id"]); (m1, n1), (m2, n2) = dr.most_common(2)
    if n1 != n2: add("Which employee has the most direct reports, and how many? Give the employee id and the count separated by a space.", [m1, n1], "nums")
    else: add("How many employees have no direct reports at all?", sum(1 for i in emp if i not in dr), "num")
    t = emp[k["todo"]]; m = mgr(t); mm = mgr(m) if m else None
    if mm: add("The file /notes/todo.txt mentions an employee id. What is the combined salary of that employee's manager and that manager's own manager?", m["salary"] + mm["salary"], "num")
    else: add("The file /notes/todo.txt mentions an employee id. What is the combined salary of that employee and all the other employees who have the same manager?", sum(e["salary"] for e in emp.values() if e["manager_id"] == t["manager_id"]), "num")
    return out, emp, files

# ---------------------------------------------------------------- scoring
def last_json(txt):
    i = (txt or "").rfind("ANSWER:"); s = txt[i + 7:] if i >= 0 else (txt or ""); dec = json.JSONDecoder()
    for m in re.finditer(r"[\[{]", s):
        try: return dec.raw_decode(s[m.start():])[0]
        except Exception: pass
    return None

def check(item, txt):
    kind, want = item["kind"], item["want"]
    if kind == "jsonv":
        got = last_json(txt)
        return (got is not None and got == want), json.dumps(got)[:120]
    if kind == "frac":
        got = B.last_answer(txt)
        if got is None: return False, "<no ANSWER line>"
        g = got.replace(",", "").replace(" ", ""); m = re.search(r"(-?\d+)/(\d+)", g); n = re.search(r"-?\d+", g)
        try: v = Fr(int(m.group(1)), int(m.group(2))) if m else Fr(int(n.group(0))) if n else None
        except ZeroDivisionError: v = None
        return v is not None and v == Fr(want), got[:60]
    return B.check(item, txt)

# ---------------------------------------------------------------- run
def run(base, model, out_path, only):
    items = build_questions() + coding_items(); titems, emp, files = tool_items(); items += titems
    if only: items = [i for i in items if i["cat"] in only]
    done = json.load(open(out_path, encoding="utf-8")) if os.path.exists(out_path) else {}
    for n, it in enumerate(items, 1):
        if it["id"] in done: continue
        t0 = time.time(); toks = 0; steps = 0; finish = None
        try:
            if it["cat"] == "tools":
                msgs = [{"role": "user", "content": it["prompt"]}]; txt = ""
                for steps in range(1, 61):
                    msg, finish, t = B.chat(base, model, msgs, B.TOOLS); toks += t
                    calls = msg.get("tool_calls") or []
                    msgs.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls", "reasoning_content") and v is not None})
                    if not calls: txt = msg.get("content") or ""; break
                    for c in calls:
                        try: args = json.loads(c["function"]["arguments"] or "{}")
                        except Exception: args = {}
                        msgs.append({"role": "tool", "tool_call_id": c.get("id"), "content": B.run_tool(c["function"]["name"], args, emp, files)})
                ok, got = check(it, txt)
            else:
                msg, finish, toks = B.chat(base, model, [{"role": "user", "content": it["prompt"]}]); txt = msg.get("content") or ""
                if it["cat"] == "coding":
                    blocks = re.findall(r"```(?:python|py)?\s*\n(.*?)```", txt, re.S)
                    ok, got = B.run_code(it, max(blocks, key=len)) if blocks else (False, "<no code block>")
                else:
                    ok, got = check(it, txt)
        except Exception as e:
            ok, got = False, f"<error: {e}>"[:160]
        done[it["id"]] = {"cat": it["cat"], "ok": bool(ok), "got": got, "want": it["want"] if it["cat"] != "coding" else "all tests", "tokens": toks,
                          "seconds": round(time.time() - t0, 1), "finish": finish, "steps": steps}
        json.dump(done, open(out_path, "w", encoding="utf-8"), indent=1)
        print(f"[{n}/{len(items)}] {'OK ' if ok else 'BAD'} {it['id']:<11} {toks:>5} tok {time.time() - t0:>6.1f}s  got={got!r}" + ("" if ok or it["cat"] == "coding" else f" want={it['want']!r}"), flush=True)
    B.summary(done, model)

def selfcheck():
    q = build_questions(); c = coding_items(); t, emp, files = tool_items(); ref = _refs()
    assert easter(2024) == datetime.date(2024, 3, 31) and easter(2025) == datetime.date(2025, 4, 20) and easter(2038) == datetime.date(2038, 4, 25)
    assert [ref["n_queens"](n) for n in range(1, 9)] == [1, 0, 0, 2, 10, 4, 40, 92]
    assert count_no_adjacent("ASSESSMENT", "S") == 12600 and jug_moves(3, 5, 4) == 6
    R = random.Random(1)
    for _ in range(300):                                   # reference solutions against independent brute force
        h = [R.randint(0, 9) for _ in range(R.randint(0, 9))]
        st = []; best = 0                                  # stack solution for the histogram
        for i, x in enumerate(h + [0]):
            while st and h[st[-1]] >= x:
                top = st.pop(); best = max(best, h[top] * (i - (st[-1] + 1 if st else 0)))
            st.append(i)
        assert best == ref["largest_rectangle"](h)
        l = r = 0; lm = rm = w = 0; j = len(h) - 1; i = 0
        while i < j:
            if h[i] < h[j]: lm = max(lm, h[i]); w += lm - h[i]; i += 1
            else: rm = max(rm, h[j]); w += rm - h[j]; j -= 1
        assert w == ref["trap_water"](h), h
        e = "".join(R.choice(["%d" % R.randint(0, 9), "+", "-", "*"]) for _ in range(1))
        a = [R.randint(1, 6) for _ in range(R.randint(0, 7))]
        subs = [s for k in range(1, len(a) + 1) for s in itertools.combinations(range(len(a)), k) if all(a[s[i]] < a[s[i + 1]] for i in range(len(s) - 1))]
        assert ref["count_lis"](a) == (sum(len(s) == max(map(len, subs)) for s in subs) if subs else 0), a
    for s in ("1 + 2 * 3", "(1 + 2) * 3", "-2 ** 2", "2 ** 3 ** 2", "2 * -3 + 10", "10 - 4 - 3", "-(-(-5))", "2 ** 0 - 1"): assert ref["eval_expr"](s) == eval(s), s
    assert ref["eval_expr"]("14 / -3") == -4 and ref["eval_expr"]("-(3 - 10) / 2") == 3 and ref["eval_expr"]("-7 / 2 + 7 / -2 * -1") == 0
    for it in c: assert it["want"] is not None and len(it["want"]) == len(it["tests"])
    for it in q + t:                                       # the expected answer must score as right, a wrong one as wrong
        w = it["want"]; k = it["kind"]
        good = f"0x{w:X}" if k == "hex" else " ".join(map(str, w)) if k == "nums" else json.dumps(w) if k == "jsonv" else str(w)
        assert check(it, "thinking...\nANSWER: " + good)[0], (it["id"], good)
        assert not check(it, "ANSWER: 123456789zz")[0], it["id"]
    cats = {}
    for it in q + c + t: cats[it["cat"]] = cats.get(it["cat"], 0) + 1
    print("items:", sum(cats.values()), cats)
    for it in q + t:
        if it["id"].endswith("-1") or it["cat"] in ("logic",): print("\n##", it["id"], "| want:", it["want"], "\n" + it["prompt"][:900])
    print("\ncoding sample:", [(i["name"], i["want"][:3]) for i in c[:4]])

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selfcheck", action="store_true"); ap.add_argument("--base"); ap.add_argument("--model"); ap.add_argument("--out")
    ap.add_argument("--compare", nargs=2); ap.add_argument("--only", default="")
    ap.add_argument("--max-tokens", type=int, default=8192, help="output cap per request, reasoning included (default 8192)")
    ap.add_argument("--key-from-registry", metavar="NAME")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    B.MAX_TOKENS = a.max_tokens
    if a.key_from_registry:
        import winreg
        B.HEADERS["Authorization"] = "Bearer " + winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment"), a.key_from_registry)[0]
    if a.selfcheck: selfcheck()
    elif a.compare: B.compare(*a.compare)
    else: run(a.base.rstrip("/"), a.model, a.out, [c for c in a.only.split(",") if c])
