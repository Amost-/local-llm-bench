"""Quality comparison for local models over an OpenAI-compatible API.

  py bench.py --selfcheck                         check the test set itself (no model needed)
  py bench.py --base http://127.0.0.1:8091 --model NAME --out results-NAME.json [--smoke]
  py bench.py --compare results-A.json results-B.json

127 items: 97 questions with computed answers, 20 coding tasks run against tests, 10 multi-step tool tasks.
Every expected answer is computed by this script (never typed by hand), so the key cannot disagree with itself.
Results are saved after each item; a rerun continues where it stopped.
"""
import argparse, contextlib, datetime, io, json, math, os, random, re, subprocess, sys, tempfile, time, urllib.request, urllib.error

TAIL = "\n\nFinish with a last line of the form: ANSWER: <answer>"
TAIL_IT = "\n\nTermina con un'ultima riga nella forma: ANSWER: <risposta>"

# ---------------------------------------------------------------- questions
def build_questions():
    R = random.Random(4242)
    Q = []
    def add(cat, prompt, want, kind, tail=TAIL):
        Q.append({"id": f"{cat}-{sum(1 for q in Q if q['cat'] == cat) + 1}", "cat": cat, "prompt": prompt + tail, "want": want, "kind": kind})

    for _ in range(4):
        a, b, c, d = (R.randint(12, 99) for _ in range(4))
        add("arith", f"What is {a}*{b} + {c}*{d}?", a * b + c * d, "num")
    for _ in range(3):
        a, b, c, d = R.randint(100, 999), R.randint(100, 999), R.randint(12, 49), R.randint(100, 999)
        add("arith", f"What is ({a} + {b}) * {c} - {d}?", (a + b) * c - d, "num")
    for _ in range(3):
        n, d = R.randint(1000, 9999), R.randint(7, 97)
        add("arith", f"Divide {n} by {d} using integer division. Give the quotient and the remainder, separated by a space.", [n // d, n % d], "nums")

    for _ in range(3):
        a, b = R.randint(0x100, 0xFFF), R.randint(0x100, 0xFFF)
        add("hex", f"What is {a:#X} + {b:#X}, in decimal?".replace("0X", "0x"), a + b, "num")
    for m in (0xF0, 0x0F, 0x3C):
        a, b = R.randint(0x10, 0xFF), R.randint(0x10, 0xFF)
        add("hex", f"What is (0x{a:02X} ^ 0x{b:02X}) & 0x{m:02X}, in hex?", (a ^ b) & m, "hex")
    for _ in range(2):
        n = R.randint(1000, 65535)
        add("hex", f"How many 1 bits are there in the binary representation of {n}?", bin(n).count("1"), "num")
    for _ in range(2):
        v, i = R.randint(0x10000000, 0xFFFFFFFF), R.randint(0, 3)
        add("hex", f"On a little-endian machine, uint32_t v = 0x{v:08X}; unsigned char *p = (unsigned char*)&v; What is p[{i}], in hex?", (v >> (8 * i)) & 0xFF, "hex")

    for _ in range(3):
        a, b, m = R.randint(2, 12), R.randint(20, 200), R.choice([7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 97, 101])
        add("number", f"What is {a}**{b} mod {m}?", pow(a, b, m), "num")
    for _ in range(2):
        g, x, y = R.randint(6, 40), R.randint(3, 30), R.randint(3, 30)
        add("number", f"What is the greatest common divisor of {g * x} and {g * y}?", math.gcd(g * x, g * y), "num")
    isp = lambda n: n > 1 and all(n % k for k in range(2, int(n ** 0.5) + 1))
    for _ in range(2):
        lo = R.randint(20, 300); hi = lo + R.randint(40, 90)
        add("number", f"How many prime numbers are strictly between {lo} and {hi}?", sum(isp(n) for n in range(lo + 1, hi)), "num")
    for base in (2, 3):
        n = R.randint(15, 40)
        add("number", f"What is the sum of the decimal digits of {base}**{n}?", sum(map(int, str(base ** n))), "num")
    n = R.randint(15, 30); f = [0, 1, 1]
    while len(f) <= n: f.append(f[-1] + f[-2])
    add("number", f"With F(1) = F(2) = 1 and F(n) = F(n-1) + F(n-2), what is F({n})?", f[n], "num")

    phrases = ["strawberry raspberry", "the committee recommended accommodation", "mississippi river crossing",
               "an unnecessarily embarrassing occurrence"]
    for ph in phrases:
        ch = R.choice([c for c in set(ph) if c.isalpha() and ph.count(c) >= 3])
        add("strings", f"How many times does the letter '{ch}' appear in '{ph}'?", ph.count(ch), "num")
    words = ["lighthouse", "pineapple", "keyboard", "symphony", "backpack", "umbrella", "notebook", "dinosaur", "telescope", "marathon", "blueprint", "fountain"]
    for w in R.sample(words, 3):
        add("strings", f"Reverse the string '{w}'.", w[::-1], "text")
    pool = ["pear", "apple", "fig", "banana", "cherry", "mango", "kiwi", "grape", "lemon", "plum", "peach", "melon", "date", "lime"]
    for _ in range(3):
        ws = R.sample(pool, 7); k = R.randint(2, 6)
        add("strings", f"Sort these words alphabetically and give the word in position {k} (the first word is position 1): {', '.join(ws)}.", sorted(ws)[k - 1], "text")

    days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    for _ in range(3):
        s, n = R.randrange(7), R.randint(10, 400)
        add("dates", f"What day of the week is it {n} days after a {days[s]}?", days[(s + n) % 7], "text")
    for _ in range(3):
        d, h, m = R.randint(1, 9), R.randint(1, 23), R.randint(1, 59)
        add("dates", f"How many seconds are there in {d} days, {h} hours and {m} minutes?", d * 86400 + h * 3600 + m * 60, "num")
    for _ in range(2):
        a = datetime.date(2025, 1, 1) + datetime.timedelta(R.randint(0, 150)); b = a + datetime.timedelta(R.randint(40, 200))
        fmt = lambda x: f"{x.day} {x.strftime('%B')} {x.year}"
        add("dates", f"How many days after {fmt(a)} is {fmt(b)}?", (b - a).days, "num")

    for src in CODE_SNIPPETS:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            exec(src, {})
        add("pyout", "What does this Python 3 program print? Give the exact output.\n\n```python\n" + src.strip() + "\n```", buf.getvalue().strip(), "exact")

    names = ["Alice", "Bob", "Carol", "Dave", "Eve", "Frank", "Grace", "Heidi", "Ivan", "Judy"]
    for _ in range(10):
        order = R.sample(names, R.choice([5, 6])); facts = [f"{order[i]} is taller than {order[i + 1]}." for i in range(len(order) - 1)]
        R.shuffle(facts); k = R.randint(2, len(order) - 1)
        nth = {2: "second", 3: "third", 4: "fourth", 5: "fifth"}[k]
        add("logic", " ".join(facts) + f" Who is the {nth} tallest?", order[k - 1], "text")

    for _ in range(2):
        v, h, v2, h2 = R.randint(60, 140), R.randint(2, 5), R.randint(40, 110), R.randint(2, 6)
        add("word", f"A train travels at {v} km/h for {h} hours and then at {v2} km/h for {h2} hours. How many kilometres does it travel in total?", v * h + v2 * h2, "num")
    for _ in range(2):
        while True:
            p, d, t = R.randint(20, 400), R.choice([10, 20, 25, 30, 40]), R.choice([5, 10, 20, 22])
            if (p * (100 - d) * (100 + t)) % 100 == 0: break
        add("word", f"An item costs {p} euros. It is discounted by {d}%, and then a tax of {t}% is added to the discounted price. What is the final price in cents?", p * (100 - d) * (100 + t) // 100, "num")
    for _ in range(2):
        ben, k, y = R.randint(4, 15), R.randint(2, 4), R.randint(3, 12)
        add("word", f"Anna is {k} times as old as Ben. In {y} years the sum of their ages will be {ben * k + ben + 2 * y}. How old is Anna now?", ben * k, "num")
    for _ in range(2):
        while True:
            a, b = R.randint(2, 12), R.randint(2, 12)
            if a != b and (a * b * 60) % (a + b) == 0: break
        add("word", f"Pump A fills a tank in {a} hours and pump B fills the same tank in {b} hours. Working together, how many minutes do they need to fill it?", a * b * 60 // (a + b), "num")
    n = R.randint(8, 25)
    add("word", f"At a meeting {n} people each shake hands exactly once with every other person. How many handshakes take place?", n * (n - 1) // 2, "num")
    w = R.choice(["BANANA", "LEVEL", "COFFEE", "LETTER"])
    perms = math.factorial(len(w))
    for c in set(w): perms //= math.factorial(w.count(c))
    add("word", f"How many distinct arrangements are there of the letters of the word {w}?", perms, "num")

    people = ["Maria Rossi", "John Baker", "Aiko Tanaka", "Lars Nyberg", "Chiara Bianchi", "Omar Haddad"]
    def order():
        return {"order_id": R.randint(1000, 9999), "customer": R.choice(people), "date": f"2025-{R.randint(1, 12):02d}-{R.randint(1, 28):02d}",
                "items": R.randint(1, 9), "total": round(R.randint(500, 99999) / 100, 2)}
    sent = lambda o: f"Order #{o['order_id']} was placed by {o['customer']} on {o['date']} for {o['items']} items totalling {o['total']:.2f} EUR."
    keys = 'Reply with only a JSON object with exactly these keys: "order_id" (integer), "customer" (string), "date" (string, YYYY-MM-DD), "items" (integer), "total" (number).'
    for _ in range(4):
        o = order(); add("json", f"{sent(o)}\n\n{keys}", o, "json", tail="")
    for _ in range(4):
        a, b = order(), order()
        while a["total"] == b["total"] or a["order_id"] == b["order_id"]: b = order()
        add("json", f"{sent(a)} {sent(b)}\n\nFor the order with the higher total: {keys}", max((a, b), key=lambda o: o["total"]), "json", tail="")

    for _ in range(2):
        v, h, v2, h2 = R.randint(60, 140), R.randint(2, 5), R.randint(40, 110), R.randint(2, 6)
        add("italian", f"Un treno viaggia a {v} km/h per {h} ore e poi a {v2} km/h per {h2} ore. Quanti chilometri percorre in totale?", v * h + v2 * h2, "num", TAIL_IT)
    for _ in range(2):
        n = R.randint(20, 60); a = R.randint(3, 15)
        add("italian", f"Marco ha {n} mele. Ne regala {a} a Luca e poi ne compra il doppio di quelle che gli sono rimaste. Quante mele ha adesso?", (n - a) * 3, "num", TAIL_IT)
    for _ in range(2):
        d, h, m = R.randint(1, 9), R.randint(1, 23), R.randint(1, 59)
        add("italian", f"Quanti secondi ci sono in {d} giorni, {h} ore e {m} minuti?", d * 86400 + h * 3600 + m * 60, "num", TAIL_IT)
    return Q

CODE_SNIPPETS = [
"def f(x, acc=[]):\n    acc.append(x)\n    return acc\nf(1); f(2)\nprint(len(f(3)))",
"s = 'abcdefghij'\nprint(s[2:8:2], s[::-3])",
"print(-7 // 2, -7 % 2, 7 // -2)",
"fs = [lambda: i for i in range(3)]\nprint(sum(f() for f in fs))",
"a = [1, 2, 3]\nb = a\nb += [4]\nc = a + [5]\nprint(len(a), len(b), len(c))",
"d = {}\nfor w in 'the cat and the hat and the bat'.split():\n    d[w] = d.get(w, 0) + 1\nprint(sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[:2])",
"def g(n):\n    return n if n < 2 else g(n - 1) + g(n - 2)\nprint(g(12))",
"print(''.join(sorted(set('mississippi'))), len(set('mississippi')))",
"x = 0b101101\nprint(bin(x >> 2), x & 0b1100, x ^ 0xFF)",
"m = [[i * j for j in range(1, 4)] for i in range(1, 4)]\nprint(sum(m[i][i] for i in range(3)), m[2][1])",
"def gen():\n    for i in range(5):\n        if i % 2:\n            yield i * i\nprint(list(gen()), sum(gen()))",
"a = list(range(10))\ndel a[::3]\nprint(a)",
"print('%05.1f|%x|%s' % (3.14159, 255, [1, 'a']))",
"t = (1, [2, 3])\ntry:\n    t[1] += [4]\nexcept TypeError:\n    print('err', t)",
"print(list(zip('abc', range(5)))[-1], dict(enumerate('xy', 5)))",
]

# ---------------------------------------------------------------- coding tasks (reference solutions give the expected values)
def _ref():
    def is_palindrome(s):
        t = [c.lower() for c in s if c.isalnum()]; return t == t[::-1]
    def rle_encode(s):
        out, i = "", 0
        while i < len(s):
            j = i
            while j < len(s) and s[j] == s[i]: j += 1
            out += s[i] + str(j - i); i = j
        return out
    def merge_intervals(iv):
        out = []
        for a, b in sorted(iv):
            if out and a <= out[-1][1]: out[-1][1] = max(out[-1][1], b)
            else: out.append([a, b])
        return out
    V = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
    def roman_to_int(s):
        return sum(-V[c] if i + 1 < len(s) and V[c] < V[s[i + 1]] else V[c] for i, c in enumerate(s))
    def int_to_roman(n):
        out = ""
        for v, r in [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]:
            while n >= v: out += r; n -= v
        return out
    def two_sum(nums, target):
        for i in range(len(nums)):
            for j in range(i + 1, len(nums)):
                if nums[i] + nums[j] == target: return [i, j]
    def flatten(x):
        out = []
        for e in x: out.extend(flatten(e) if isinstance(e, list) else [e])
        return out
    def lcs_length(a, b):
        dp = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
        for i in range(len(a)):
            for j in range(len(b)):
                dp[i + 1][j + 1] = dp[i][j] + 1 if a[i] == b[j] else max(dp[i][j + 1], dp[i + 1][j])
        return dp[-1][-1]
    def is_balanced(s):
        st, pair = [], {")": "(", "]": "[", "}": "{"}
        for c in s:
            if c in "([{": st.append(c)
            elif c in pair:
                if not st or st.pop() != pair[c]: return False
        return not st
    def top_k_words(text, k):
        cnt = {}
        for w in re.findall(r"[a-z]+", text.lower()): cnt[w] = cnt.get(w, 0) + 1
        return [w for w, _ in sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:k]]
    def first_index(a, target):
        lo, hi = 0, len(a)
        while lo < hi:
            mid = (lo + hi) // 2
            if a[mid] < target: lo = mid + 1
            else: hi = mid
        return lo if lo < len(a) and a[lo] == target else -1
    def parse_duration(s):
        return sum(int(n) * {"h": 3600, "m": 60, "s": 1}[u] for n, u in re.findall(r"(\d+)([hms])", s))
    def spiral_order(m):
        out = []; m = [list(r) for r in m]
        while m:
            out += m.pop(0); m = [list(r) for r in zip(*m)][::-1]
        return out
    def caesar(s, k):
        f = lambda c, base: chr((ord(c) - base + k) % 26 + base)
        return "".join(f(c, 65) if c.isupper() else f(c, 97) if c.islower() else c for c in s)
    def group_anagrams(words):
        g = {}
        for w in words: g.setdefault("".join(sorted(w)), []).append(w)
        return sorted(sorted(v) for v in g.values())
    def edit_distance(a, b):
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i]
            for j, cb in enumerate(b, 1): cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
            prev = cur
        return prev[-1]
    def next_permutation(nums):
        a = list(nums); i = len(a) - 2
        while i >= 0 and a[i] >= a[i + 1]: i -= 1
        if i < 0: return sorted(a)
        j = len(a) - 1
        while a[j] <= a[i]: j -= 1
        a[i], a[j] = a[j], a[i]; a[i + 1:] = reversed(a[i + 1:]); return a
    def to_base(n, b):
        d = "0123456789abcdefghijklmnopqrstuvwxyz"; out = ""
        while True:
            out = d[n % b] + out; n //= b
            if n == 0: return out
    def count_islands(grid):
        g = [list(r) for r in grid]; n = 0
        def sink(i, j):
            if 0 <= i < len(g) and 0 <= j < len(g[i]) and g[i][j] == "1":
                g[i][j] = "0"
                for di, dj in ((1, 0), (-1, 0), (0, 1), (0, -1)): sink(i + di, j + dj)
        for i in range(len(g)):
            for j in range(len(g[i])):
                if g[i][j] == "1": n += 1; sink(i, j)
        return n
    def eval_rpn(tokens):
        st = []
        for t in tokens:
            if t in "+-*/" and len(t) == 1:
                b, a = st.pop(), st.pop()
                st.append(a + b if t == "+" else a - b if t == "-" else a * b if t == "*" else int(a / b))
            else: st.append(int(t))
        return st[0]
    return locals()

CODING = [
 ("is_palindrome", "is_palindrome(s) returns True if the string is a palindrome when only letters and digits are considered and case is ignored (the empty string counts as a palindrome).",
  [["A man, a plan, a canal: Panama"], ["race a car"], [""], ["No 'x' in Nixon"], ["ab"], ["0P"], [".,"]]),
 ("rle_encode", "rle_encode(s) run-length encodes a string: each run becomes the character followed by its count, including a count of 1. Example: 'aaabcc' -> 'a3b1c2'. The empty string gives ''.",
  [["aaabcc"], [""], ["a"], ["abc"], ["zzzzzzzzzzzz"], ["aabbaa"]]),
 ("merge_intervals", "merge_intervals(intervals) takes a list of [start, end] integer pairs in any order and returns the merged intervals sorted by start. Intervals that overlap or touch ([1,2] and [2,3]) are merged.",
  [[[[1, 3], [2, 6], [8, 10], [15, 18]]], [[[1, 2], [2, 3]]], [[]], [[[5, 7], [1, 2], [3, 4]]], [[[1, 10], [2, 3], [4, 5]]], [[[1, 4], [0, 0], [6, 8], [7, 9], [4, 5]]]]),
 ("roman_to_int", "roman_to_int(s) converts a valid Roman numeral (1 to 3999) to an integer.", [["III"], ["LVIII"], ["MCMXCIV"], ["IX"], ["XL"], ["MMXXV"], ["CDXLIV"]]),
 ("int_to_roman", "int_to_roman(n) converts an integer from 1 to 3999 to a Roman numeral.", [[1], [4], [9], [58], [1994], [3999], [444]]),
 ("two_sum", "two_sum(nums, target) returns [i, j] with i < j such that nums[i] + nums[j] == target. Exactly one such pair exists.",
  [[[2, 7, 11, 15], 9], [[3, 2, 4], 6], [[3, 3], 6], [[-1, -2, -3, -4, -5], -8], [[0, 4, 3, 0], 0]]),
 ("flatten", "flatten(x) takes a list that may contain integers and lists nested to any depth, and returns a flat list of the integers in order.",
  [[[1, [2, [3, [4]], 5]]], [[]], [[[], [[]]]], [[1, 2, 3]], [[[[[[7]]]], 8]]]),
 ("lcs_length", "lcs_length(a, b) returns the length of the longest common subsequence of two strings.", [["abcde", "ace"], ["abc", "def"], ["", "abc"], ["AGGTAB", "GXTXAYB"], ["aaaa", "aa"]]),
 ("is_balanced", "is_balanced(s) returns True if the brackets (), [] and {} in the string are balanced and properly nested. All other characters are ignored.",
  [["([]{})"], ["([)]"], [""], ["(("], ["a(b)c]"], ["{[()()]}"], ["no brackets"]]),
 ("top_k_words", "top_k_words(text, k) returns a list of the k most frequent words. Words are runs of letters a-z, compared case-insensitively and returned in lower case. Ties are broken alphabetically.",
  [["the cat and the hat and the bat", 2], ["b a b a c", 2], ["One, two; two THREE three three.", 3], ["x", 1], ["Dog dog cat Cat bird", 3]]),
 ("first_index", "first_index(a, target) takes a sorted list of integers that may contain duplicates and returns the index of the first occurrence of target, or -1 if it is absent. Use binary search.",
  [[[1, 2, 2, 2, 3], 2], [[1, 2, 3], 4], [[], 1], [[5, 5, 5, 5], 5], [[1, 3, 5, 7], 7], [[1, 3, 5, 7], 0]]),
 ("parse_duration", "parse_duration(s) converts a duration such as '1h30m15s', '45m', '2h', '90s' or '1h5s' to a number of seconds. Each part is an integer followed by h, m or s. The empty string gives 0.",
  [["1h30m15s"], ["45m"], ["2h"], ["90s"], ["1h5s"], [""], ["10m10s"]]),
 ("spiral_order", "spiral_order(matrix) returns the elements of a rectangular matrix (list of lists) in clockwise spiral order starting from the top-left. An empty matrix gives [].",
  [[[[1, 2, 3], [4, 5, 6], [7, 8, 9]]], [[[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12]]], [[]], [[[1]]], [[[1], [2], [3]]], [[[1, 2], [3, 4], [5, 6]]]]),
 ("caesar", "caesar(s, k) shifts every letter k places forward in the alphabet, wrapping around; k may be negative or larger than 26. Case is preserved and other characters are unchanged.",
  [["Hello, World!", 3], ["abc", -1], ["XYZ", 30], ["", 5], ["Zebra-9", -27]]),
 ("group_anagrams", "group_anagrams(words) groups words that are anagrams of each other. Return a list of groups; each group is sorted alphabetically, and the groups are sorted by their first word.",
  [[["eat", "tea", "tan", "ate", "nat", "bat"]], [[]], [["a"]], [["abc", "bca", "xyz", "cab", "zyx", "q"]]]),
 ("edit_distance", "edit_distance(a, b) returns the Levenshtein distance between two strings (insertions, deletions and substitutions each cost 1).", [["kitten", "sitting"], ["", "abc"], ["flaw", "lawn"], ["same", "same"], ["intention", "execution"]]),
 ("next_permutation", "next_permutation(nums) returns a new list with the next lexicographic permutation of the list. If the list is the last permutation, return it sorted in ascending order.",
  [[[1, 2, 3]], [[3, 2, 1]], [[1, 1, 5]], [[1, 3, 2]], [[2, 3, 1, 3, 3]], [[1]]]),
 ("to_base", "to_base(n, b) returns the non-negative integer n written in base b (2 to 36) as a string, using digits 0-9 then lower-case a-z. Zero is '0'.", [[255, 16], [0, 2], [10, 2], [35, 36], [123456789, 36], [7, 7]]),
 ("count_islands", "count_islands(grid) takes a list of equal-length strings of '1' (land) and '0' (water) and returns the number of islands. Cells are connected horizontally and vertically, not diagonally.",
  [[["11000", "11000", "00100", "00011"]], [["111", "010", "111"]], [[]], [["0"]], [["101", "010", "101"]], [["1111", "1001", "1111"]]]),
 ("eval_rpn", "eval_rpn(tokens) evaluates an expression in reverse Polish notation given as a list of strings. Operators are + - * /. Operands are integers (possibly negative). Division truncates toward zero.",
  [[["2", "1", "+", "3", "*"]], [["4", "13", "5", "/", "+"]], [["7", "-2", "/"]], [["10", "6", "9", "3", "+", "-11", "*", "/", "*", "17", "+", "5", "+"]], [["-7", "2", "/"]], [["42"]]]),
]

def coding_items():
    ref = _ref(); out = []
    for name, spec, tests in CODING:
        exp = [json.loads(json.dumps(ref[name](*json.loads(json.dumps(a))))) for a in tests]
        out.append({"id": f"code-{len(out) + 1}", "cat": "coding", "name": name, "tests": tests, "want": exp,
                    "prompt": f"Write a Python 3 function: {spec}\n\nUse only the standard library. Reply with one ```python code block containing the complete function (plus any helpers and imports). No tests, no example calls."})
    return out

RUNNER = """
import json as _j
_T = _j.loads(%r); _E = _j.loads(%r); _ok = 0
for _a, _e in zip(_T, _E):
    try:
        if _j.loads(_j.dumps(%s(*_a))) == _e: _ok += 1
    except Exception as _x:
        pass
print("RESULT", _ok, len(_T))
"""
def run_code(item, code):
    d = tempfile.mkdtemp(prefix="qb_")
    p = os.path.join(d, "sol.py")
    with open(p, "w", encoding="utf-8") as f:
        f.write(code + "\n" + RUNNER % (json.dumps(item["tests"]), json.dumps(item["want"]), item["name"]))
    try:
        r = subprocess.run([sys.executable, "-I", p], capture_output=True, text=True, timeout=20, cwd=d)
        m = re.findall(r"RESULT (\d+) (\d+)", r.stdout)
        return (m[-1][0] == m[-1][1], f"{m[-1][0]}/{m[-1][1]}") if m else (False, "error: " + (r.stderr.strip().splitlines() or ["no output"])[-1][:120])
    except subprocess.TimeoutExpired:
        return False, "timeout"

# ---------------------------------------------------------------- tool tasks
def world():
    R = random.Random(777)
    names = ["Ada", "Bruno", "Carla", "Dario", "Elena", "Fabio", "Gina", "Hugo", "Irene", "Jonas", "Kira", "Luca", "Marta", "Nico", "Olga", "Paolo", "Quinn", "Rita", "Sven", "Tina", "Ugo", "Vera", "Walt", "Zoe"]
    depts = ["Sales", "Engineering", "Support", "Finance"]
    emp = {}
    for i, n in enumerate(names, 1):
        emp[i] = {"id": i, "name": n, "department": depts[(i - 1) % 4], "salary": R.randint(56, 190) * 500, "manager_id": None}
    for i in range(5, 25): emp[i]["manager_id"] = R.choice([j for j in range(1, i) if j != i][-8:])
    for i in range(2, 5): emp[i]["manager_id"] = 1
    files = {}
    codes = [f"E-{R.randint(1000, 9999)}" for _ in range(6)]
    for k in range(1, 5):
        lines = []
        for ln in range(1, 13):
            lvl = R.choice(["INFO", "INFO", "INFO", "WARN", "DEBUG"])
            lines.append(f"2025-06-{k:02d} 10:{ln:02d}:00 {lvl} worker-{R.randint(1, 9)} processed batch {R.randint(100, 999)}")
        files[f"/logs/app-{k}.log"] = lines
    target_file, target_line = R.randint(1, 4), R.randint(2, 11)
    files[f"/logs/app-{target_file}.log"][target_line - 1] = f"2025-06-{target_file:02d} 10:{target_line:02d}:00 ERROR worker-3 failed with code {codes[0]}"
    port, todo_id = R.randint(2000, 9000), R.randint(5, 24)
    files["/config/app.ini"] = ["[server]", f"port = {port}", "max_users = 250", "[cache]", "ttl = 300"]
    files["/notes/todo.txt"] = ["- renew certificates", f"- schedule a review with employee {todo_id}", "- archive old logs"]
    return emp, {k: "\n".join(v) for k, v in files.items()}, {"code": codes[0], "file": target_file, "line": target_line, "port": port, "todo": todo_id}

TOOLS = [
 {"type": "function", "function": {"name": "get_employee", "description": "Return one employee record (id, name, department, salary, manager_id) by id.", "parameters": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}}},
 {"type": "function", "function": {"name": "find_employees", "description": "Return the list of employee ids in a department (Sales, Engineering, Support or Finance).", "parameters": {"type": "object", "properties": {"department": {"type": "string"}}, "required": ["department"]}}},
 {"type": "function", "function": {"name": "list_files", "description": "List the file paths in a directory (/logs, /config or /notes).", "parameters": {"type": "object", "properties": {"directory": {"type": "string"}}, "required": ["directory"]}}},
 {"type": "function", "function": {"name": "read_file", "description": "Return the text of a file, with line numbers.", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}},
 {"type": "function", "function": {"name": "calc", "description": "Evaluate an arithmetic expression with + - * / and parentheses.", "parameters": {"type": "object", "properties": {"expression": {"type": "string"}}, "required": ["expression"]}}},
]
def run_tool(name, args, emp, files):
    try:
        if name == "get_employee": return json.dumps(emp.get(int(args["id"]), {"error": "no such employee"}))
        if name == "find_employees": return json.dumps([e["id"] for e in emp.values() if e["department"].lower() == str(args["department"]).lower()])
        if name == "list_files": return json.dumps(sorted(p for p in files if p.startswith(str(args["directory"]).rstrip("/") + "/")))
        if name == "read_file":
            t = files.get(args["path"])
            return "error: no such file" if t is None else "\n".join(f"{i}: {l}" for i, l in enumerate(t.split("\n"), 1))
        if name == "calc":
            ex = str(args["expression"])
            return str(eval(ex, {"__builtins__": {}}, {})) if re.fullmatch(r"[\d\s+\-*/().]+", ex) else "error: only numbers and + - * / ( )"
    except Exception as e:
        return f"error: {e}"
    return "error: unknown tool"

def tool_items():
    emp, files, k = world(); out = []
    dept = lambda d: [e for e in emp.values() if e["department"] == d]
    def add(prompt, want, kind):
        out.append({"id": f"tool-{len(out) + 1}", "cat": "tools", "prompt": prompt + " Use the tools; do not guess." + TAIL, "want": want, "kind": kind})
    add("What is the salary of the manager of employee 17?", emp[emp[17]["manager_id"]]["salary"], "num")
    add("What is the total salary of all employees in the Support department?", sum(e["salary"] for e in dept("Support")), "num")
    top = max(dept("Engineering"), key=lambda e: e["salary"]); assert sum(e["salary"] == top["salary"] for e in dept("Engineering")) == 1
    add("What is the name of the highest-paid employee in the Engineering department?", top["name"], "text")
    m = max(set(e["manager_id"] for e in dept("Finance") if e["manager_id"]), key=lambda x: sum(e["manager_id"] == x for e in dept("Finance")))
    add(f"How many employees in the Finance department have employee {m} as their manager?", sum(e["manager_id"] == m for e in dept("Finance")), "num")
    add(f"One of the log files in /logs contains the error code {k['code']}. Give the number in that file's name (app-N.log) and the line number of the error, separated by a space.", [k["file"], k["line"]], "nums")
    add("Read the port number from /config/app.ini and multiply it by the number of employees in the Sales department. What is the result?", k["port"] * len(dept("Sales")), "num")
    s = [e["salary"] for e in dept("Sales")]
    add("What is the difference between the highest and the lowest salary in the Sales department?", max(s) - min(s), "num")
    x = next(i for i in range(24, 4, -1) if emp[emp[i]["manager_id"]]["manager_id"])
    add(f"What is the name of the manager of the manager of employee {x}?", emp[emp[emp[x]["manager_id"]]["manager_id"]]["name"], "text")
    add("Across all the log files in /logs, how many lines contain the level WARN?", sum(t.count(" WARN ") for p, t in files.items() if p.startswith("/logs/")), "num")
    add("The file /notes/todo.txt mentions an employee id. Which department does that employee work in?", emp[k["todo"]]["department"], "text")
    return out, emp, files

# ---------------------------------------------------------------- scoring
def last_answer(txt):
    m = re.findall(r"ANSWER:\s*(.+)", txt or "")
    return m[-1].strip().strip("*`'\" .") if m else None
def nums(s):
    return [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", s.replace(",", "").replace(" ", ""))]
def check(item, txt):
    kind, want = item["kind"], item["want"]
    if kind == "json":
        m = re.search(r"\{.*\}", txt or "", re.S)
        try: got = json.loads(m.group(0))
        except Exception: return False, "<no json>"
        return got == want or (set(got) == set(want) and all(str(got[k]) == str(want[k]) or (isinstance(want[k], (int, float)) and not isinstance(got[k], str) and float(got[k]) == float(want[k])) for k in want)
                               and isinstance(got["order_id"], int) and isinstance(got["items"], int)), json.dumps(got)[:120]
    got = last_answer(txt)
    if got is None: return False, "<no ANSWER line>"
    if kind == "num":
        n = nums(got); return bool(n) and n[0] == float(want), got[:60]
    if kind == "nums":
        n = nums(got); return n[:len(want)] == [float(w) for w in want], got[:60]
    if kind == "hex":
        m = re.search(r"(?:0x)?([0-9a-f]+)", got.lower().replace("h", ""))
        return bool(m) and int(m.group(1), 16) == want, got[:60]
    if kind == "text":
        n = lambda s: re.sub(r"[^a-z0-9]", "", s.lower()); return n(got) == n(str(want)), got[:60]
    if kind == "exact":
        n = lambda s: re.sub(r"\s+", "", s).replace('"', "'"); return n(got) == n(want), got[:80]

# ---------------------------------------------------------------- model calls
EXTRA = {}                                    # extra request fields (--no-thinking)
HEADERS = {"Content-Type": "application/json"}   # --key-from-registry adds the Bearer header; the key is never printed

MAX_TOKENS = 8192                             # --max-tokens

def chat(base, model, messages, tools=None, max_tokens=None):
    body = {"model": model, "messages": messages, "max_tokens": max_tokens or MAX_TOKENS, "temperature": 0.6, "top_p": 0.95, **EXTRA}
    if tools: body["tools"] = tools
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(base + "/v1/chat/completions", json.dumps(body).encode(), HEADERS)
            with urllib.request.urlopen(req, timeout=2400) as r:
                d = json.load(r)
            c = d["choices"][0]
            return c["message"], c.get("finish_reason"), (d.get("usage") or {}).get("completion_tokens", 0)
        except Exception as e:
            last = e; time.sleep(5)
    raise RuntimeError(f"request failed 3 times: {last}")

def run(base, model, out_path, smoke):
    items = build_questions() + coding_items(); titems, emp, files = tool_items(); items += titems
    if smoke:
        seen = set(); items = [i for i in items if not (i["cat"] in seen or seen.add(i["cat"]))]
    done = json.load(open(out_path, encoding="utf-8")) if os.path.exists(out_path) else {}
    for n, it in enumerate(items, 1):
        if it["id"] in done: continue
        t0 = time.time(); toks = 0; steps = 0; finish = None
        try:
            if it["cat"] == "tools":
                msgs = [{"role": "user", "content": it["prompt"]}]; txt = ""
                for steps in range(1, 21):
                    msg, finish, t = chat(base, model, msgs, TOOLS); toks += t
                    calls = msg.get("tool_calls") or []
                    msgs.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls", "reasoning_content") and v is not None})
                    if not calls: txt = msg.get("content") or ""; break
                    for c in calls:
                        try: args = json.loads(c["function"]["arguments"] or "{}")
                        except Exception: args = {}
                        msgs.append({"role": "tool", "tool_call_id": c.get("id"), "content": run_tool(c["function"]["name"], args, emp, files)})
                ok, got = check(it, txt)
            else:
                msg, finish, toks = chat(base, model, [{"role": "user", "content": it["prompt"]}]); txt = msg.get("content") or ""
                if it["cat"] == "coding":
                    blocks = re.findall(r"```(?:python|py)?\s*\n(.*?)```", txt, re.S)
                    ok, got = run_code(it, max(blocks, key=len)) if blocks else (False, "<no code block>")
                else:
                    ok, got = check(it, txt)
        except Exception as e:
            ok, got = False, f"<error: {e}>"[:160]
        done[it["id"]] = {"cat": it["cat"], "ok": bool(ok), "got": got, "want": it["want"] if it["cat"] != "coding" else "all tests", "tokens": toks,
                          "seconds": round(time.time() - t0, 1), "finish": finish, "steps": steps}
        json.dump(done, open(out_path, "w", encoding="utf-8"), indent=1)
        print(f"[{n}/{len(items)}] {'OK ' if ok else 'BAD'} {it['id']:<11} {toks:>5} tok {time.time() - t0:>6.1f}s  got={got!r}" + ("" if ok or it["cat"] == "coding" else f" want={it['want']!r}"), flush=True)
    summary(done, model)

def summary(done, label):
    cats = {}
    for r in done.values(): c = cats.setdefault(r["cat"], [0, 0]); c[0] += r["ok"]; c[1] += 1
    print(f"\n{label}: {sum(c[0] for c in cats.values())}/{sum(c[1] for c in cats.values())}  " + "  ".join(f"{k} {a}/{b}" for k, (a, b) in cats.items()))
    print(f"  output tokens {sum(r['tokens'] for r in done.values())}, time {round(sum(r['seconds'] for r in done.values()) / 60, 1)} min, cut off by length: {sum(r['finish'] == 'length' for r in done.values())}")

def compare(a_path, b_path):
    A, B = json.load(open(a_path, encoding="utf-8")), json.load(open(b_path, encoding="utf-8"))
    summary(A, a_path); summary(B, b_path)
    both = [k for k in A if k in B]
    print(f"\nboth right {sum(A[k]['ok'] and B[k]['ok'] for k in both)}, only {a_path} {sum(A[k]['ok'] and not B[k]['ok'] for k in both)}, only {b_path} {sum(B[k]['ok'] and not A[k]['ok'] for k in both)}, both wrong {sum(not A[k]['ok'] and not B[k]['ok'] for k in both)}")
    for k in both:
        if A[k]["ok"] != B[k]["ok"]: print(f"  {k:<11} {'A' if A[k]['ok'] else 'B'} right; wrong answer: {(B if A[k]['ok'] else A)[k]['got']!r} (want {A[k]['want']!r})")

def selfcheck():
    q = build_questions(); c = coding_items(); t, emp, files = tool_items()
    ref = _ref()
    for it in c:
        src = "import re\n" + "\n".join(f"V = {{'I': 1, 'V': 5, 'X': 10, 'L': 50, 'C': 100, 'D': 500, 'M': 1000}}" for _ in [0])
        assert it["want"] is not None and len(it["want"]) == len(it["tests"])
    # scoring sanity: the expected answer must score as correct, a wrong one as wrong
    for it in q + t:
        if it["kind"] == "json":
            assert check(it, json.dumps(it["want"]))[0]; bad = dict(it["want"], items=it["want"]["items"] + 1); assert not check(it, json.dumps(bad))[0]
            continue
        w = it["want"]
        good = f"0x{w:X}" if it["kind"] == "hex" else " ".join(map(str, w)) if it["kind"] == "nums" else str(w)
        assert check(it, "thinking...\nANSWER: " + good)[0], (it["id"], good)
        assert not check(it, "ANSWER: 123456789zz")[0], it["id"]
    cats = {}
    for it in q + c + t: cats[it["cat"]] = cats.get(it["cat"], 0) + 1
    print("items:", sum(cats.values()), cats)
    for it in (q[0], q[10], q[45], q[60], q[-1], t[0], t[4]): print(" ", it["id"], "|", it["prompt"].split("\n")[0][:110], "| want:", it["want"])
    print("coding sample:", c[0]["name"], c[0]["want"], "|", c[19]["name"], c[19]["want"])

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selfcheck", action="store_true"); ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--base"); ap.add_argument("--model"); ap.add_argument("--out")
    ap.add_argument("--compare", nargs=2)
    ap.add_argument("--no-thinking", action="store_true", help="send chat_template_kwargs.enable_thinking = false")
    ap.add_argument("--max-tokens", type=int, default=8192, help="output cap per request, reasoning included (default 8192)")
    ap.add_argument("--reasoning-effort", help="send reasoning_effort (e.g. low, high)")
    ap.add_argument("--key-from-registry", metavar="NAME", help="user environment variable holding the API key (sent as Bearer)")
    a = ap.parse_args()
    if a.no_thinking: EXTRA["chat_template_kwargs"] = {"enable_thinking": False}
    if a.reasoning_effort: EXTRA["reasoning_effort"] = a.reasoning_effort
    MAX_TOKENS = a.max_tokens
    if a.key_from_registry:
        import winreg
        HEADERS["Authorization"] = "Bearer " + winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment"), a.key_from_registry)[0]
    if a.selfcheck: selfcheck()
    elif a.compare: compare(*a.compare)
    else: run(a.base.rstrip("/"), a.model, a.out, a.smoke)
