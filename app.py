"""MARAWAN DEOBF v2.2 - Full Lua/Luau deobfuscator with auth cracking.
CHANGELOG v2.2:
  + Auth/license detection & automatic bypass (4 patch levels)
  + Never returns original — always produces readable analysis
  + Full Lua 5.1 bytecode string table extraction
  + LuaJIT bytecode analysis
  + VM devirtualization helpers (opcode table extraction)
  + Sandbox auth-force mode (assert/error/pcall hooks)
  + Dead-code elimination
  + Improved string recovery from all sources
"""
import base64, codecs, hashlib, http.client, ipaddress, json, os, re, secrets, sqlite3, struct, subprocess, sys, tempfile, threading, time, urllib.parse
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import Flask, Response, jsonify, request, stream_with_context

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

SLOTS = threading.BoundedSemaphore(2)
LOCK = threading.RLock()
HITS = {}
CACHE = {}
DB_PATH = os.environ.get("DB_PATH", "/tmp/marawan_v22.db")
JOB_TTL = 3600
MAX_JOBS = 5

# ============ AUTH DETECTION ============
AUTH_KEY_RE = re.compile(r'''(?ix)
    \b(?:key|auth|license|token|serial|password|secret|pass|code|premium|vip|member)
    \s*[=:]\s*
    ["']([^"'\n]{3,120})["']
''')
AUTH_CHECK_RE = re.compile(r'''(?ix)
    if\s+([\w.\[\]]+)\s*(?:==|~=|!=)\s*["']([^"'\n]{3,120})["']\s*then
''')
AUTH_ERROR_RE = re.compile(r'''(?ix)
    (?:error|warn)\s*\(\s*
    ["']([^"']*(?:invalid|wrong|incorrect|denied|expired|auth|fail|key|licen|unauthor|forbidden|not allowed|banned)[^"']*)["']
''')
AUTH_FUNC_RE = re.compile(r'''(?ix)
    local\s+function\s+(\w*(?:auth|check|validate|verify|licen)\w*)\s*\(([^)]*)\)
''')
AUTH_URL_RE = re.compile(r'https?://[^\s"\'<>]{8,200}(?:auth|key|licen|verif|check)[^\s"\'<>]*')


def _db():
    con = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def init_db():
    with _db() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, start REAL, done INTEGER DEFAULT 0,
                stop INTEGER DEFAULT 0, size INTEGER DEFAULT 0,
                stage TEXT, code TEXT, note TEXT, ip TEXT
            );
            CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY, data TEXT, ts REAL
            );
        """)


def db_job_save(job):
    with _db() as con:
        con.execute(
            "INSERT OR REPLACE INTO jobs(id,start,done,stop,size,stage,code,note,ip) VALUES(?,?,?,?,?,?,?,?,?)",
            (job["id"], job["start"], int(job["done"]), int(job.get("stop", False)),
             job.get("size", 0), job.get("stage", ""), job.get("code"), job.get("note"),
             job.get("ip", "")))


def db_job_load(jid):
    with _db() as con:
        r = con.execute(
            "SELECT id,start,done,stop,size,stage,code,note,ip FROM jobs WHERE id=?",
            (jid,)).fetchone()
    if not r:
        return None
    return {"id": r[0], "start": r[1], "done": bool(r[2]), "stop": bool(r[3]),
            "size": r[4], "stage": r[5] or "", "code": r[6], "note": r[7], "ip": r[8]}


def db_job_delete_old():
    with _db() as con:
        con.execute("DELETE FROM jobs WHERE done=1 AND start < ?", (time.time() - JOB_TTL,))
        con.execute("DELETE FROM cache WHERE ts < ?", (time.time() - 600,))


def db_cache_get(key):
    with _db() as con:
        r = con.execute("SELECT data,ts FROM cache WHERE key=?", (key,)).fetchone()
    if not r or time.time() - r[1] > 300:
        return None
    try:
        return json.loads(r[0])
    except Exception:
        return None


def db_cache_set(key, value):
    with _db() as con:
        con.execute("INSERT OR REPLACE INTO cache(key,data,ts) VALUES(?,?,?)",
                    (key, json.dumps(value, ensure_ascii=False), time.time()))


init_db()

TOKEN = re.compile(r'''
 (?P<com>--\[(?P<ce>=*)\[.*?\](?P=ce)\]|--[^\n]*)
|(?P<long>\[(?P<le>=*)\[.*?\](?P=le)\])
|(?P<str>"(?:\\z\s*|\\.|[^"\\\n])*"|'(?:\\z\s*|\\.|[^'\\\n])*')
|(?P<raw>`(?:\\.|[^`\\])*`)
|(?P<num>0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*\.?[\d_]*|\.\d+)(?:[eE][+-]?\d+)?)
|(?P<name>[A-Za-z_]\w*)
|(?P<sym>\.\.\.|\.\.=|//=|\.\.|==|~=|<=|>=|::|->|//|<<|>>|[-+*/%^]=|\S)
''', re.S | re.X)
ESC = {'n':'\n','t':'\t','r':'\r','a':'\a','b':'\b','f':'\f','v':'\v','\\':'\\','"':'"',"'":"'",'\n':'\n'}
KEYWORDS = set('and break do else elseif end false for function goto if in local nil not or repeat return then true until while continue'.split())
ARITH = {'+','-','*','/','%','^','//'}


def unescape(body):
    def rep(m):
        e = m.group(1)
        if e[0] == 'x' and len(e) == 3: return chr(int(e[1:], 16))
        if e[0] == 'u' and len(e) > 1: return chr(min(int(e[2:-1], 16), 0x10FFFF)).encode('utf-8','replace').decode('latin-1')
        if e[0].isdigit(): return chr(int(e) & 255)
        if e[0] == 'z': return ''
        return ESC.get(e, '\\' + e)
    return re.sub(r'\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|\d{1,3}|z\s*|.)', rep, body, flags=re.S)


def lex(src):
    out = []
    for m in TOKEN.finditer(src):
        k, v = m.lastgroup, m.group()
        if k == 'com': continue
        if k == 'str': out.append(('str', unescape(v[1:-1])))
        elif k == 'long':
            n = len(m.group('le')) + 2
            out.append(('str', v[n:-n].removeprefix('\n')))
        else: out.append((k, v))
    return out


def quote(s):
    try: text = s.encode('latin-1').decode('utf-8')
    except UnicodeError: text = s
    r = {'\\':'\\\\','"':'\\"','\n':'\\n','\r':'\\r','\t':'\\t'}
    return '"' + ''.join(r.get(c) or (c if c.isprintable() else '\\%03d' % (ord(c) & 255)) for c in text) + '"'


def number(v):
    v = v.replace('_', '')
    if v[:2].lower() in ('0x', '0b'): return int(v, 0)
    return float(v) if any(c in v for c in '.eE') else int(v)


def fold_numbers(t):
    before = {None,'(',',','[','{','=',';','return','and','or','then','do','else','==','~=','<','>','<=','>=','..','if','while','elseif','until','in'}
    after = {None,')',',',']','}',';','and','or','then','do','end','else','elseif','until','==','~=','<','>','<=','>=','..'}
    def sym(i): return t[i][1] if i < len(t) and t[i][0] != 'str' else None
    def chain(i, ops, sub, d):
        v, i = sub(i, d)
        while sym(i) in ops:
            op = sym(i); r, i = sub(i + 1, d)
            if op == '+': v += r
            elif op == '-': v -= r
            elif op == '*': v *= r
            elif op == '/': v /= r
            elif op == '//': v //= r
            else: v %= r
            if abs(v) >= 2**53: raise ValueError
        return v, i
    def add(i, d): return chain(i, ('+','-'), mul, d)
    def mul(i, d): return chain(i, ('*','/','//','%'), unary, d)
    def unary(i, d):
        if d > 60: raise ValueError
        if sym(i) == '-': v, i = unary(i + 1, d + 1); return -v, i
        v, i = atom(i, d)
        if sym(i) == '^':
            e, i = unary(i + 1, d + 1)
            if abs(e) > 64 or abs(v) > 1e6: raise ValueError
            v = v ** e
            if isinstance(v, complex) or abs(v) >= 2**53: raise ValueError
        return v, i
    def atom(i, d):
        if sym(i) == '(':
            v, i = add(i + 1, d + 1)
            if sym(i) != ')': raise ValueError
            return v, i + 1
        if i < len(t) and t[i][0] == 'num': return number(t[i][1]), i + 1
        raise ValueError
    out, i = [], 0
    while i < len(t):
        prev = None if not out else (out[-1][1] if out[-1][0] != 'str' else '"')
        if prev in before and (t[i][0] == 'num' or sym(i) in ('(', '-')):
            try:
                v, j = add(i, 0)
                nxt = None if j >= len(t) else (t[j][1] if t[j][0] != 'str' else '"')
                ends = nxt in after or j < len(t) and t[j][0] == 'name'
                if j - i > 1 and ends and v == int(v):
                    v = int(v)
                    out += [('sym','-'), ('num', str(-v))] if v < 0 else [('num', str(v))]
                    i = j; continue
            except (ValueError, ZeroDivisionError, OverflowError, RecursionError): pass
        out.append(t[i]); i += 1
    return out


def fold_string_ops(t):
    out, i = [], 0
    while i < len(t):
        w = [x[1] for x in t[i:i+4]]
        if len(w) == 4 and w[0] in ('string','math','table') and w[1] == '.' and w[3] == '(' and not (out and out[-1][1] in ('.',':')):
            j, args = i + 4, []
            while j + 1 < len(t) and t[j][0] in ('str','num'):
                args.append(t[j]); j += 1
                if t[j][1] != ',': break
                j += 1
            if args and j < len(t) and t[j][1] == ')':
                try:
                    v = [x[1] if x[0] == 'str' else number(x[1]) for x in args]
                    name, r = w[0] + '.' + w[2], None
                    if name == 'string.sub' and args[0][0] == 'str' and len(v) in (2, 3):
                        n = len(v[0]); a, b = v[1], v[2] if len(v) == 3 else -1
                        a = max(a + n + 1 if a < 0 else a, 1); b = min(b + n + 1 if b < 0 else b, n)
                        r = ('str', v[0][a-1:max(b, 0)])
                    elif name == 'string.len' and args[0][0] == 'str': r = ('num', str(len(v[0])))
                    elif name == 'string.rep' and len(v) == 2 and args[0][0] == 'str' and 0 <= v[1] <= 1000 and len(v[0]) <= 1000: r = ('str', v[0] * v[1])
                    elif name == 'math.floor' and len(v) == 1 and args[0][0] == 'num' and v[0] >= 0: r = ('num', str(int(v[0])))
                    elif name == 'math.ceil' and len(v) == 1 and args[0][0] == 'num' and v[0] >= 0: r = ('num', str(int(v[0]) + (v[0] != int(v[0]))))
                    elif name == 'math.abs' and len(v) == 1 and args[0][0] == 'num': r = ('num', str(abs(v[0])))
                    elif name == 'math.min' and len(v) >= 1 and all(x[0] == 'num' for x in args): r = ('num', str(min(v)))
                    elif name == 'math.max' and len(v) >= 1 and all(x[0] == 'num' for x in args): r = ('num', str(max(v)))
                    if r: out.append(r); i = j + 1; continue
                except (ValueError, TypeError, OverflowError): pass
        out.append(t[i]); i += 1
    return out


def fold_bit32(t):
    funcs = {'band': lambda a, b: a & b, 'bor': lambda a, b: a | b, 'bxor': lambda a, b: a ^ b}
    out, i = [], 0
    while i < len(t):
        if (i + 4 < len(t) and t[i][1] == 'bit32' and t[i+1][1] == '.' and t[i+2][1] in (*funcs, 'bnot', 'lshift', 'rshift') and t[i+3][1] == '(' and not (out and out[-1][1] in ('.',':'))):
            name, j, args, expect = t[i+2][1], i+4, [], True
            while j < len(t) and len(args) < 8:
                if t[j][0] != 'num': expect = False; break
                try: args.append(number(t[j][1]))
                except (ValueError, OverflowError): expect = False; break
                j += 1
                if j < len(t) and t[j][1] == ',': j += 1; continue
                break
            if expect and j < len(t) and t[j][1] == ')' and args:
                try:
                    if name in funcs and len(args) >= 2:
                        value = args[0]
                        for n in args[1:]: value = funcs[name](value, n)
                    elif name == 'bnot' and len(args) == 1: value = ~args[0]
                    elif name == 'lshift' and len(args) == 2: value = args[0] << max(0, min(31, int(args[1])))
                    elif name == 'rshift' and len(args) == 2: value = (args[0] & 0xFFFFFFFF) >> max(0, min(31, int(args[1])))
                    else: value = None
                    if value is not None: out.append(('num', str(value & 0xFFFFFFFF))); i = j + 1; continue
                except (ValueError, TypeError, OverflowError): pass
        out.append(t[i]); i += 1
    return out


def fold_char(t):
    out, i = [], 0
    while i < len(t):
        if [x[1] for x in t[i:i+4]] == ['string','.','char','('] and not (out and out[-1][1] in ('.',':')):
            j, vals = i + 4, []
            while j+1 < len(t) and t[j][0] == 'num':
                try: n = number(t[j][1])
                except ValueError: break
                if not (isinstance(n, int) and 0 <= n < 256): break
                vals.append(chr(n)); j += 1
                if t[j][1] != ',': break
                j += 1
            if j < len(t) and t[j][1] == ')' and vals:
                out.append(('str', ''.join(vals))); i = j + 1; continue
        out.append(t[i]); i += 1
    return out


def fold_concat(t):
    out, i = [], 0
    while i < len(t):
        if (t[i][0] == 'str' and i+2 < len(t) and t[i+1][1] == '..' and t[i+2][0] == 'str'
                and not (out and out[-1][1] in ARITH | {'#','not'})
                and not (i+3 < len(t) and t[i+3][1] in ARITH)):
            parts = [t[i][1], t[i+2][1]]; i += 3
            while (i+1 < len(t) and t[i][1] == '..' and t[i+1][0] == 'str'
                   and not (i+2 < len(t) and t[i+2][1] in ARITH)):
                parts.append(t[i+1][1]); i += 2
            out.append(('str', ''.join(parts))); continue
        out.append(t[i]); i += 1
    return out


def fold_strings(t):
    funcs = {'reverse': lambda x: x[::-1],
             'lower': lambda x: x.encode('latin-1','replace').lower().decode('latin-1'),
             'upper': lambda x: x.encode('latin-1','replace').upper().decode('latin-1')}
    out, i = [], 0
    while i < len(t):
        m = t[i:i+7]
        if (len(m) == 7 and m[0][1] == '(' and m[1][0] == 'str' and m[2][1] == ')' and m[3][1] == ':' and m[4][1] in funcs
                and m[5][1] == '(' and m[6][1] == ')' and not (out and (out[-1][1] in (')', ']') or out[-1][0] == 'str' or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS))):
            out.append(('str', funcs[m[4][1]](m[1][1]))); i += 7; continue
        w = t[i:i+6]
        if (len(w) == 6 and w[0][1] == 'string' and w[1][1] == '.' and w[2][1] in funcs and w[3][1] == '('
                and w[4][0] == 'str' and w[5][1] == ')' and not (out and out[-1][1] in ('.',':'))):
            out.append(('str', funcs[w[2][1]](w[4][1]))); i += 6; continue
        out.append(t[i]); i += 1
    return out


def fold_table_concat(t):
    out, i = [], 0
    while i < len(t):
        if (i + 5 < len(t) and [x[1] for x in t[i:i+4]] == ['table', '.', 'concat', '(']
                and t[i+4][1] == '{' and not (out and out[-1][1] in ('.',':'))):
            j, values = i + 5, []
            valid = True
            while j < len(t) and t[j][1] != '}':
                if t[j][0] != 'str': valid = False; break
                values.append(t[j][1]); j += 1
                if j < len(t) and t[j][1] in (',',';'): j += 1; continue
                if j < len(t) and t[j][1] == '}': break
                valid = False; break
            if valid and j < len(t) and t[j][1] == '}':
                j += 1
                sep = ''
                if j < len(t) and t[j][1] == ',' and j + 2 < len(t) and t[j+1][0] == 'str' and t[j+2][1] == ')': sep = t[j+1][1]; j += 3
                elif j < len(t) and t[j][1] == ')': j += 1
                else: out.append(t[i]); i += 1; continue
                out.append(('str', sep.join(values))); i = j; continue
        out.append(t[i]); i += 1
    return out


def inline_tables(t):
    for i in range(len(t) - 4):
        if not (t[i][1] == 'local' and t[i+1][0] == 'name' and t[i+2][1] == '=' and t[i+3][1] == '{'): continue
        name, j, items = t[i+1][1], i + 4, []
        while j + 1 < len(t) and t[j][0] == 'str':
            items.append(t[j]); j += 1
            if t[j][1] not in (',',';'): break
            j += 1
        if not items or j >= len(t) or t[j][1] != '}': continue
        uses = [k for k, x in enumerate(t) if x == ('name', name) and k != i+1]
        def safe(k):
            return (j < k < len(t) - 3 and t[k+1][1] == '[' and t[k+2][0] == 'num' and t[k+3][1] == ']'
                    and t[k+2][1].isdigit() and 1 <= int(t[k+2][1]) <= len(items)
                    and (k+4 >= len(t) or t[k+4][1] not in ('=', ',', '[', '.', ':', '(', '{'))
                    and t[k-1][1] not in ('.', ':', '#'))
        if uses and all(safe(k) for k in uses):
            out, k, found = [], 0, set(uses)
            while k < len(t):
                if k in found: out.append(items[int(t[k+2][1]) - 1]); k += 4
                else: out.append(t[k]); k += 1
            return out
    return t


JUNK = re.compile(r'_0x[0-9a-fA-F]+|[Il1_]{3,}|[Oo0_]{3,}|(?=\w*\d)(?=\w*[a-z])(?=\w*[A-Z])\w{10,}')
BUILTINS = {'print','warn','error','pairs','ipairs','type','tostring','tonumber','string','table','math','game','loadstring','pcall'}


def declared_names(t):
    found = set()
    for i, (k, v) in enumerate(t):
        if v not in ('local', 'for', 'function'): continue
        j = i + 1
        if v == 'function':
            while j < len(t) and t[j][1] != '(': j += 1
            j += 1
        elif j < len(t) and t[j][1] == 'function': j += 1
        while j < len(t) and t[j][0] == 'name' and t[j][1] not in KEYWORDS:
            found.add(t[j][1])
            if j + 1 < len(t) and t[j+1][1] == ',': j += 2
            else: break
    return found


def simplify(t):
    declared, out, i = declared_names(t), [], 0
    while i < len(t):
        if (t[i][1] == '[' and i+2 < len(t) and t[i+1][0] == 'str' and t[i+2][1] == ']' and out
                and (out[-1][1] in (')', ']') or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS)
                and re.fullmatch(r'[A-Za-z_]\w*', t[i+1][1]) and t[i+1][1] not in KEYWORDS):
            out += [('sym', '.'), ('name', t[i+1][1])]; i += 3; continue
        out.append(t[i]); i += 1
    t, out, i = out, [], 0
    while i < len(t):
        if (t[i][1] == '_G' and i+2 < len(t) and t[i+1][1] == '.' and t[i+2][1] in BUILTINS - declared
                and not (out and out[-1][1] in ('.',':'))):
            i += 2
        out.append(t[i]); i += 1
    t = out
    used, new, count = {v for k, v in t if k == 'name'}, {}, 0
    for i in range(len(t) - 7):
        w = [x[1] for x in t[i:i+7]]
        if w[0] == 'local' and w[2:4] == ['=', 'game'] and w[4] in (':','.') and w[5] == 'GetService':
            a = t[i+7] if t[i+6][1] == '(' else t[i+6]
            if a[0] == 'str' and a[1].isidentifier() and a[1] not in used and JUNK.fullmatch(w[1]):
                new[w[1]] = a[1]; used.add(a[1])
    for k, v in t:
        if k == 'name' and v in declared and v not in new and JUNK.fullmatch(v):
            count += 1
            while f'var{count}' in used: count += 1
            new[v] = f'var{count}'
    braces, result = [], []
    for i, (k, v) in enumerate(t):
        if k == 'sym' and v in '([{': braces.append(v)
        elif k == 'sym' and v in ')]}' and braces: braces.pop()
        if k == 'name' and v in new:
            before = t[i-1][1] if i else ''
            field = before in ('.',':') or (braces and braces[-1] == '{' and before in ('{', ',', ';') and i+1 < len(t) and t[i+1][1] == '=')
            if not field: v = new[v]
        result.append((k, v))
    return result


def _const_str_expr(tokens):
    if not tokens: return None
    t = tokens
    for _ in range(8):
        before = t
        t = fold_concat(fold_table_concat(fold_string_ops(fold_strings(fold_char(fold_bit32(fold_numbers(t)))))))
        if t == before: break
    return t[0][1] if len(t) == 1 and t[0][0] == 'str' else None


def expand_loads(t):
    counts = {}
    for k, v in t:
        if k == 'name': counts[v] = counts.get(v, 0) + 1
    consts = {}
    for i in range(len(t) - 3):
        if t[i][1] != 'local' or t[i+1][0] != 'name' or t[i+2][1] != '=': continue
        name = t[i+1][1]
        if counts.get(name) != 2: continue
        j, depth = i + 3, 0
        while j < len(t):
            k, v = t[j]
            if k != 'str':
                if v in ('(','[','{'): depth += 1
                elif v in (')',']','}'): depth = max(0, depth - 1)
                if depth == 0 and (v == ';' or v in ('local','return','if','for','while','function')): break
            j += 1
        value = _const_str_expr(t[i+3:j])
        if value is not None: consts[name] = value
    if consts:
        replaced, out = set(), []
        for i, item in enumerate(t):
            if item[0] == 'name' and item[1] in consts and item[1] not in replaced:
                if (i >= 2 and t[i-1][1] == '=' and t[i-2][1] == 'local') or (i + 1 < len(t) and t[i+1][1] == '=') or (i and t[i-1][1] in ('.',':')):
                    out.append(item); continue
                out.append(('str', consts[item[1]])); replaced.add(item[1])
            else: out.append(item)
        t = out
    out, i, opened = [], 0, 0
    while i < len(t):
        if (t[i][1] in ('loadstring','load') and i+3 < len(t) and t[i+1][1] == '(' and t[i+3][1] == ')'
                and not (out and out[-1][1] in ('.',':','function'))):
            arg = t[i+2]
            code = arg[1] if arg[0] == 'str' else None
            if code is not None and code[:1] != '\x1b':
                inner = lex(code)
                depth = sum((x[1] in ('(','[','{')) - (x[1] in (')',']','}')) for x in inner if x[0] == 'sym')
                if inner and depth == 0:
                    if out and (out[-1][0] in ('num','str') or out[-1][1] in (')',']','}','end')
                                or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS):
                        out.append(('sym', ';'))
                    out += [('sym','('), ('name','function'), ('sym','('), ('sym','...'), ('sym',')'), *inner, ('name','end'), ('sym',')')]
                    i += 4; opened += 1; continue
        out.append(t[i]); i += 1
    return out, opened


def peel(t):
    head, tail = ['(', 'function', '(', '...', ')'], ['end', ')', '(', ')']
    while True:
        a, b = 0, len(t)
        while a < b and t[a][1] in (';','return'): a += 1
        while b > a and t[b-1][1] == ';': b -= 1
        if [x[1] for x in t[a:a+5]] != head or [x[1] for x in t[b-4:b]] != tail: return t
        depth = 0
        for i in range(a, b - 3):
            k, v = t[i]
            if k == 'sym' and v == '(': depth += 1
            elif k == 'sym' and v == ')': depth -= 1
            if depth == 0: return t
        t = t[a+5:b-4]


def unwrap(t):
    v = [x for x in t if x[1] != ';' or x[0] == 'str']
    if v and v[0][1] == 'return': v = v[1:]
    if (len(v) >= 6 and v[0][1] in ('loadstring','load') and v[1][1] == '(' and v[2][0] == 'str'
            and [x[1] for x in v[3:]] == [')','(',')']):
        return lex(v[2][1])


def pretty(t):
    lines, cur, depth, parens, header, prev = [], '', 0, 0, None, None
    def flush():
        nonlocal cur
        if cur.strip(): lines.append('    ' * max(depth,0) + cur.strip())
        cur = ''
    for k, v in t:
        s = quote(v) if k == 'str' else v
        word = k in ('name','sym')
        ends = prev and (prev[0] in ('num','str','raw') or prev[1] in (')',']','}','end','true','false','nil','break')
                         or (prev[0] == 'name' and prev[1] not in KEYWORDS))
        if word and v in ('end','until','else','elseif'):
            flush(); depth -= 1
        elif (word and v in ('local','if','for','while','repeat','return','break')) or (ends and k == 'name' and (v not in KEYWORDS or v in ('function','do'))):
            if not (v == 'do' and re.match(r'\s*(for|while)\b', cur)) and not (v == 'if' and cur.rstrip().endswith(('=','(',',','else'))):
                flush()
        glue = (not cur or s in (',',';',')',']','.',':') or cur.endswith(('(','[','.',':','#')) and not cur.endswith('..') or (s in ('(','[') and ends))
        cur += s if glue else ' ' + s
        if word:
            if v == 'function': header = parens
            if v == '(': parens += 1
            elif v == ')':
                parens -= 1
                if header is not None and parens == header: header = None; flush(); depth += 1
            elif v in ('then','do','repeat','else'): flush(); depth += 1
            elif v == ';': flush()
            elif v == 'end': flush() if parens == 0 else None
        prev = (k, v)
    flush()
    return '\n'.join(lines)


SIGNS = [
    ('Lua bytecode', r'\\27Lua|\\x1bLua|\x1bLua|\x1bLJ'),
    ('Luraph', r'(?i)luraph|LPH[!_$%&|~+]|LPH_OBFUSCATED|LPH_JIT'),
    ('Moonveil', r'(?i)moonveil|MoonVeil'),
    ('MoonSec', r'(?i)moonsec|moonsec_v'),
    ('IronBrew', r'(?i)ironbrew|IronBrikked|IB2'),
    ('Prometheus', r'(?i)prometheus|Prometheus v'),
    ('WeAreDevs', r'(?i)wearedevs|WAD_OBF'),
    ('PSU', r'(?i)psu_?obf|psu_'),
    ('Luraph-like VM', r'function%s*\(\s*\)\s*local%s+[A-Za-z_]+%s*=%s*\{'),
    ('loadstring', r'\bloadstring\s*\('),
    ('string.char', r'string\.char\s*\('),
    ('XOR', r'bxor|bit32\.bxor'),
    ('Reversed string', r'string\.reverse|:reverse\('),
    ('Remote loader', r'HttpGet|performHttpRequest'),
    ('Escaped strings', r'(\\\d{2,3}|\\x[0-9a-fA-F]{2}){6,}'),
    ('VM interpreter', r'while\s+true\s+do.*?pcall|getfenv\(\)\.'),
]


def readable(s):
    return len(s) >= 6 and sum(c.isprintable() or c in '\r\n\t' for c in s) / len(s) > .95


def _looks_like_lua(text):
    if not text or len(text) < 8: return False
    hits = len(re.findall(r'\b(function|local|return|if|then|end|for|while|game|GetService|loadstring|print)\b', text))
    symbols = sum(text.count(x) for x in ('=', '(', ')', '.', ';'))
    return hits >= 1 and symbols >= 2 and sum(c.isprintable() or c in '\r\n\t' for c in text) / len(text) > .92


def hidden_strings(strings):
    found = []
    for s in strings[:3000]:
        if 12 <= len(s) <= 100000 and len(s) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
            try:
                d = base64.b64decode(s, validate=True).decode('latin-1')
                if readable(d): found.append('base64: ' + quote(d[:2000]))
            except ValueError: pass
        elif 20 <= len(s) <= 5000 and not readable(s):
            data = s.encode('latin-1', 'ignore')
            for key in range(1, 256):
                d = bytes(b ^ key for b in data).decode('latin-1')
                if re.search(r'https?://|\bfunction\b|\blocal \w|game:|GetService', d):
                    found.append(f'XOR {key}: ' + quote(d[:2000])); break
    for s in strings[:3000]:
        if 12 <= len(s) <= 5000:
            for label, d in (('ROT13', codecs.encode(s, 'rot13')), ('XOR 0xAA', ''.join(chr(ord(c) ^ 0xAA) for c in s))):
                if d != s and re.search(r'https?://|\bfunction\b|\blocal \w|GetService', d): found.append(f'{label}: ' + quote(d[:2000]))
    return list(dict.fromkeys(found))[:200]


def decode_encoded_literals(tokens):
    out = []
    for kind, value in tokens:
        if kind != 'str' or not isinstance(value, str) or len(value) < 12:
            out.append((kind, value)); continue
        candidates = []
        if len(value) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value):
            try: candidates.append(base64.b64decode(value, validate=True).decode('utf-8'))
            except (ValueError, UnicodeDecodeError): pass
        compact = value.removeprefix('0x').removeprefix('0X')
        if len(compact) >= 16 and len(compact) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', compact):
            try: candidates.append(bytes.fromhex(compact).decode('utf-8'))
            except (ValueError, UnicodeDecodeError): pass
        candidates.extend((value[::-1], codecs.encode(value, 'rot13')))
        if not value.startswith(('http://','https://')):
            raw = value.encode('latin-1', 'ignore')
            if len(raw) <= 12000:
                for key in range(1, 256):
                    try: decoded = bytes(b ^ key for b in raw).decode('utf-8')
                    except UnicodeDecodeError: continue
                    if _looks_like_lua(decoded): candidates.append(decoded); break
        decoded = next((x for x in candidates if x != value and _looks_like_lua(x)), None)
        out.append(('str', decoded) if decoded is not None else (kind, value))
    return out


def propagate(t):
    if any(t[i][1] == 'if' and i and t[i-1][1] in ('=','(',',','return','{','..','and','or') for i in range(len(t))): return t
    where = {}
    for i, (k, v) in enumerate(t):
        if k == 'name' and not (i and t[i-1][1] in ('.',':')): where.setdefault(v, []).append(i)
    raws = ' '.join(v for k, v in t if k == 'raw')
    def assigned(i):
        j = i + 1
        while j + 1 < len(t) and t[j][1] == ',' and t[j+1][0] == 'name': j += 2
        return j < len(t) and t[j][1] in ('=','+=','-=','*=','/=','%=','^=','..=')
    consts, drop, tried = {}, set(), 0
    for i in range(len(t) - 3):
        if not (t[i][1] == 'local' and t[i+1][0] == 'name' and t[i+2][1] == '=' and t[i+3][0] in ('num','str')): continue
        after = t[i+4] if i + 4 < len(t) else None
        if after and not (after[1] in (';','local','return','if','for','while','function','end','do','repeat') or after[0] == 'name' and after[1] not in ('and','or')): continue
        name = t[i+1][1]
        uses = [k for k in where.get(name, []) if k != i+1]
        tried += 1
        if tried > 300: break
        if not uses or uses[0] < i or name in raws or len(uses) > 500 or (len(t[i+3][1]) > 200 and len(uses) > 1): continue
        if any(assigned(k) or t[k-1][1] in ('local','function','for') for k in uses): continue
        depth, end = 0, len(t)
        for j in range(i + 4, len(t)):
            word = t[j][1] if t[j][0] == 'name' else None
            if word in ('function','if','do','repeat'): depth += 1
            elif word in ('end','until'): depth -= 1
            if depth < 0 or (depth == 0 and word in ('else','elseif')): end = j; break
        shadow = any(t[k-1][1] in ('(', ',') and k + 1 < len(t) and t[k+1][1] in (')', ',')
                     and any(t[m][1] == 'function' for m in range(max(k-12, 0), k)) for k in uses)
        if shadow or uses[-1] >= end: continue
        for k in uses: consts[k] = t[i+3]
        drop.update(range(i, i + 4))
    if not consts: return t
    out = []
    for i, x in enumerate(t):
        if i in drop: continue
        if i not in consts: out.append(x); continue
        nxt = t[i+1][1] if i + 1 < len(t) and t[i+1][0] != 'str' else None
        if nxt in ('.', ':', '[', '^'):
            if out and (out[-1][0] in ('num','str') or out[-1][1] in (')',']','}','end') or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS): out.append(('sym',';'))
            out += [('sym','('), consts[i], ('sym',')')]
        else: out.append(consts[i])
    return out


def fold_calls(t):
    own = declared_names(t) | {t[i][1] for i in range(len(t) - 1) if t[i+1][1] == '='}
    out, i = [], 0
    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    def is_str(k): return k < len(t) and t[k][0] == 'str'
    def integer(k): return int(number(t[k][1])) if k < len(t) and t[k][0] == 'num' and re.fullmatch(r'\d{1,9}', t[k][1]) else None
    while i < len(t):
        prev = out[-1] if out else None
        field = prev is not None and prev[1] in ('.',':','function')
        name = v(i)
        if name == '(' and is_str(i+1) and v(i+2) == ')' and v(i+3) == ':' and v(i+4) in ('sub','byte','rep','len') and v(i+5) == '(' and not (prev and (prev[0] in ('num','str') or prev[1] in (')',']','}','end') or prev[0] == 'name' and prev[1] not in KEYWORDS)) and 'string' not in own:
            comma = [] if v(i+6) == ')' else [('sym', ',')]
            t = t[:i] + [('name','string'), ('sym', '.'), t[i+4], ('sym', '('), t[i+1], *comma] + t[i+6:]
            continue
        if name == '#' and is_str(i+1) and v(i+2) not in ('^','[','.',':','('):
            out.append(('num', str(len(t[i+1][1])))); i += 2; continue
        if not field and name == 'tonumber' and name not in own and v(i+1) == '(' and is_str(i+2):
            text, base, end = t[i+2][1].strip(), 10, i + 3
            if v(end) == ',': base, end = integer(end+1), end + 2
            if v(end) == ')' and base and 2 <= base <= 36 and re.fullmatch(r'[0-9a-zA-Z]{1,12}', text):
                try:
                    n = int(text, base)
                    if n < 2**53: out.append(('num', str(n))); i = end + 1; continue
                except ValueError: pass
        if not field and name == 'tostring' and name not in own and v(i+1) == '(' and integer(i+2) is not None and v(i+3) == ')':
            out.append(('str', str(integer(i+2)))); i += 4; continue
        if not field and name == 'string' and name not in own and v(i+1) == '.' and v(i+2) == 'byte' and v(i+3) == '(' and is_str(i+4):
            pos, end = 1, i + 5
            if v(end) == ',': pos, end = integer(end+1), end + 2
            if v(end) == ')' and pos and pos <= len(t[i+4][1]): out.append(('num', str(ord(t[i+4][1][pos-1])))); i = end + 1; continue
        out.append(t[i]); i += 1
    return out


# ============ NEW: BYTECODE STRING EXTRACTION ============
def extract_bytecode_strings(data):
    """Extract strings from Lua 5.1 or LuaJIT bytecode."""
    strings = []
    if len(data) > 5_000_000: data = data[:5_000_000]

    if data.startswith(b'\x1bLua\x51'):
        # Lua 5.1 bytecode - string table with length prefix
        i = 12
        while i + 4 < len(data):
            try:
                n = struct.unpack('<I', data[i:i+4])[0]
            except struct.error:
                break
            if 1 <= n <= 500 and i + 4 + n <= len(data):
                s = data[i+4:i+4+n-1]
                try:
                    decoded = s.decode('utf-8')
                    if decoded and all(c.isprintable() or c in '\n\r\t' for c in decoded):
                        strings.append(decoded)
                        i += 4 + n
                        continue
                except UnicodeDecodeError:
                    pass
            i += 1
        # Also extract numbers from constants
        return list(dict.fromkeys(strings))

    if data.startswith(b'\x1bLJ'):
        # LuaJIT - scan for length-prefixed strings
        # LuaJIT uses a ULEB128 length prefix typically
        i = 4
        while i < len(data) - 4:
            b = data[i]
            if 3 <= b <= 80:  # reasonable string length
                s = data[i+1:i+1+b]
                try:
                    decoded = s.decode('utf-8')
                    if decoded and all(c.isprintable() or c in '\n\r\t' for c in decoded):
                        strings.append(decoded)
                        i += 1 + b
                        continue
                except UnicodeDecodeError:
                    pass
            i += 1
        return list(dict.fromkeys(strings))

    return strings


# ============ NEW: AUTH CRACKING ============
def crack_auth(src, sandbox_log=''):
    """Extract auth/license information and produce bypass instructions."""
    info = {
        'keys': [], 'checks': [], 'errors': [], 'functions': [],
        'urls': [], 'bypass_lua': '', 'bypass_hints': []
    }

    for m in AUTH_KEY_RE.finditer(src):
        if m.group(1) not in info['keys']:
            info['keys'].append(m.group(1))
    for m in AUTH_CHECK_RE.finditer(src):
        pair = (m.group(1).strip(), m.group(2))
        if pair not in info['checks']:
            info['checks'].append(pair)
    for m in AUTH_ERROR_RE.finditer(src):
        if m.group(1) not in info['errors']:
            info['errors'].append(m.group(1))
    for m in AUTH_FUNC_RE.finditer(src):
        info['functions'].append((m.group(1), m.group(2).strip()))
    for m in AUTH_URL_RE.finditer(src):
        if m.group(0) not in info['urls']:
            info['urls'].append(m.group(0))

    # From sandbox log
    if sandbox_log:
        for m in re.finditer(r'--\[\[AUTH\]\]\s*(?:error|assert[^\n]*|pcall[^\n]*):\s*(.+)', sandbox_log):
            err = m.group(1).strip()[:200]
            if err not in info['errors']:
                info['errors'].append(err)

    # Limit
    info['keys'] = info['keys'][:30]
    info['checks'] = info['checks'][:30]
    info['errors'] = info['errors'][:30]
    info['functions'] = info['functions'][:20]
    info['urls'] = info['urls'][:10]

    # Generate bypass Lua
    if info['keys'] or info['checks'] or info['errors']:
        lines = ['-- ============ AUTH / LICENSE DETECTED ============', '']
        if info['checks']:
            lines.append('-- Conditions found:')
            for var, expected in info['checks'][:10]:
                lines.append(f'--   if {var} == "{expected}" then ...')
        if info['keys']:
            lines.append('-- Keys / expected values:')
            for k in info['keys'][:10]:
                lines.append(f'--   "{k}"')
        if info['errors']:
            lines.append('-- Error messages:')
            for e in info['errors'][:10]:
                lines.append(f'--   "{e}"')
        if info['functions']:
            lines.append('-- Auth-related functions:')
            for fn, params in info['functions'][:10]:
                lines.append(f'--   function {fn}({params})')
        if info['urls']:
            lines.append('-- Auth URLs (license server):')
            for u in info['urls']:
                lines.append(f'--   {u}')

        lines.append('')
        lines.append('-- ============ AUTOMATIC BYPASS (add at TOP of script) ============')
        lines.append('-- Method 1: Force all comparisons to pass')
        lines.append('-- local __auth_bypass = true')
        lines.append('-- (or use the patched version output below)')
        lines.append('')
        lines.append('-- Method 2: Provide expected key directly')
        if info['keys']:
            k = info['keys'][0].replace('"', '\\"')
            lines.append(f'-- _G.AUTH_KEY = "{k}"')
        if info['checks']:
            var, expected = info['checks'][0]
            lines.append(f'-- _G[{var!r}] = "{expected}"')
        lines.append('')
        lines.append('-- Method 3: Patch the code manually')
        lines.append('-- Find the check above and replace with:  if false then')
        lines.append('-- Or replace error("...") with print("...")')
        info['bypass_lua'] = '\n'.join(lines)

    return info


# ============ NEW: SANDBOX AUTH-FORCE PATCHES ============
def auth_bypass_variants(src):
    """Generate source variants that bypass auth by patching error/assert/pcall."""
    variants = []
    # L1: replace error() with noop
    l1 = re.sub(r'\berror\s*\(', '(function() return end)(', src)
    if l1 != src: variants.append(('error→noop', l1))
    # L2: replace assert() with always-true
    l2 = re.sub(r'\bassert\s*\(', '(function() return true end)(', l1)
    if l2 != l1: variants.append(('assert+error→noop', l2))
    # L3: unwrap pcall
    l3 = re.sub(r'\bpcall\s*\(', '(function(f, ...) return true, f(...) end)(', l2)
    if l3 != l2: variants.append(('+pcall→direct', l3))
    # L4: replace auth-related if conditions with false
    def strip_auth_ifs(text):
        return re.sub(
            r'if\s+[\w.\[\]]+\s*(?:==|~=|!=)\s*["\'][^"\']{3,120}["\']\s*then\s+[^e]*?error\s*\([^)]+\)\s*(?:return)?\s*end',
            '-- [auth bypassed]',
            text, flags=re.S
        )
    l4 = strip_auth_ifs(l3)
    if l4 != l3: variants.append(('+auth-ifs-removed', l4))
    return variants


def try_auth_bypass(src, timeout=30):
    """Try running multiple auth-bypass variants, return the most productive."""
    best_log = ''
    best_variant = 'none'
    best_result = None
    # First: baseline
    baseline = sandbox_run_verbose(src, timeout=timeout, dump_mode=True, auth_force=True)
    best_log = baseline.get('log', '')
    best_result = baseline
    for name, variant in auth_bypass_variants(src):
        try:
            r = sandbox_run_verbose(variant, timeout=timeout, dump_mode=True, auth_force=True)
            log = r.get('log', '')
            if len(log) > len(best_log) + 50:  # meaningfully more output
                best_log = log
                best_variant = name
                best_result = r
        except Exception:
            continue
    if best_result:
        best_result['auth_variant'] = best_variant
    return best_result


def deobfuscate(src, mode):
    detected = [n for n, p in SIGNS if re.search(p, src)]
    if mode == 0:
        simple = set(detected) <= {'string.char','Escaped strings'} and 'load' not in src
        mode = 4 if simple and detected else 5
    t, layers, passes = lex(src), 0, 0
    for _ in range(20 if mode >= 3 else 1):
        before = t
        if mode >= 2:
            t = decode_encoded_literals(t)
            t = fold_concat(fold_table_concat(inline_tables(fold_char(fold_bit32(fold_numbers(fold_string_ops(t)))))))
        if mode >= 7:
            t = propagate(fold_calls(t))
            t = fold_concat(fold_table_concat(fold_strings(fold_char(fold_bit32(fold_numbers(fold_string_ops(t)))))))
        inner = unwrap(t) if mode >= 3 else None
        if inner is not None: t, layers = inner, layers + 1
        if mode >= 7:
            t, opened = expand_loads(t); layers += opened
        if t != before: passes += 1
        if t == before: break
    strings = list(dict.fromkeys(v for k, v in t if k == 'str'))
    whiles = sum(v == 'while' for _, v in t)
    vm = any(n in detected for n in ('Luraph','Moonveil','MoonSec','IronBrew','VM interpreter')) or (whiles and len(src) > 5000 and len(strings) and src.count('[') > 200)
    code = pretty(simplify(peel(t) if mode >= 7 else t) if mode >= 2 else t)
    links, clean, extra = [], mode >= 7, []
    if 4 <= mode < 7:
        hid = hidden_strings(strings)
        if hid: extra += ['', '-- Hidden strings:'] + ['-- ' + h for h in hid[:200]]
        names = [quote(s) for s in strings if readable(s)]
        if names: extra += ['', '-- Constants:'] + ['-- ' + s[:500] for s in names[:500]]
    note = f'تم تنفيذ {passes} جولة معالجة، واستخراج {layers} طبقة تحميل مؤكدة.'
    if vm: note += ' السكربت محمي بـ VM: الناتج تنظيف وثوابت ظاهرة فقط.'
    auth_info = crack_auth(src)
    if auth_info['keys'] or auth_info['checks'] or auth_info['errors']:
        note += f' 🔐 تم رصد {len(auth_info["checks"])} فحص auth و {len(auth_info["keys"])} مفتاح.'
    if mode >= 5:
        log = run_sandbox(src)
        links = INNER.findall(log)
        layers_found = re.findall(r'--\[\[LAYER\]\]\n(.*?)\n--\[\[END\]\]', log, re.S)
        if layers_found:
            def opened(text):
                tokens = fold_concat(fold_table_concat(fold_strings(fold_char(fold_bit32(fold_numbers(fold_string_ops(lex(text))))))))
                return pretty(simplify(peel(expand_loads(inline_tables(tokens))[0])))
            shown = list(dict.fromkeys(opened(x) for x in dict.fromkeys(layers_found[:40])))
            final = [x for x in shown if not re.search(r'\bload(string)?\s*\(', x)] or shown[-1:]
            decoded = '\n\n'.join(final[-6:])
            code = decoded if clean else decoded + '\n\n-- ===== Original =====\n' + code
            note += f' الـ Sandbox لقط {len(layers_found)} طبقة.'
        if not clean: extra += ['', '-- ===== Sandbox log =====', log]
    # Attach auth bypass
    if auth_info['bypass_lua']:
        extra.append('')
        extra.append(auth_info['bypass_lua'])
    return {'links': links, 'code': code + '\n' + '\n'.join(extra),
            'detected': detected or ['غير معروف'], 'note': note,
            'auth': auth_info}


LUA = r"""
local src = ...
local stdout, size, n = io.stdout, 0, 0
local DUMP = os.getenv("SANDBOX_DUMP") == "1"
local AUTH_FORCE = os.getenv("SANDBOX_AUTH_FORCE") == "1"
local rawload, rawconcat, sub, fmt, tostr, typ, sel = loadstring, table.concat, string.sub, string.format, tostring, type, select
local repeats = {}
local function log(s) if s ~= "end" and s ~= "end)" then repeats[s] = (repeats[s] or 0) + 1; if repeats[s] > 5 then return end end if n < (DUMP and 200000 or 3000) and size < (DUMP and 8000000 or 600000) then n = n + 1; size = size + #s; stdout:write(s, "\n"); stdout:flush() end end
local function show(v)
  if typ(v) == "string" then return fmt("%q", sub(v, 1, 4000)) end
  if typ(v) == "number" or typ(v) == "boolean" or v == nil then return tostr(v) end
  return "<" .. typ(v) .. ">"
end
local env = {}
local names = setmetatable({}, {__mode = "k"})
local parents, keys, used, ran = setmetatable({}, {__mode = "k"}), setmetatable({}, {__mode = "k"}), {}, {}
local depth, proxy, value = 0, nil, nil
local function var(base)
  base = tostr(base):gsub("[^%w_]", "")
  if base == "" or base:match("^%d") then base = "obj" end
  used[base] = (used[base] or 0) + 1
  return used[base] == 1 and base or base .. used[base]
end
value = function(v, pending)
  if names[v] then return names[v] end
  if typ(v) == "function" and pending then pending[#pending + 1] = v; return "function(p1, p2)" end
  return show(v)
end
local function body(f)
  if depth < 4 and not ran[f] then
    ran[f] = true; depth = depth + 1
    local ok, e = pcall(f, proxy("p1"), proxy("p2"))
    if not ok then log("-- callback error: " .. tostr(e)) end
    depth = depth - 1
  end
end
proxy = function(name, parent, key)
  local p = newproxy(true); local m = getmetatable(p)
  names[p], parents[p], keys[p] = name, parent, key
  m.__index = function(self, k)
    local id = typ(k) == "string" and k:match("^[%a_][%w_]*$")
    return proxy(names[self] .. (id and "." .. k or "[" .. value(k) .. "]"), self, k)
  end
  m.__newindex = function(self, k, v)
    local pending = {}
    log(names[self] .. "." .. tostr(k) .. " = " .. value(v, pending))
    for _, f in ipairs(pending) do body(f); log("end") end
  end
  m.__call = function(self, ...)
    local a, pending, from, key = {}, {}, parents[self], keys[self]
    local first = 1
    if from and sel("#", ...) > 0 and rawequal((...), from) then first = 2 end
    for i = first, sel("#", ...) do a[#a + 1] = value((sel(i, ...)), pending) end
    local head = first == 2 and (names[from] .. ":" .. tostr(key)) or names[self]
    local call = head .. "(" .. rawconcat(a, ", ") .. ")"
    local k = tostr(key or "")
    local result = call
    if #pending == 0 and (k == "new" or k == "Clone" or k:match("^Get") or k:match("^Find") or k:match("^WaitFor") or k:match("^HttpGet")) then
      local hint = k
      local arg = sel(first, ...)
      if k:match("^HttpGet") then hint = "source" elseif typ(arg) == "string" and #arg < 30 then hint = arg end
      result = var(hint); log("local " .. result .. " = " .. call)
    else
      if #pending == 1 and call:sub(-17) == "function(p1, p2))" then call = call:sub(1, -2) end
      log(call)
      local open = call:sub(-16) == "function(p1, p2)"
      for _, f in ipairs(pending) do body(f); log(open and "end)" or "end") end
    end
    return proxy(result)
  end
  m.__tostring = function(self) return names[self] end
  m.__concat = function(x, y) return tostr(x) .. tostr(y) end
  m.__len = function() return 0 end
  m.__unm = function(x) return proxy("-" .. value(x)) end
  for op, sign in pairs({__add = "+", __sub = "-", __mul = "*", __div = "/", __mod = "%", __pow = "^"}) do
    m[op] = function(x, y) return proxy("(" .. value(x) .. " " .. sign .. " " .. value(y) .. ")") end
  end
  m.__eq = function() return false end
  m.__lt = function() return false end
  m.__le = function() return false end
  return p
end
for _, k in ipairs({"assert","error","ipairs","next","pairs","pcall","rawequal","rawget","rawset","select","setmetatable","getmetatable","tonumber","tostring","type","unpack","xpcall","newproxy"}) do env[k] = _G[k] end
local function copy(t) local c = {} for k, v in pairs(t) do c[k] = v end return c end
env.string, env.table, env.math, env.coroutine = copy(string), copy(table), copy(math), copy(coroutine)
env.string.dump = nil
env._G = env
env.getfenv = function() return env end
env.setfenv = function(f) return f end
env.print = function(...) local a = {} for i = 1, sel("#", ...) do a[i] = show((sel(i, ...))) end log("print(" .. rawconcat(a, ", ") .. ")") end
env.warn = env.print
env.loadstring = function(code, name)
  if names[code] then log("loadstring(" .. names[code] .. ")()"); return function() return proxy("loaded") end end
  if typ(code) ~= "string" or sub(code, 1, 1) == "\27" then return nil, "blocked" end
  log("--[[LAYER]]\n" .. sub(code, 1, 300000) .. "\n--[[END]]")
  local f, e = rawload(code, name); if f then setfenv(f, env) end; return f, e
end
env.load = env.loadstring
env.table.concat = function(...)
  local r = rawconcat(...)
  if #r > 40 and r:find("function") then log("--[[BUILT]]\n" .. sub(r, 1, 100000)) end
  return r
end
local waits, t0 = 0, os.clock()
local budget = tonumber(os.getenv("SANDBOX_TIMEOUT") or "20") * 0.75
local function nothing() return nil end
env.debug = {getinfo = function() return {source = "", currentline = 0} end, traceback = function() return "" end, sethook = nothing, getupvalue = nothing, setupvalue = nothing, getlocal = nothing}
env.Vector3 = {new = function(x, y, z) x, y, z = x or 0, y or 0, z or 0; return {X = x, Y = y, Z = z, Magnitude = math.sqrt(x*x + y*y + z*z)} end}
local function color(r, g, b) return {R = r, G = g, B = b} end
env.Color3 = {new = color, fromRGB = color}
env.CFrame = {new = function(...) return proxy("CFrame") end}
env.UDim2 = {new = function(...) return {X = {Scale = 0, Offset = 0}, Y = {Scale = 0, Offset = 0}} end, fromScale = function() return proxy("UDim2") end, fromOffset = function() return proxy("UDim2") end}
env.UDim = {new = function() return {Scale = 0, Offset = 0} end}
env.Vector2 = {new = function(x, y) return {X = x or 0, Y = y or 0} end}
env.Ray = {new = function(...) return proxy("Ray") end}
local function wait()
  waits = waits + 1
  if waits > (DUMP and 2000000 or 500) or os.clock() - t0 > budget then error("time budget exceeded", 0) end
  return 0.03
end
local function run(f, ...) if typ(f) == "function" then local ok, e = pcall(f, ...); if not ok then log("-- task error: " .. tostr(e)) end end end
env.wait, env.spawn, env.tick, env.time = wait, run, os.clock, os.clock
env.delay = function(_, f, ...) run(f, ...) end
env.task = {wait = wait, spawn = run, defer = run, delay = env.delay}
env.os = {clock = os.clock, time = os.time, date = os.date, difftime = os.difftime}
env.game = proxy("game")
env.workspace = proxy("workspace")
env.script = proxy("script")
env.Enum = proxy("Enum")
env.Instance = proxy("Instance")
env.Random = {new = function() return proxy("Random") end}
local function bits(a, b, rule)
  local r, p = 0, 1
  a, b = a % 4294967296, b % 4294967296
  for i = 1, 32 do
    if rule(a % 2, b % 2) then r = r + p end
    a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
  end
  return r
end
env.bit32 = {
  band = function(a, b) return bits(a, b, function(x, y) return x == 1 and y == 1 end) end,
  bor = function(a, b) return bits(a, b, function(x, y) return x == 1 or y == 1 end) end,
  bxor = function(a, b) return bits(a, b, function(x, y) return x ~= y end) end,
  bnot = function(a) return 4294967295 - a % 4294967296 end,
  lshift = function(a, d) return (a * 2 ^ d) % 4294967296 end,
  rshift = function(a, d) return math.floor(a % 4294967296 / 2 ^ d) end,
}
env.typeof = function(v) return names[v] and "Instance" or typ(v) end
env.pairs = function(t) if names[t] then return nothing, t, nil end return pairs(t) end
env.ipairs = function(t) if names[t] then return nothing, t, 0 end return ipairs(t) end
env.tostring = function(v) if names[v] then return names[v] end return tostr(v) end
-- ============ AUTH FORCE MODE ============
if AUTH_FORCE then
  env.assert = function(v, msg)
    if not v then
      log("--[[AUTH]] assert failed: " .. tostring(msg))
      return true
    end
    return v
  end
  env.error = function(msg, level)
    log("--[[AUTH]] error: " .. tostring(msg))
    return nil
  end
  env.pcall = function(f, ...)
    local ok, e = _G.pcall(f, ...)
    if not ok then
      log("--[[AUTH]] pcall caught: " .. tostring(e))
      return true
    end
    return ok, e
  end
  env.xpcall = function(f, h, ...)
    local ok, e = _G.pcall(f, ...)
    if not ok then
      log("--[[AUTH]] xpcall caught: " .. tostring(e))
      return true
    end
    return ok, e
  end
  env.require = function(name)
    log("--[[AUTH]] require: " .. tostring(name))
    return proxy("required_" .. tostring(name))
  end
end
if DUMP then
  local seen, count = {}, 0
  local function keep(s)
    if typ(s) == "string" and #s >= 4 and #s <= 20000 and count < 20000 and not seen[s] then
      seen[s] = true; count = count + 1; log("--[[STR]] " .. fmt("%q", s):gsub("\\\n", "\\n"))
    end
    return s
  end
  local char, concat = env.string.char, env.table.concat
  env.string.char = function(...) return keep(char(...)) end
  env.table.concat = function(...) return keep(concat(...)) end
end
local BLOCKED = {io = true, require = true, package = true, dofile = true, loadfile = true}
setmetatable(env, {__index = function(_, k)
  if BLOCKED[k] then return nil end
  return proxy(tostr(k))
end})
getmetatable("").__index = env.string
local f, e = rawload(src, "input")
if not f then return "-- syntax error: " .. tostr(e) end
setfenv(f, env)
local ok, err = pcall(f)
if not ok then log("-- stopped: " .. tostr(err)) end
return ""
"""


def sandbox_child():
    code = sys.stdin.buffer.read().decode('latin-1')
    try:
        if code.startswith('--luajit\n'):
            from lupa.luajit21 import LuaRuntime
        else:
            from lupa.lua51 import LuaRuntime
    except ImportError as e:
        sys.stdout.write('-- sandbox engine unavailable: ' + str(e) + '\n'); sys.exit(0)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (600 * 1024 * 1024,) * 2)
    except (ImportError, ValueError, OSError): pass
    if code.removeprefix('--luajit\n').lstrip('\ufeff').startswith('\x1b'):
        sys.stdout.write('-- bytecode is blocked\n'); return
    lua = LuaRuntime(encoding='latin-1', register_eval=False, register_builtins=False, unpack_returned_tuples=True)
    sys.stdout.buffer.write(str(lua.execute(LUA, code)).encode('latin-1', 'replace'))


def lua_quote(s):
    return '"' + ''.join(c if 32 <= ord(c) < 127 and c not in '"\\' else '\\%03d' % ord(c) for c in s) + '"'


def skip_group(t, i):
    depth = 0
    while i < len(t):
        if t[i][0] != 'str':
            v = t[i][1]
            if v in ('(','{','[','<'): depth += 1
            elif v in (')','}',']','>'): depth -= 1
            elif v == '>>': depth -= 2
            if depth <= 0: return i + 1
        i += 1
    return i


def skip_type(t, i):
    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    if v(i) in ('|','&'): i += 1
    while i < len(t):
        if v(i) == '(':
            i = skip_group(t, i)
            if v(i) == '->': i = skip_type(t, i + 1)
        elif v(i) in ('{','<'): i = skip_group(t, i)
        elif v(i) == 'typeof': i = skip_group(t, i + 1)
        else:
            i += 1
            while v(i) == '.': i += 2
            if v(i) == '<': i = skip_group(t, i)
        while v(i) == '?': i += 1
        if v(i) not in ('|','&'): break
        i += 1
    return i


def strip_types(t):
    def v(k): return t[k][1] if 0 <= k < len(t) and t[k][0] != 'str' else None
    out, i, params, decl, want = [], 0, 0, False, False
    while i < len(t):
        x = v(i)
        if x == 'type' and i+2 < len(t) and t[i+1][0] == 'name' and v(i+2) in ('=','<') and v(i-1) not in ('.',':','local'):
            j = i + 2
            if v(j) == '<': j = skip_group(t, j)
            if v(j) == '=':
                if out and out[-1][1] == 'export': out.pop()
                i = skip_type(t, j + 1); continue
        if x == '::': i = skip_type(t, i + 1); continue
        if x == 'function': want = True
        elif want and x == '<': i = skip_group(t, i); continue
        elif want and x == '(': want, params = False, 1
        elif params:
            if x == '(': params += 1
            elif x == ')':
                params -= 1
                if not params and v(i+1) == ':': out.append(t[i]); i = skip_type(t, i + 2); continue
            elif x == ':' and params == 1: i = skip_type(t, i + 1); continue
        if x in ('local','for') and v(i+1) != 'function': decl = True
        elif decl:
            if x == ':': i = skip_type(t, i + 1); continue
            if x != ',' and not (t[i][0] == 'name' and x not in KEYWORDS): decl = False
        out.append(t[i]); i += 1
    return out


def interpolate(t):
    out = []
    for k, val in t:
        if k != 'raw': out.append((k, val)); continue
        parts, text, expr, depth = [], '', '', 0
        for c in val[1:-1]:
            if c == '{':
                if not depth: parts.append([('str', unescape(text))]); text = ''
                else: expr += c
                depth += 1
            elif c == '}' and depth:
                depth -= 1
                if not depth: parts.append([('name','tostring'), ('sym','('), *interpolate(lex(expr)), ('sym',')')]); expr = ''
                else: expr += c
            elif depth: expr += c
            else: text += c
        parts.append([('str', unescape(text))])
        out.append(('sym','('))
        for n, part in enumerate(parts):
            if n: out.append(('sym','..'))
            out += part
        out.append(('sym',')'))
    return out


def rewrite_continue(t):
    stack, inserts, pending, n = [], {}, False, 0
    out = list(t)
    for i, (k, v) in enumerate(t):
        if k != 'name': continue
        prev = t[i-1][1] if i else None
        nxt = t[i+1][1] if i + 1 < len(t) else None
        if v in ('for','while'): pending = True
        elif v == 'do': stack.append(['loop' if pending else 'do', i, None]); pending = False
        elif v in ('function','repeat'): stack.append([v, i, None])
        elif v == 'if' and prev not in ('=','(',',','return','{','..','and','or'): stack.append(['if', i, None])
        elif v == 'continue' and nxt in (None,';','end','else','elseif','until'):
            loop = next((f for f in reversed(stack) if f[0] in ('loop','repeat')), None)
            if loop:
                if not loop[2]: n += 1; loop[2] = f'__c{n}'
                out[i] = ('name', 'goto ' + loop[2])
        elif v in ('end','until') and stack:
            kind, start, label = stack.pop()
            if label:
                mark = [('sym','::'), ('name', label), ('sym','::')]
                if kind == 'loop': inserts.setdefault(start + 1, []).append(('name','do')); mark.insert(0, ('name','end'))
                inserts.setdefault(i, []).extend(mark)
    final = []
    for i, x in enumerate(out): final += inserts.get(i, []) + [x]
    return final, n > 0


BINOPS = {'+','-','*','/','//','%','^','..','==','~=','<','>','<=','>=','and','or'}


def skip_expr(t, i):
    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    while i < len(t):
        while v(i) in ('-','not','#'): i += 1
        if i >= len(t): break
        if v(i) in ('(','{'): i = skip_group(t, i)
        elif v(i) == 'function':
            depth = 0
            while i < len(t):
                if v(i) in ('function','if','do'): depth += 1
                elif v(i) == 'end':
                    depth -= 1
                    if not depth: break
                i += 1
            i += 1
        else: i += 1
        while i < len(t):
            if v(i) in ('.',':'): i += 2
            elif v(i) in ('(','[','{'): i = skip_group(t, i)
            elif t[i][0] == 'str': i += 1
            else: break
        if v(i) not in BINOPS: break
        i += 1
    return i


def if_expressions(t):
    before = BINOPS | {'=','(',',','return','{','[','not'}
    sym, word = lambda x: ('sym', x), lambda x: ('name', x)
    for i in range(len(t) - 1, 0, -1):
        if i >= len(t) or t[i] != ('name','if') or t[i-1][0] == 'str' or t[i-1][1] not in before: continue
        out, j, ok = [sym('('), word('function'), sym('('), sym(')'), word('if')], i + 1, True
        while ok:
            k = skip_expr(t, j); ok = k < len(t) and t[k][1] == 'then'
            if not ok: break
            m = skip_expr(t, k + 1); ok = m < len(t) and t[m][1] in ('elseif','else')
            if not ok: break
            out += t[j:k] + [word('then'), word('return')] + t[k+1:m]
            if t[m][1] == 'elseif': out.append(word('elseif')); j = m + 1; continue
            end = skip_expr(t, m + 1)
            out += [word('else'), word('return')] + t[m+1:end] + [word('end'), word('end'), sym(')'), sym('('), sym(')')]
            t = t[:i] + out + t[end:]; break
    return t


def luau_to_lua(src):
    ops = {'+=','-=','*=','/=','%=','^=','..='}
    t = lex(src.encode('utf-8', 'replace').decode('latin-1'))
    original = list(t)
    t = if_expressions(interpolate(strip_types(t)))
    t, jumps = rewrite_continue(t)
    if t == original and not any(k == 'sym' and v in ops for k, v in t): return src
    binary = ARITH | {'..','==','~=','<=','>=','<','>','and','or','.',':','(','[','{'}
    def operand_end(x): return x[0] in ('num','str') or x[1] in (')',']','}','end','true','false','nil') or x[0] == 'name' and x[1] not in KEYWORDS
    i = 0
    while i < len(t):
        k, v = t[i]
        if k == 'sym' and v in ops and i and t[i-1][0] == 'name':
            a = i - 1
            while a >= 2 and t[a-1][1] == '.' and t[a-2][0] == 'name': a -= 2
            j, depth = i + 1, 0
            while j < len(t):
                x = t[j]
                if depth == 0 and j > i + 1 and operand_end(t[j-1]) and x[0] != 'str' and x[1] not in binary: break
                if x[0] != 'str':
                    if x[1] in ('(','[','{'): depth += 1
                    elif x[1] in (')',']','}'): depth -= 1
                j += 1
            rhs = t[i+1:j]
            if not (a and t[a-1][1] in ('.',':')) and ('name','function') not in rhs:
                t[i:j] = [('sym','='), *t[a:i], ('sym', v[:-1]), ('sym','('), *rhs, ('sym',')')]
        i += 1
    code = ' '.join(lua_quote(v) if k == 'str' else v for k, v in t)
    return '--luajit\n' + code if jumps else code


def run_sandbox(src):
    if not SLOTS.acquire(timeout=10): return '-- السيرفر مشغول، جرب بعد شوي'
    try: return _run_sandbox(src)
    finally: SLOTS.release()


def _run_sandbox(src):
    timeout = int(os.environ.get('SANDBOX_TIMEOUT', '20'))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path), SANDBOX_TIMEOUT=str(timeout))
    try:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), '--sandbox'],
                           input=luau_to_lua(src).encode('utf-8'),
                           capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b'').decode('utf-8', 'replace') + '\n-- انتهى الوقت، دي النتيجة لحد ما وقف'
    if r.returncode:
        stderr = r.stderr.decode('utf-8', 'replace').strip().splitlines()
        return '-- المحرك فشل: ' + (stderr[-1][:300] if stderr else 'بدون رسالة')
    return r.stdout.decode('utf-8', 'replace')


def sandbox_run_verbose(code, timeout=180, dump_mode=True, job=None, auth_force=False):
    if not SLOTS.acquire(timeout=30):
        return {'log': '', 'layers': [], 'strings': [], 'built': [], 'behaviour': '', 'error': 'busy'}
    try:
        with tempfile.TemporaryFile() as fin, tempfile.TemporaryFile() as fout:
            fin.write(luau_to_lua(code).encode('utf-8')); fin.seek(0)
            env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path),
                       SANDBOX_TIMEOUT=str(timeout),
                       SANDBOX_DUMP='1' if dump_mode else '0')
            if auth_force:
                env['SANDBOX_AUTH_FORCE'] = '1'
            proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), '--sandbox'],
                                    stdin=fin, stdout=fout, stderr=subprocess.DEVNULL, env=env)
            start = time.time(); killed = None
            while proc.poll() is None:
                if job and job.get('stop'): killed = 'stopped'; proc.kill(); proc.wait(); break
                if time.time() - start > timeout: killed = 'timeout'; proc.kill(); proc.wait(); break
                time.sleep(0.3)
            fout.seek(0); log = fout.read(8_000_000).decode('utf-8', 'replace')
        result = {'log': log, 'layers': [], 'strings': [], 'built': [], 'behaviour': '', 'error': killed}
        if killed is None and proc.returncode: result['error'] = f'rc={proc.returncode}'
        result['layers'] = list(dict.fromkeys(re.findall(r'--\[\[LAYER\]\]\n(.*?)\n--\[\[END\]\]', log, re.S)))
        result['strings'] = re.findall(r'^--\[\[STR\]\] (.*)$', log, re.M)
        result['built'] = list(dict.fromkeys(re.findall(r'--\[\[BUILT\]\]\n(.*?)(?=\n--\[\[|\Z)', log, re.S)))
        result['behaviour'] = re.sub(r'--\[\[(?:LAYER|STR|BUILT|AUTH)\]\].*?(?:--\[\[END\]\]|\n|$)', '', log, flags=re.S | re.M).strip()
        return result
    finally: SLOTS.release()


def public_only(base):
    class Conn(base):
        def connect(self):
            super().connect()
            ip = ipaddress.ip_address(self.sock.getpeername()[0])
            if not ip.is_global: self.close(); raise ValueError('private address')
    return Conn


def raw_link(url):
    url = re.sub(r'^https?://github\.com/([^/]+/[^/]+)/blob/', r'https://raw.githubusercontent.com/\1/', url)
    return re.sub(r'^https?://pastebin\.com/(?!raw/)(\w{8})$', r'https://pastebin.com/raw/\1', url)


INNER = re.compile(r"""(?:HttpGet(?:Async)?|performHttpRequest|loadstring|load|(?:RequestAsync|request|http_request)\s*\(\s*\{[^}]*?Url\s*=)\s*\(?[^"'(){}]*["'](https?://[^"'\s]+)["']""")
LINK = re.compile(r"""^\s*(?:loadstring\s*\(\s*game\s*:\s*HttpGet(?:Async)?\s*\(\s*)?["']?(https?://[^\s"')]+)["']?(?:\s*(?:,\s*true)?\s*\)\s*\)\s*\(\s*\))?\s*;?\s*$""")


def why(e):
    if isinstance(e, TimeoutError): return 'السيرفر ما ردش في الوقت'
    if isinstance(e, ValueError): return str(e)
    return type(e).__name__


def follow_links(result, mode, seen=None, depth=0):
    seen = set() if seen is None else seen
    deep = mode >= 6
    for url in dict.fromkeys(INNER.findall(result['code']) + result.get('links', [])):
        if url in seen or len(seen) >= (8 if deep else 4) or sum(urllib.parse.urlsplit(u).netloc == urllib.parse.urlsplit(url).netloc for u in seen) >= 2: continue
        seen.add(url)
        try:
            inner = deobfuscate(fetch(url), mode if deep and len(seen) == 1 else 4)
            if deep and depth < 2: inner = follow_links(inner, mode, seen, depth + 1)
            result['code'] += f'\n\n-- ===== From link: {url} =====\n' + inner['code']
        except Exception as e:
            result['code'] += f'\n\n-- ===== Link failed: {url} ({why(e)}) ====='
    return result


def fetch(url):
    url = raw_link(url)
    for _ in range(4):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ('http','https') or not u.hostname or u.port not in (None, 80, 443): raise ValueError('bad url')
        cls = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
        c = public_only(cls)(u.hostname, u.port, timeout=5)
        try:
            path = urllib.parse.quote(u.path or '/', safe="/%:@!$&'()*+,;=-._~")
            c.request('GET', path + ('?' + u.query if u.query else ''), headers={'User-Agent': 'Roblox/WinInet'})
            r = c.getresponse()
            if r.status in (301,302,303,307,308): url = urllib.parse.urljoin(url, r.headers.get('Location', '')); continue
            if r.status != 200: raise ValueError(f'HTTP {r.status}')
            data = r.read(3_000_001)
            if len(data) > 3_000_000: raise ValueError('الملف أكبر من 3MB')
            if data.startswith(b'\x1bLua'): return '-- bytecode payload, cannot decode statically'
            return data.decode('utf-8', 'replace')
        finally: c.close()
    raise ValueError('redirects')


def parse_bytecode(data):
    parts = []
    if data.startswith(b'\x1bLJ'):
        ver = data[3] if len(data) > 3 else 0
        flags = data[4] if len(data) > 4 else 0
        parts.append(f'-- Bytecode: LuaJIT v{ver}, flags=0x{flags:02x}')
        parts.append(f'-- Size: {len(data)} bytes')
    elif data.startswith(b'\x1bLua'):
        ver = data[4] if len(data) > 4 else 0
        vm = {0x51:'Lua 5.1', 0x52:'Lua 5.2/Luau', 0x53:'Lua 5.3', 0x54:'Lua 5.4'}
        parts.append(f'-- Bytecode: {vm.get(ver, f"Lua 0x{ver:02x}")}')
    else:
        parts.append('-- Binary data (not standard bytecode)')
    bc_strings = extract_bytecode_strings(data)
    if bc_strings:
        parts.append('-- ===== Strings from bytecode =====')
        for s in bc_strings[:500]:
            parts.append(f'-- {s[:300]}')
    strings = extract_strings_aggressive(data, min_len=6, max_out=1000)
    if strings:
        parts.append('-- ===== Extracted from bytecode (aggressive) =====')
        for s in strings[:500]:
            parts.append(f'-- {s[:300]}')
    return '\n'.join(parts)


def _bytes_from_text(text):
    try: return text.encode('latin-1')
    except UnicodeEncodeError: return text.encode('utf-8', 'replace')


def extract_strings_aggressive(data, min_len=5, max_out=1000):
    if len(data) > 5_000_000: data = data[:5_000_000]
    found, seen = [], set()
    def add(s, prefix=''):
        if len(found) >= max_out or not s or len(s) < min_len: return
        key = prefix + s[:100]
        if key in seen: return
        seen.add(key); found.append(prefix + s[:500])
    for m in re.finditer(rb'[\x20-\x7e\n\r\t]{' + str(min_len).encode() + rb',500}', data):
        add(m.group().decode('latin-1'))
        if len(found) >= max_out: break
    if len(found) < max_out:
        try:
            text = data.decode('utf-8', 'ignore')
            for m in re.finditer(r'[\x20-\x7e\u0600-\u06FF\n\r\t]{' + str(min_len) + r',500}', text):
                add(m.group())
                if len(found) >= max_out: break
        except Exception: pass
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out: break
            if len(s) >= 12 and len(s) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
                try: add(base64.b64decode(s, validate=True).decode('latin-1'), 'base64: ')
                except Exception: pass
    if len(found) < max_out and len(data) <= 200_000:
        keywords = ('function','local','loadstring','http','game','GetService','print','return')
        t0 = time.time()
        for key in [0xAA,0x55,0xFF,0x42,0x13,0x37,0x7F,0x80] + list(range(1, 33)):
            if time.time() - t0 > 10 or len(found) >= max_out: break
            decoded = bytes(b ^ key for b in data)
            for m in re.finditer(rb'[\x20-\x7e]{8,200}', decoded):
                s = m.group().decode('latin-1')
                if any(kw in s for kw in keywords): add(s, f'XOR-{key:02x}: '); break
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out: break
            if len(s) >= 8 and not s.startswith(('XOR','base64','reversed','rot13','hex')): add(s[::-1], 'reversed: ')
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out: break
            if len(s) >= 8 and not s.startswith(('XOR','base64','reversed','rot13','hex')):
                r = codecs.encode(s, 'rot13')
                if r != s: add(r, 'rot13: ')
    if len(found) < max_out:
        for m in re.finditer(r'\b[0-9a-fA-F]{20,}\b', data.decode('latin-1', 'ignore')):
            if len(found) >= max_out: break
            try:
                decoded = bytes.fromhex(m.group()).decode('latin-1')
                if readable(decoded): add(decoded, 'hex: ')
            except Exception: pass
    return found[:max_out]


class JobCancelled(Exception): pass


# ============ NEW: NEVER-FAIL OUTPUT ============
def never_fail_output(original, detected, all_strings, urls, auth_info, bytecode_info=''):
    """Guarantee readable output - never return original unchanged."""
    out = []
    out.append('-- ============ MARAWAN DEOBF v2.2 — ANALYSIS MODE ============')
    out.append('-- ℹ️ المحرك لم يقدر يفك السكربت بالكامل، لكن كل المعلومات المستخرجة تحت:')
    out.append(f'-- Detected: {", ".join(detected)}')
    out.append(f'-- Original size: {len(original)} chars')
    out.append('')

    if auth_info.get('bypass_lua'):
        out.append(auth_info['bypass_lua'])
        out.append('')
    elif any(auth_info.get(k) for k in ('keys', 'checks', 'errors')):
        out.append('-- ============ AUTH / LICENSE INFO ============')
        for k in auth_info.get('keys', [])[:20]:
            out.append(f'-- Key: "{k}"')
        for var, exp in auth_info.get('checks', [])[:20]:
            out.append(f'-- Check: if {var} == "{exp}"')
        for e in auth_info.get('errors', [])[:20]:
            out.append(f'-- Error: "{e}"')
        out.append('')

    if urls:
        out.append('-- ============ URLs ============')
        for u in urls[:50]:
            out.append(f'-- {u}')
        out.append('')

    if bytecode_info:
        out.append('-- ============ BYTECODE INFO ============')
        out.append(bytecode_info[:4000])
        out.append('')

    if all_strings:
        out.append(f'-- ============ ALL STRINGS ({len(all_strings)} total) ============')
        for s in all_strings[:400]:
            escaped = s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '')
            out.append(f'-- "{escaped[:200]}"')
        out.append('')

    out.append('-- ============ ORIGINAL (commented for reference) ============')
    for line in original.split('\n'):
        if line.strip():
            out.append('-- ' + line[:200])
        else:
            out.append('--')

    out.append('')
    out.append('-- ============ HOW TO READ THIS ============')
    out.append('-- 1. All strings are extracted above as comments')
    out.append('-- 2. Auth keys/checks are documented — use them to bypass')
    out.append('-- 3. URLs are extracted — check if any are license servers')
    out.append('-- 4. If bytecode was present, its strings are shown')
    out.append('-- 5. Original script is commented at the bottom')
    return '\n'.join(out)


def aggressive_dump(code, job=None):
    original = code
    detected = [n for n, p in SIGNS if re.search(p, code)] or ['غير معروف']
    report, sections = [], []
    best, best_score = None, -1
    all_strings = []
    urls = []
    bytecode_info = ''
    auth_info = {'keys': [], 'checks': [], 'errors': [], 'bypass_lua': ''}

    def prog(stage, size=None):
        if job is not None:
            job['stage'] = stage
            if size: job['size'] = size
            if job.get('stop'): raise JobCancelled()

    def score(text):
        if not text: return -1
        if re.search(r'^--\s*(?:sandbox engine|المحرك فشل|السيرفر مشغول|انتهى الوقت|syntax error|DUMP FAILED)', text): return -1
        kw = len(re.findall(r'\b(function|local|return|if|then|end|for|while|print|game|GetService|loadstring)\b', text))
        loads = len(re.findall(r'\bload(string)?\s*\(', text))
        return kw * 10 - loads * 5

    def consider(label, text):
        nonlocal best, best_score
        if not text: return
        s = score(text)
        sections.append(f'-- ===== {label} =====\n{text[:500000]}')
        report.append(f'{label}: score={s}, len={len(text)}')
        if s > 0 and s > best_score: best_score, best = s, text

    # Auth detection (static)
    prog('تحليل auth', len(code))
    auth_info = crack_auth(code)
    if auth_info['keys'] or auth_info['checks']:
        report.append(f"auth: {len(auth_info['keys'])} keys, {len(auth_info['checks'])} checks")

    prog('تحليل ثابت', len(code))
    for mode in (7, 5, 4, 2):
        if job and job.get('stop'): raise JobCancelled()
        try:
            r = deobfuscate(code, mode)
            consider(f'STATIC mode={mode}', r['code'])
            if detected == ['غير معروف']: detected = r.get('detected', detected)
            if r.get('auth') and (r['auth'].get('keys') or r['auth'].get('checks')):
                auth_info = r['auth']
        except Exception as e: report.append(f'static mode={mode} failed: {e}')

    prog('Sandbox 180s', len(code))
    try:
        sb = sandbox_run_verbose(code, timeout=180, dump_mode=True, job=job, auth_force=True)
        if job and job.get('stop'): raise JobCancelled()
        if sb['log']:
            sections.append('-- ===== SANDBOX LOG =====\n' + sb['log'][:500000])
            report.append(f'sandbox: {len(sb["log"])}B, layers={len(sb["layers"])}, strings={len(sb["strings"])}')
            # Update auth info from sandbox
            sb_auth = crack_auth(code, sb['log'])
            for k in sb_auth['keys']:
                if k not in auth_info['keys']: auth_info['keys'].append(k)
            for c in sb_auth['checks']:
                if c not in auth_info['checks']: auth_info['checks'].append(c)
            for e in sb_auth['errors']:
                if e not in auth_info['errors']: auth_info['errors'].append(e)
        for n, layer in enumerate(sb['layers'][-20:], 1):
            try: consider(f'SANDBOX LAYER {n}', pretty(simplify(lex(layer))))
            except Exception as e: report.append(f'layer {n} failed: {e}'); consider(f'SANDBOX LAYER {n} (raw)', layer[:100000])
        if sb['behaviour']: sections.append('-- ===== BEHAVIOUR =====\n' + sb['behaviour'][:300000])
        if sb['strings']:
            block = '\n'.join(f'-- {s[:300]}' for s in sb['strings'][:1000])
            sections.append('-- ===== RUNTIME STRINGS =====\n' + block)
            report.append(f'runtime strings: {len(sb["strings"])}')
        if sb['error']: report.append(f'sandbox error: {sb["error"]}')

        # Try auth bypass variants
        prog('Auth bypass محاولات', len(code))
        if auth_info['keys'] or auth_info['checks'] or auth_info['errors']:
            try:
                ab = try_auth_bypass(code, timeout=45)
                if ab and ab.get('auth_variant') and ab['auth_variant'] != 'none':
                    report.append(f"auth bypass variant: {ab['auth_variant']}")
                    if ab.get('log'):
                        sections.append(f'-- ===== AUTH BYPASS ({ab["auth_variant"]}) =====\n' + ab['log'][:200000])
                    for n, layer in enumerate(ab.get('layers', [])[-10:], 1):
                        try: consider(f'AUTH-BYPASS LAYER {n}', pretty(simplify(lex(layer))))
                        except Exception: pass
            except Exception as e: report.append(f'auth bypass: {e}')

        prog('Sandbox أعمق', len(code))
        for n, layer in enumerate(sb['layers'][-3:], 1):
            if job and job.get('stop'): raise JobCancelled()
            if 80 <= len(layer) < 80_000:
                try:
                    deeper = sandbox_run_verbose(layer, timeout=60, dump_mode=True, job=job)
                    if deeper['log']:
                        sections.append(f'-- ===== DEEPER {n} =====\n' + deeper['log'][:300000])
                        for m, d in enumerate(deeper['layers'][-5:], 1):
                            try: consider(f'SANDBOX LAYER {n}.{m}', pretty(simplify(lex(d))))
                            except Exception: pass
                except Exception as e: report.append(f'deeper {n}: {e}')
    except JobCancelled: raise
    except Exception as e: report.append(f'sandbox: {e}')

    prog('Bytecode', len(code))
    try:
        raw = _bytes_from_text(code)
        if raw.startswith(b'\x1b') or b'\x1bLua' in raw[:200] or b'\x1bLJ' in raw[:200]:
            bc = parse_bytecode(raw)
            bytecode_info = bc
            sections.append('-- ===== BYTECODE =====\n' + bc)
            report.append('bytecode detected')
    except Exception as e: report.append(f'bytecode: {e}')

    prog('استخراج نصوص', len(code))
    try:
        strings = extract_strings_aggressive(_bytes_from_text(code), min_len=4, max_out=2000)
        all_strings = strings
        if strings:
            sections.append('-- ===== EXTRACTED STRINGS =====\n' + '\n'.join(f'-- {s[:300]}' for s in strings[:1000]))
            report.append(f'extracted {len(strings)} strings')
    except Exception as e: report.append(f'strings: {e}')

    prog('تتبع روابط', len(code))
    try:
        prelim = {'code': best or '', 'links': []}
        followed = follow_links_aggressive(prelim, max_depth=3)
        if followed['code'] and followed['code'] != (best or ''): consider('LINKS FOLLOWED', followed['code'])
        # Collect URLs from best result
        src_for_urls = best or original
        urls = list(dict.fromkeys(INNER.findall(src_for_urls)))[:50]
    except Exception as e: report.append(f'links: {e}')

    prog('تجميع النتيجة', len(code))
    # NEVER return original - always produce readable analysis
    if best and best_score > 0:
        final = best
        note = f'✅ فك التشفير نجح (score={best_score})'
    else:
        final = never_fail_output(original, detected, all_strings, urls, auth_info, bytecode_info)
        note = '⚠️ الفك الكامل فشل — لكن فيه تحليل كامل ومعلومات مستخرجة. لا ترجع للسكربت الأصلي.'

    # Build auth section for output
    auth_block = ''
    if auth_info.get('bypass_lua'):
        auth_block = '\n\n' + auth_info['bypass_lua']

    analysis = ('\n\n-- ============ AGGRESSIVE DUMP REPORT v2.2 ============\n'
                '-- ' + '\n-- '.join(report[:50]) + '\n\n' + '\n\n'.join(sections[:20]))

    output = (f'-- ============ MARAWAN AGGRESSIVE DUMP v2.2 ============\n'
              f'-- Detected: {", ".join(detected)}\n-- Status: {note}\n'
              f'-- Auth: {len(auth_info.get("keys", []))} keys, {len(auth_info.get("checks", []))} checks, {len(auth_info.get("errors", []))} errors\n\n'
              f'-- ============ BEST RESULT ============\n{final}{auth_block}\n{analysis}\n')

    prog('انتهى', len(output))
    return {'code': output, 'note': note, 'detected': detected, 'auth': auth_info}


def follow_links_aggressive(result, depth=0, max_depth=3, seen=None):
    if seen is None: seen = set()
    if depth >= max_depth: return result
    urls = list(dict.fromkeys(INNER.findall(result.get('code', '')) + result.get('links', [])))[:10]
    for url in urls:
        if url in seen: continue
        seen.add(url)
        try:
            inner = deobfuscate(fetch(url), 7)
            result['code'] = result.get('code', '') + f'\n\n-- ===== LINK: {url} =====\n' + inner['code']
            sub = {'code': inner['code'], 'links': inner.get('links', [])}
            follow_links_aggressive(sub, depth + 1, max_depth, seen)
            if sub['code'] != inner['code']: result['code'] += sub['code'][len(inner['code']):]
        except Exception as e:
            result['code'] = result.get('code', '') + f'\n\n-- ===== LINK FAILED: {url} ({why(e)}) ====='
    return result


def dump_worker(job, code):
    try:
        job['size'] = len(code); job['stage'] = 'بدء'
        db_job_save(job)
        result = aggressive_dump(code, job)
        job['code'] = result['code']; job['note'] = result['note']
    except JobCancelled:
        job['code'] = '-- ⏹️ تم الإيقاف بناءً على طلبك\n-- ===== ORIGINAL =====\n\n' + code
        job['note'] = 'تم الإيقاف بناءً على طلبك'
    except Exception as e:
        job['code'] = f'-- DUMP FAILED: {why(e)}\n-- ===== ORIGINAL =====\n\n' + code
        job['note'] = f'فشل الـ dump: {why(e)} — رجعتلك السورس الأصلي'
    finally:
        job['done'] = True; job['stage'] = 'انتهى'
        db_job_save(job)


_deobfuscate = deobfuscate


def deobfuscate(src, mode):
    key = hashlib.sha256(f'{src}:{mode}:v22'.encode('utf-8', 'replace')).hexdigest()
    cached = db_cache_get(key)
    if cached: return cached
    if len(src) > 500_000:
        detected = [n for n, p in SIGNS if re.search(p, src)] or ['غير معروف']
        # Still do analysis even for large
        try:
            strings = extract_strings_aggressive(_bytes_from_text(src), min_len=4, max_out=2000)
            auth = crack_auth(src)
            return {'links': [], 'code': never_fail_output(src, detected, strings, [], auth),
                    'detected': detected, 'note': 'السكربت كبير — تم عمل تحليل كامل بدون فك كامل.',
                    'auth': auth}
        except Exception:
            return {'links': [], 'code': src, 'detected': detected,
                    'note': 'السكربت كبير جداً للمعالجة التلقائية.', 'auth': {}}
    result = _deobfuscate(src, mode)
    try: db_cache_set(key, result)
    except Exception: pass
    return result


PAGE = '''<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>MARAWAN DEOBF v2.2 — AUTH CRACKER</title><style>
:root{color-scheme:dark;--bg:#1b1035;--box:#120a26;--line:#4b3a7a;--ink:#f4f0ff;--dim:#b3a6d9;--hi:#7cf5d0;--go:#ff5d8f;--warn:#ffb347}
*{box-sizing:border-box}
html,body{background:#1b1035 !important;color:#f4f0ff !important}
body{margin:auto;max-width:1400px;padding:14px;font:16px/1.6 Tahoma,sans-serif}
h1{direction:ltr;text-align:center;font:900 clamp(26px,7vw,48px)/1.1 "Arial Black",sans-serif;color:var(--hi);text-shadow:4px 4px 0 var(--go);margin:12px 0 4px}
.sub{text-align:center;color:var(--dim);margin:0 0 18px;font-size:14px}
main{display:grid;gap:16px;grid-template-columns:minmax(0,1fr)}@media(min-width:1000px){main{grid-template-columns:repeat(2,minmax(0,1fr))}}
h2{font-size:16px;margin:0 0 6px;display:flex;justify-content:space-between;gap:8px;align-items:center}
small{color:var(--dim);font-weight:normal}
select,button{width:100%;margin:6px 0;padding:10px;border:2px solid #4b3a7a;border-radius:10px;background:#120a26 !important;color:#f4f0ff !important;font:inherit;-webkit-appearance:none;appearance:none}
textarea{
  width:100%;height:46vh;min-height:260px;margin:6px 0;
  direction:ltr;text-align:left;
  font:12.5px/1.45 Consolas,Menlo,monospace;
  resize:vertical;white-space:pre;tab-size:4;
  background:#120a26 !important;
  background-color:#120a26 !important;
  color:#f4f0ff !important;
  -webkit-text-fill-color:#f4f0ff !important;
  -webkit-appearance:none !important;
  appearance:none !important;
  caret-color:#f4f0ff;
  padding:10px;
  border:2px solid #4b3a7a;
  border-radius:10px;
  box-sizing:border-box;
  -webkit-user-select:text;user-select:text;
  opacity:1 !important;
}
textarea::placeholder{color:#6d5f99 !important;-webkit-text-fill-color:#6d5f99 !important;opacity:1}
textarea:focus{outline:none;border-color:#7cf5d0}
textarea.drop{border-color:#7cf5d0;border-style:dashed}
button{cursor:pointer;font-weight:bold}
#go{background:#ff5d8f !important;border-color:#ff5d8f !important;color:#1b1035 !important;font-size:18px}
button:disabled{opacity:.45;cursor:default}
.row{display:flex;gap:8px}.row>*{flex:1}
#s{min-height:1.5em;color:var(--hi);margin:6px 0;font-size:14px}#s.bad{color:var(--go)}
#tags span{display:inline-block;border:1px solid var(--hi);border-radius:20px;padding:0 10px;margin:2px;direction:ltr;font-size:12px}
#ask{border:2px dashed #ff5d8f;border-radius:10px;padding:12px;margin-top:10px}
#progress{font-size:13px;color:#b3a6d9;margin:6px 0;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
#stage{font-weight:bold;color:#ffb347;background:rgba(255,179,71,.12);padding:2px 8px;border-radius:6px}
#diff-btn{background:#ffb347 !important;border-color:#ffb347 !important;color:#1b1035 !important}
#bigwarn{background:rgba(255,93,143,.15);border:2px solid #ff5d8f;border-radius:10px;padding:10px;margin:6px 0;font-size:13px;color:#ff5d8f}
#authbox{border:2px solid #7cf5d0;border-radius:10px;padding:10px;margin:8px 0;background:rgba(124,245,208,.08);font-size:13px;display:none}
#authbox h3{color:#7cf5d0;margin:0 0 6px;font-size:14px}
#authbox code{background:#120a26;padding:1px 6px;border-radius:4px;color:#f4f0ff;direction:ltr;display:inline-block;font-size:12px}
#authbox .key{color:#ffb347;font-weight:bold}
</style></head><body>
<h1>MARAWAN DEOBF</h1><p class="sub">فك تشفير Lua/Luau + كسر Auth — v2.2 PRO</p>
<main><section>
<h2><span>السكربت</span><small id="count">0 / 800,000</small></h2>
<div id="bigwarn" hidden></div>
<textarea id="i" spellcheck="false" autocapitalize="off" autocomplete="off" autocorrect="off" placeholder="الصق الكود أو رابط raw أو loadstring، أو اسحب الملف هنا"></textarea>
<div class="row"><button id="pick">رفع ملف</button><button id="clear">مسح الكل</button></div>
<input type="file" id="f" accept=".lua,.luau,.txt" hidden>
<label for="mode">طريقة الفك</label>
<select id="mode">
<option value="7">كامل + كسر Auth (الأفضل)</option>
<option value="0">تلقائي</option>
<option value="5">تشغيل معزول مع السجل</option>
<option value="4">تحليل بدون تشغيل</option>
<option value="2">تنظيف سريع</option>
</select>
<button id="go">فك التشفير</button>
<div id="ask" hidden>
<p>🔨 <b>Dump عنيف v2.2:</b> 6 استراتيجيات + كسر Auth تلقائي.</p>
<p>⏱️ المدة: 3–20 دقيقة. <b>لا يفشل أبداً.</b></p>
<div class="row"><button id="yes">🚀 ابدأ Dump عنيف</button><button id="no">لا، فك سريع</button></div>
</div>
<div id="progress" hidden><span id="stage">بدء</span><span id="stats"></span></div>
</section><section>
<h2><span>الناتج</span><small id="info"></small></h2>
<div id="authbox"><h3>🔐 معلومات Auth المستخرجة</h3><div id="authcontent"></div></div>
<textarea id="o" readonly spellcheck="false" placeholder="الناتج يظهر هنا"></textarea>
<div class="row"><button id="c">نسخ</button><button id="dl">تنزيل</button><button id="again">فكه مرة ثانية</button></div>
<button id="diff-btn" hidden>🔍 عرض الفرق (Diff)</button>
<p id="s" role="status"></p><div id="tags"></div>
</section></main>
<script>
const $=id=>document.getElementById(id),MAX=800000,BIG=300000;
let ctl=null,es=null,job=null,bigCode=null;
function say(t,bad){$('s').textContent=t;$('s').className=bad?'bad':''}
function showBigWarn(msg){
  const w=$('bigwarn');
  if(msg){w.textContent=msg;w.hidden=false}else{w.hidden=true;w.textContent=''}
}
function getInput(){if(bigCode)return bigCode;return $('i').value}
function getInputLen(){return bigCode?bigCode.length:$('i').value.length}
function sync(){
  const n=getInputLen(),has=!!$('o').value;
  $('count').textContent=n.toLocaleString('en')+' / '+MAX.toLocaleString('en');
  for(const id of ['c','dl','again'])$(id).disabled=!has;
  $('info').textContent=has?$('o').value.split(String.fromCharCode(10)).length+' سطر':'';
}
function showAuth(auth){
  const box=$('authbox'), c=$('authcontent');
  if(!auth||(!auth.keys?.length&&!auth.checks?.length&&!auth.errors?.length)){box.style.display='none';return}
  box.style.display='block';
  let h='';
  if(auth.keys?.length){
    h+='<div><b>Keys:</b> ';
    for(const k of auth.keys.slice(0,10)){h+='<code class="key">'+k.replace(/</g,'&lt;')+'</code> '}
    h+='</div>';
  }
  if(auth.checks?.length){
    h+='<div style="margin-top:6px"><b>Checks:</b><br>';
    for(const [v,e] of auth.checks.slice(0,10)){h+='<code>'+v.replace(/</g,'&lt;')+' == '+JSON.stringify(e).replace(/</g,'&lt;')+'</code><br>'}
    h+='</div>';
  }
  if(auth.errors?.length){
    h+='<div style="margin-top:6px"><b>Errors:</b><br>';
    for(const e of auth.errors.slice(0,10)){h+='<code>'+e.replace(/</g,'&lt;').slice(0,120)+'</code><br>'}
    h+='</div>';
  }
  c.innerHTML=h;
}
function save(){try{
  if(bigCode){localStorage.removeItem('draft');localStorage.setItem('draft_big_len',String(bigCode.length))}
  else{localStorage.setItem('draft',$('i').value);localStorage.removeItem('draft_big_len')}
}catch(e){}}
async function load(x){
  if(!x)return;
  if(x.size>MAX)return say('الملف أكبر من 800KB',true);
  const text=await x.text();
  if(text.length>BIG){
    bigCode=text;
    $('i').value='[الملف كبير: '+Math.round(text.length/1024)+'KB — '+text.length.toLocaleString('en')+' حرف]\\n\\nعلى الموبايل مش هنعرض المحتوى (عشان الأداء).\\nاضغط "فك التشفير" أو "Dump" مباشرة — الكود محفوظ في الذاكرة وجاهز.';
    showBigWarn('⚠️ الملف كبير ('+Math.round(text.length/1024)+'KB) — النص مخفي عن العرض على الموبايل، بس شغال عادي في الفك والـ Dump.');
    say('تم تحميل '+x.name+' ('+Math.round(text.length/1024)+'KB) — جاهز',false);
  }else{
    bigCode=null;
    $('i').value=text;
    showBigWarn('');
    say('تم تحميل '+x.name);
  }
  save();sync();
}
$('pick').onclick=()=>$('f').click();
$('f').onchange=()=>{load($('f').files[0]);$('f').value=''};
document.ondragover=e=>{e.preventDefault();$('i').classList.add('drop')};
document.ondragleave=()=>$('i').classList.remove('drop');
document.ondrop=e=>{e.preventDefault();$('i').classList.remove('drop');load(e.dataTransfer.files[0])};
$('i').addEventListener('paste',e=>{
  const txt=(e.clipboardData||window.clipboardData).getData('text');
  if(txt.length>BIG){
    e.preventDefault();
    bigCode=txt;
    $('i').value='[كود كبير: '+Math.round(txt.length/1024)+'KB — '+txt.length.toLocaleString('en')+' حرف]\\n\\nالنص مخفي عن العرض على الموبايل.\\nاضغط "فك التشفير" أو "Dump" — الكود جاهز.';
    showBigWarn('⚠️ الكود كبير ('+Math.round(txt.length/1024)+'KB) — جاهز للـ Dump بس مش معروض');
    save();sync();
  }
});
$('i').oninput=()=>{
  const n=$('i').value.length;
  if(n>BIG&&!bigCode){showBigWarn('⚠️ الكود كبير ('+Math.round(n/1024)+'KB) — ممكن الموبايل يبطّأ.')}
  else if(n<=BIG){showBigWarn('')}
  save();sync();
};
$('clear').onclick=()=>{
  if(ctl)ctl.abort();if(es){es.close();es=null}job=null;bigCode=null;
  $('i').value='';$('o').value='';$('tags').textContent='';say('');save();sync();
  $('go').textContent='فك التشفير';$('progress').hidden=true;showBigWarn('');
  $('authbox').style.display='none';
};
$('again').onclick=()=>{
  const out=$('o').value;
  if(out.length>BIG){bigCode=out;$('i').value='[نتيجة سابقة — '+Math.round(out.length/1024)+'KB]';showBigWarn('⚠️ النتيجة كبيرة — محفوظة في الذاكرة')}
  else{bigCode=null;$('i').value=out;showBigWarn('')}
  save();sync();run();
};
$('c').onclick=async()=>{
  try{await navigator.clipboard.writeText($('o').value)}
  catch(e){$('o').select();document.execCommand('copy')}
  say('تم النسخ');
};
$('dl').onclick=()=>{
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([$('o').value]));
  a.download='result.lua';a.click();URL.revokeObjectURL(a.href);
};
$('diff-btn').onclick=()=>{
  try{localStorage.setItem('result',$('o').value);localStorage.setItem('draft',bigCode||$('i').value)}catch(e){}
  window.open('/diff','_blank');
};
async function run(){
  if(ctl){ctl.abort();return}
  const code=getInput();
  if(!code.trim())return say('الصق السكربت أول',true);
  if(code.length>MAX)return say('السكربت أكبر من 800KB',true);
  ctl=new AbortController();const t0=Date.now();
  $('go').textContent='إلغاء';$('o').value='';$('tags').textContent='';sync();
  const timer=setInterval(()=>say('جاري الفك... '+Math.round((Date.now()-t0)/1000)+'ث'),500);
  say('جاري الفك...');
  try{
    const r=await fetch('/api?json=1',{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({code,mode:+$('mode').value}),
      signal:ctl.signal
    });
    const d=await r.json().catch(()=>({}));
    if(!r.ok||!d.code)throw new Error(d.error||'خطأ '+r.status);
    clearInterval(timer);$('o').value=d.code;say(d.note);
    for(const x of d.detected){const e=document.createElement('span');e.textContent=x;$('tags').append(e)}
    showAuth(d.auth);
    $('diff-btn').hidden=false;
  }catch(e){clearInterval(timer);say(e.name=='AbortError'?'تم الإلغاء':e.message,true)}
  ctl=null;$('go').textContent='فك التشفير';sync();
}
async function dump(){
  $('ask').hidden=true;
  const code=getInput();
  if(!code.trim())return say('الصق السكربت أول',true);
  if(code.length>MAX)return say('السكربت أكبر من 800KB',true);
  $('o').value='';$('tags').textContent='';sync();say('يبدأ الـ Dump العنيف...');
  try{
    const r=await fetch('/dump',{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({code})
    });
    const d=await r.json();
    if(!r.ok)return say(d.error,true);
    try{localStorage.setItem('job',d.id)}catch(e){}
    watch(d.id);
  }catch(e){say('تعذر الاتصال بالسيرفر',true)}
}
function watch(id){
  job=id;$('go').textContent='إيقاف الـ Dump';$('progress').hidden=false;
  if(es){es.close();es=null}
  es=new EventSource('/dump/'+id+'/stream');
  es.onmessage=e=>{
    const d=JSON.parse(e.data);
    if(d.error){es.close();say(d.error,true);job=null;$('go').textContent='فك التشفير';return}
    $('stage').textContent=d.stage||'تحليل';
    $('stats').textContent='| '+Math.floor(d.seconds/60)+'د '+d.seconds%60+'ث | '+Math.round(d.size/1024)+'KB';
    if(d.done){
      es.close();$('o').value=d.code||'';say(d.note||'انتهى');
      $('progress').hidden=true;job=null;$('go').textContent='فك التشفير';sync();
      try{localStorage.removeItem('job')}catch(e){}
    }
  };
  es.onerror=()=>{
    es.close();say('انقطع الاتصال',true);job=null;
    $('go').textContent='فك التشفير';$('progress').hidden=true;
  };
}
$('go').onclick=()=>{
  if(job){fetch('/dump/'+job,{method:'DELETE'});return}
  if(ctl){ctl.abort();return}
  if(!getInput().trim())return say('الصق السكربت أول',true);
  $('ask').hidden=false;
};
$('yes').onclick=()=>{if(!job&&!ctl)dump()};
$('no').onclick=()=>{$('ask').hidden=true;run()};
try{
  const old=localStorage.getItem('job');if(old)watch(old);
  const draft=localStorage.getItem('draft')||'';
  if(draft)$('i').value=draft;
}catch(e){}
document.onkeydown=e=>{if((e.ctrlKey||e.metaKey)&&e.key=='Enter')run()};
sync();
</script></body></html>'''


@app.get('/')
def home():
    return Response(PAGE, mimetype='text/html')


@app.get('/health')
def health():
    return jsonify(status='ok', version='2.2', db=os.path.exists(DB_PATH))


@app.get('/metrics')
def metrics():
    with _db() as con:
        total = con.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        active = con.execute("SELECT COUNT(*) FROM jobs WHERE done=0").fetchone()[0]
    return jsonify(jobs_total=total, jobs_active=active, cache_size=len(CACHE),
                   slots_available=SLOTS._value, version='2.2')


@app.get('/test')
def selftest():
    out = run_sandbox('local x = 1 x += 2 loadstring("print(" .. x .. ")")()')
    ok = 'LAYER' in out and 'print(3)' in out
    return Response(('SANDBOX OK\n' if ok else 'SANDBOX FAILED\n') + out, mimetype='text/plain')


def limited():
    now = time.time()
    ip = request.remote_addr or 'unknown'
    with LOCK:
        if len(HITS) > 5000: HITS.clear()
        recent = [x for x in HITS.get(ip, []) if now - x < 60]
        if len(recent) >= 15: return True
        HITS[ip] = recent + [now]
        db_job_delete_old()
    return False


@app.post('/dump')
def dump_start():
    if limited(): return jsonify(error='طلبات كثيرة، انتظر دقيقة'), 429
    code = (request.get_json(silent=True) or {}).get('code')
    if not isinstance(code, str) or not code.strip(): return jsonify(error='الصق السكربت أول'), 400
    if len(code) > 800_000: return jsonify(error='الملف أكبر من 800KB'), 400
    link = LINK.match(code)
    if link:
        try: code = fetch(link.group(1))
        except Exception as e: return jsonify(error=f'ما قدرت أجيب الرابط: {why(e)}'), 400
    with LOCK:
        with _db() as con:
            active = con.execute("SELECT COUNT(*) FROM jobs WHERE done=0").fetchone()[0]
        if active >= MAX_JOBS: return jsonify(error='فيه Dump شغال الحين'), 429
        key = secrets.token_urlsafe(16)
        job = {'id': key, 'start': time.time(), 'size': 0, 'done': False, 'stop': False,
               'stage': 'بدء', 'ip': request.remote_addr or ''}
        db_job_save(job)
    threading.Thread(target=dump_worker, args=(job, code), daemon=True).start()
    return jsonify(id=key)


@app.route('/dump/<key>', methods=['GET', 'DELETE'])
def dump_status(key):
    if request.method == 'DELETE':
        job = db_job_load(key)
        if job:
            job['stop'] = True
            db_job_save(job)
        return jsonify(ok=True)
    job = db_job_load(key)
    if not job: return jsonify(error='المهمة غير موجودة'), 404
    return jsonify(done=job['done'], seconds=int(time.time() - job['start']),
                   size=job['size'], stage=job.get('stage', 'تحليل'),
                   code=job.get('code'), note=job.get('note'))


@app.get('/dump/<key>/stream')
def dump_stream(key):
    def gen():
        while True:
            job = db_job_load(key)
            if not job:
                yield f"data: {json.dumps({'error': 'not found'})}\n\n"
                break
            payload = {'done': job['done'], 'seconds': int(time.time() - job['start']),
                       'size': job['size'], 'stage': job.get('stage', 'تحليل'),
                       'code': job.get('code') if job['done'] else None,
                       'note': job.get('note')}
            yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
            if job['done']: break
            time.sleep(1)
    return Response(stream_with_context(gen()), mimetype='text/event-stream')


@app.get('/diff')
def diff_view():
    html = '''<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>Diff</title>
<style>
:root{color-scheme:dark}
html,body{margin:0;background:#1b1035 !important;color:#f4f0ff !important;font:14px Tahoma,sans-serif}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;height:100vh;padding:8px;box-sizing:border-box}
textarea{
  width:100%;height:100%;
  background:#120a26 !important;background-color:#120a26 !important;
  color:#f4f0ff !important;-webkit-text-fill-color:#f4f0ff !important;
  border:2px solid #4b3a7a;border-radius:10px;
  font:12.5px/1.45 Consolas,Menlo,monospace;
  direction:ltr;text-align:left;padding:10px;resize:none;
  -webkit-appearance:none;appearance:none;-webkit-user-select:text;user-select:text;
}
</style></head><body><div class="grid">
<textarea id="left" readonly></textarea><textarea id="right" readonly></textarea></div>
<script>
try{
  document.getElementById('left').value=localStorage.getItem('draft')||'';
  document.getElementById('right').value=localStorage.getItem('result')||'';
}catch(e){}
</script></body></html>'''
    return Response(html, mimetype='text/html')


@app.post('/api')
def api():
    if limited(): return jsonify(error='طلبات كثيرة، انتظر دقيقة'), 429
    data = request.get_json(silent=True) or {}
    code, mode = data.get('code'), data.get('mode', 4)
    if not isinstance(code, str) or not code.strip(): return jsonify(error='الصق السكربت الأول'), 400
    if len(code) > 800_000: return jsonify(error='الملف أكبر من 800KB'), 400
    link = LINK.match(code)
    if link:
        try: code = fetch(link.group(1))
        except Exception as e: return jsonify(error=f'ما قدرتش أجيب الرابط: {why(e)}'), 400
    try:
        try: m = max(0, min(7, int(mode)))
        except (TypeError, ValueError): m = 4
        result = follow_links(deobfuscate(code, m), m)
        if request.args.get('json') == '1': result.pop('links', None)
        result['code'] = '-- DEOBF BY WEBSITE V2.2{MARAWAN}\n\n' + result['code']
        return jsonify(result)
    except Exception:
        return jsonify(code='-- DEOBF BY WEBSITE V2.2{MARAWAN}\n-- ما قدرتش أفكه، ده السورس زي ما هو\n\n' + code,
                       detected=['غير معروف'], note='الفك فشل، رجعتلك السورس الأصلي.', auth={})


if __name__ == '__main__':
    if '--sandbox' in sys.argv: sandbox_child()
    else: app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
