"""MARAWAN DEOBF v2.3 — Fixed Cancel + Improved Engine"""
import base64, codecs, hashlib, http.client, ipaddress, json, os, re, secrets, sqlite3, struct, subprocess, sys, tempfile, threading, time, urllib.parse
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import Flask, Response, jsonify, request, stream_with_context

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

SLOTS = threading.BoundedSemaphore(2)
LOCK = threading.RLock()
HITS = {}
CACHE = {}
ACTIVE_JOBS = {}  # NEW: shared between worker & HTTP handlers for cancel
DB_PATH = os.environ.get("DB_PATH", "/tmp/marawan_v23.db")
JOB_TTL = 3600
MAX_JOBS = 5

AUTH_KEY_RE = re.compile(r'''(?ix)
    \b(?:key|auth|license|token|serial|password|secret|pass|code|premium|vip|member)
    \s*[=:]\s*["']([^"'\n]{3,120})["']
''')
AUTH_CHECK_RE = re.compile(r'''(?ix)
    if\s+([\w.\[\]]+)\s*(?:==|~=|!=)\s*["']([^"'\n]{3,120})["']\s*then
''')
AUTH_ERROR_RE = re.compile(r'''(?ix)
    (?:error|warn)\s*\(\s*["']([^"']*(?:invalid|wrong|incorrect|denied|expired|auth|fail|key|licen|unauthor|forbidden|not allowed|banned)[^"']*)["']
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
            CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, data TEXT, ts REAL);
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
        r = con.execute("SELECT id,start,done,stop,size,stage,code,note,ip FROM jobs WHERE id=?", (jid,)).fetchone()
    if not r: return None
    return {"id": r[0], "start": r[1], "done": bool(r[2]), "stop": bool(r[3]),
            "size": r[4], "stage": r[5] or "", "code": r[6], "note": r[7], "ip": r[8]}


def db_job_delete_old():
    with _db() as con:
        con.execute("DELETE FROM jobs WHERE done=1 AND start < ?", (time.time() - JOB_TTL,))
        con.execute("DELETE FROM cache WHERE ts < ?", (time.time() - 600,))


def db_cache_get(key):
    with _db() as con:
        r = con.execute("SELECT data,ts FROM cache WHERE key=?", (key,)).fetchone()
    if not r or time.time() - r[1] > 300: return None
    try: return json.loads(r[0])
    except Exception: return None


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
                    elif name == 'string.gsub' and len(v) == 3 and all(x[0] == 'str' for x in args):
                        # Simple gsub folding - only literal patterns (no magic chars)
                        if not any(c in v[1] for c in '^$*+?()[]{}|\\'):
                            r = ('str', v[0].replace(v[1], v[2]))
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


# NEW: fold IIFEs (function() return X end)()
def fold_iife(t):
    out, i = [], 0
    while i < len(t):
        # Pattern: ( function ( ) return <expr> end ) ( )
        if (i + 8 < len(t) and t[i][1] == '(' and t[i+1][1] == 'function'
                and t[i+2][1] == '(' and t[i+3][1] == ')' and t[i+4][1] == 'return'):
            # Find matching 'end' for this function
            j = i + 5
            depth = 1
            end_pos = None
            while j < len(t):
                if t[j][1] == 'function' or t[j][1] in ('if','do','for','while','repeat'):
                    depth += 1
                elif t[j][1] == 'end':
                    depth -= 1
                    if depth == 0:
                        end_pos = j; break
                elif t[j][1] == 'repeat': pass
                j += 1
            if end_pos and end_pos + 2 < len(t) and t[end_pos+1][1] == ')' and t[end_pos+2][1] == '(' and end_pos + 3 < len(t) and t[end_pos+3][1] == ')':
                # Extract return expression
                ret_expr = t[i+5:end_pos]
                # Only fold if it's a simple expression (no commas, no statements)
                if ret_expr and not any(x[1] in (',',';','local','return') for x in ret_expr):
                    # Wrap in parens if needed
                    if len(ret_expr) > 1:
                        out += [('sym','(')] + ret_expr + [('sym',')')]
                    else:
                        out += ret_expr
                    i = end_pos + 4
                    continue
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


# IMPROVED pretty() - fixes for ( after function, } glue, end in parens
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
            flush()
            if parens == 0:
                depth -= 1
        elif (word and v in ('local','if','for','while','repeat','return','break')) or (ends and k == 'name' and (v not in KEYWORDS or v in ('function','do'))):
            if not (v == 'do' and re.match(r'\s*(for|while)\b', cur)) and not (v == 'if' and cur.rstrip().endswith(('=','(',',','else'))):
                flush()
        glue = (not cur or s in (',',';',')',']','}','.',':') or cur.endswith(('(','[','{','.',':','#')) and not cur.endswith('..') or (s in ('(','[') and ends))
        if s == '(' and prev and prev[1] == 'function':
            glue = True
        cur += s if glue else ' ' + s
        if word:
            if v == 'function': header = parens
            if v == '(': parens += 1
            elif v == ')':
                parens -= 1
                if header is not None and parens == header: header = None; flush(); depth += 1
            elif v in ('then','do','repeat','else'): flush(); depth += 1
            elif v == ';': flush()
            elif v == 'end' and parens == 0: flush()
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


def extract_bytecode_strings(data):
    strings = []
    if len(data) > 10_000_000: data = data[:10_000_000]
    if data.startswith(b'\x1bLua\x51'):
        i = 12
        while i + 4 < len(data):
            try: n = struct.unpack('<I', data[i:i+4])[0]
            except struct.error: break
            if 1 <= n <= 500 and i + 4 + n <= len(data):
                s = data[i+4:i+4+n-1]
                try:
                    decoded = s.decode('utf-8')
                    if decoded and all(c.isprintable() or c in '\n\r\t' for c in decoded):
                        strings.append(decoded); i += 4 + n; continue
                except UnicodeDecodeError: pass
            i += 1
        return list(dict.fromkeys(strings))
    if data.startswith(b'\x1bLJ'):
        i = 4
        while i < len(data) - 4:
            b = data[i]
            if 3 <= b <= 80:
                s = data[i+1:i+1+b]
                try:
                    decoded = s.decode('utf-8')
                    if decoded and all(c.isprintable() or c in '\n\r\t' for c in decoded):
                        strings.append(decoded); i += 1 + b; continue
                except UnicodeDecodeError: pass
            i += 1
        return list(dict.fromkeys(strings))
    return strings


def crack_auth(src, sandbox_log=''):
    info = {'keys': [], 'checks': [], 'errors': [], 'functions': [], 'urls': [], 'bypass_lua': ''}
    for m in AUTH_KEY_RE.finditer(src):
        if m.group(1) not in info['keys']: info['keys'].append(m.group(1))
    for m in AUTH_CHECK_RE.finditer(src):
        pair = (m.group(1).strip(), m.group(2))
        if pair not in info['checks']: info['checks'].append(pair)
    for m in AUTH_ERROR_RE.finditer(src):
        if m.group(1) not in info['errors']: info['errors'].append(m.group(1))
    for m in AUTH_FUNC_RE.finditer(src):
        info['functions'].append((m.group(1), m.group(2).strip()))
    for m in AUTH_URL_RE.finditer(src):
        if m.group(0) not in info['urls']: info['urls'].append(m.group(0))
    if sandbox_log:
        for m in re.finditer(r'--\[\[AUTH\]\]\s*(?:error|assert[^\n]*|pcall[^\n]*):\s*(.+)', sandbox_log):
            err = m.group(1).strip()[:200]
            if err not in info['errors']: info['errors'].append(err)
    info['keys'] = info['keys'][:30]; info['checks'] = info['checks'][:30]
    info['errors'] = info['errors'][:30]; info['functions'] = info['functions'][:20]
    info['urls'] = info['urls'][:10]
    if info['keys'] or info['checks'] or info['errors']:
        lines = ['-- ============ AUTH / LICENSE DETECTED ============', '']
        if info['checks']:
            lines.append('-- Conditions:')
            for var, expected in info['checks'][:10]:
                lines.append(f'--   if {var} == {json.dumps(expected)} then ...')
        if info['keys']:
            lines.append('-- Keys:')
            for k in info['keys'][:10]: lines.append(f'--   {json.dumps(k)}')
        if info['errors']:
            lines.append('-- Errors:')
            for e in info['errors'][:10]: lines.append(f'--   {json.dumps(e)}')
        if info['functions']:
            lines.append('-- Auth functions:')
            for fn, params in info['functions'][:10]:
                lines.append(f'--   function {fn}({params})')
        if info['urls']:
            lines.append('-- Auth URLs:')
            for u in info['urls']: lines.append(f'--   {u}')
        lines.append('')
        lines.append('-- ============ BYPASS TEMPLATE ============')
        if info['keys']:
            lines.append(f'-- _G.AUTH_KEY = {json.dumps(info["keys"][0])}')
        if info['checks']:
            var, expected = info['checks'][0]
            lines.append(f'-- {var} = {json.dumps(expected)}')
        lines.append('-- Or: patch error("...") → print("..."), assert() → true')
        info['bypass_lua'] = '\n'.join(lines)
    return info


def auth_bypass_variants(src):
    variants = []
    l1 = re.sub(r'\berror\s*\(', '(function() return end)(', src)
    if l1 != src: variants.append(('error→noop', l1))
    l2 = re.sub(r'\bassert\s*\(', '(function() return true end)(', l1)
    if l2 != l1: variants.append(('assert→true', l2))
    l3 = re.sub(r'\bpcall\s*\(', '(function(f, ...) return true, f(...) end)(', l2)
    if l3 != l2: variants.append(('pcall→direct', l3))
    def strip_auth_ifs(text):
        return re.sub(r'if\s+[\w.\[\]]+\s*(?:==|~=|!=)\s*["\'][^"\']{3,120}["\']\s*then\s+[^e]*?error\s*\([^)]+\)\s*(?:return)?\s*end', '-- [auth bypassed]', text, flags=re.S)
    l4 = strip_auth_ifs(l3)
    if l4 != l3: variants.append(('+auth-ifs', l4))
    return variants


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
            t = fold_concat(fold_table_concat(fold_iife(fold_strings(fold_char(fold_bit32(fold_numbers(fold_string_ops(t)))))))))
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
        if hid: extra += ['', '-- Hidden strings:'] + ['-- ' + h for h in hid[:100]]
        names = [quote(s) for s in strings if readable(s)]
        if names: extra += ['', '-- Constants:'] + ['-- ' + s[:200] for s in names[:200]]
    note = f'{passes} passes, {layers} layers.'
    if vm: note += ' VM-protected.'
    auth_info = crack_auth(src)
    if auth_info['keys'] or auth_info['checks'] or auth_info['errors']:
        note += f' 🔐 {len(auth_info["checks"])} auth checks.'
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
            note += f' Sandbox: {len(layers_found)} layers.'
        if not clean: extra += ['', '-- ===== Sandbox log =====', log[:50000]]
    if auth_info['bypass_lua']:
        extra.append(''); extra.append(auth_info['bypass_lua'])
    return {'links': links, 'code': code + '\n' + '\n'.join(extra),
            'detected': detected or ['غير معروف'], 'note': note, 'auth': auth_info}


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
    m[op] = function(x, y) return proxy("(" .. value(x) ..
