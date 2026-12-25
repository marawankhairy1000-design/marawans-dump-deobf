"""
MARAWAN DEOBF v3.0 — Single-file SaaS Platform.
- Auth (register/login/sessions/plans/admin)
- Lua/Luau deobfuscation pipeline with stage reporting
- MARAWAN AUTH ANALYZER (real pattern-based analysis)
- Subprocess sandbox (lupa)
- SSE live progress + SQLite jobs
- Modern SPA UI (dark/light, AR/EN, RTL, editor)
"""
import base64, codecs, hashlib, http.client, ipaddress, json, os, re, secrets, sqlite3
import subprocess, sys, tempfile, threading, time, urllib.parse
from functools import wraps
from contextlib import contextmanager

from flask import Flask, Response, jsonify, request, session, g, stream_with_context
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

# ============================================================ CONFIG
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me-in-prod")
DB_PATH    = os.environ.get("DB_PATH", "./data/marawan.db")
ENV        = os.environ.get("ENV", "development")
PORT       = int(os.environ.get("PORT", 5000))
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD", 4 * 1024 * 1024))

PLANS = {
    "free":     {"max_bytes": 200_000,  "jobs_per_day": 5,   "label": "Free"},
    "pro":      {"max_bytes": 800_000,  "jobs_per_day": 50,  "label": "Pro"},
    "business": {"max_bytes": 2_000_000,"jobs_per_day": 500, "label": "Business"},
}
ADMIN_EMAIL    = os.environ.get("ADMIN_EMAIL", "").lower().strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=MAX_UPLOAD,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(ENV == "production"),
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# ============================================================ DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT DEFAULT 'user',
  plan TEXT DEFAULT 'free',
  plan_expires REAL DEFAULT 0,
  created REAL NOT NULL,
  last_login REAL,
  email_verified INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, user_id INTEGER, kind TEXT NOT NULL,
  start REAL NOT NULL, done INTEGER DEFAULT 0, stop INTEGER DEFAULT 0,
  size INTEGER DEFAULT 0, stage TEXT DEFAULT '', code TEXT,
  note TEXT, meta TEXT, ip TEXT
);
CREATE TABLE IF NOT EXISTS usage_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
  day TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER DEFAULT 0,
  UNIQUE(user_id, day, kind)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
  action TEXT, detail TEXT, ip TEXT, ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs(user_id, start);
CREATE INDEX IF NOT EXISTS idx_jobs_done ON jobs(done, start);
"""

def _conn():
    c = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON")
    return c

@contextmanager
def db():
    c = _conn()
    try: yield c; c.commit()
    except Exception: c.rollback(); raise
    finally: c.close()

def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with db() as c: c.executescript(SCHEMA)

def now(): return time.time()
def today(): return time.strftime("%Y-%m-%d", time.gmtime())

def audit(uid, action, detail="", ip=""):
    with db() as c: c.execute(
        "INSERT INTO audit_log(user_id,action,detail,ip,ts) VALUES(?,?,?,?,?)",
        (uid, action, detail[:500], ip, now()))

def bump_usage(uid, kind):
    with db() as c:
        c.execute("""INSERT INTO usage_log(user_id,day,kind,count) VALUES(?,?,?,1)
                     ON CONFLICT(user_id,day,kind) DO UPDATE SET count=count+1""",
                  (uid, today(), kind))
        r = c.execute("SELECT count FROM usage_log WHERE user_id=? AND day=? AND kind=?",
                      (uid, today(), kind)).fetchone()
        return r["count"] if r else 0

def get_usage(uid, kind):
    with db() as c:
        r = c.execute("SELECT count FROM usage_log WHERE user_id=? AND day=? AND kind=?",
                      (uid, today(), kind)).fetchone()
        return r["count"] if r else 0

# ============================================================ AUTH
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def bootstrap_admin():
    if not (ADMIN_EMAIL and ADMIN_PASSWORD): return
    with db() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (ADMIN_EMAIL,)).fetchone(): return
        c.execute("INSERT INTO users(email,password_hash,role,plan,created,email_verified) VALUES(?,?,'admin','business',?,1)",
                  (ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD), now()))

def current_user():
    uid = session.get("uid")
    if not uid: return None
    with db() as c:
        r = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return dict(r) if r else None

def plan_of(user):
    if not user: return PLANS["free"]
    return PLANS.get(user.get("plan") or "free", PLANS["free"])

def login_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        u = current_user()
        if not u: return jsonify(error="login required"), 401
        g.user = u
        return fn(*a, **kw)
    return w

def admin_required(fn):
    @wraps(fn)
    def w(*a, **kw):
        u = current_user()
        if not u: return jsonify(error="login required"), 401
        if u.get("role") != "admin": return jsonify(error="admin only"), 403
        g.user = u
        return fn(*a, **kw)
    return w

# ============================================================ RATE LIMIT
_RL = {}
_RL_LOCK = threading.Lock()
RATE_PER_MIN = int(os.environ.get("RATE_PER_MIN", 30))

def rate_limited():
    ip = request.remote_addr or "?"
    t = time.time()
    with _RL_LOCK:
        if len(_RL) > 5000: _RL.clear()
        recent = [x for x in _RL.get(ip, []) if t - x < 60]
        if len(recent) >= RATE_PER_MIN: return True
        _RL[ip] = recent + [t]
    return False

# ============================================================ LEXER & FOLDING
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
        if (i + 4 < len(t) and t[i][1] == 'bit32' and t[i+1][1] == '.' and
            t[i+2][1] in (*funcs, 'bnot', 'lshift', 'rshift') and t[i+3][1] == '(' and
            not (out and out[-1][1] in ('.',':'))):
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
        if (t[i][0] == 'str' and i+2 < len(t) and t[i+1][1] == '..' and t[i+2][0] == 'str' and
            not (out and out[-1][1] in ARITH | {'#','not'}) and
            not (i+3 < len(t) and t[i+3][1] in ARITH)):
            parts = [t[i][1], t[i+2][1]]; i += 3
            while (i+1 < len(t) and t[i][1] == '..' and t[i+1][0] == 'str' and
                   not (i+2 < len(t) and t[i+2][1] in ARITH)):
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
        if (len(m) == 7 and m[0][1] == '(' and m[1][0] == 'str' and m[2][1] == ')' and
            m[3][1] == ':' and m[4][1] in funcs and m[5][1] == '(' and m[6][1] == ')' and
            not (out and (out[-1][1] in (')', ']') or out[-1][0] == 'str' or
                  out[-1][0] == 'name' and out[-1][1] not in KEYWORDS))):
            out.append(('str', funcs[m[4][1]](m[1][1]))); i += 7; continue
        w = t[i:i+6]
        if (len(w) == 6 and w[0][1] == 'string' and w[1][1] == '.' and w[2][1] in funcs and
            w[3][1] == '(' and w[4][0] == 'str' and w[5][1] == ')' and
            not (out and out[-1][1] in ('.',':'))):
            out.append(('str', funcs[w[2][1]](w[4][1]))); i += 6; continue
        out.append(t[i]); i += 1
    return out

def fold_table_concat(t):
    out, i = [], 0
    while i < len(t):
        if (i + 5 < len(t) and [x[1] for x in t[i:i+4]] == ['table', '.', 'concat', '('] and
            t[i+4][1] == '{' and not (out and out[-1][1] in ('.',':'))):
            j, values, valid = i + 5, [], True
            while j < len(t) and t[j][1] != '}':
                if t[j][0] != 'str': valid = False; break
                values.append(t[j][1]); j += 1
                if j < len(t) and t[j][1] in (',',';'): j += 1; continue
                if j < len(t) and t[j][1] == '}': break
                valid = False; break
            if valid and j < len(t) and t[j][1] == '}':
                j += 1; sep = ''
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
        if (t[i][1] in ('loadstring','load') and i+3 < len(t) and t[i+1][1] == '(' and
            t[i+3][1] == ')' and not (out and out[-1][1] in ('.',':','function'))):
            arg = t[i+2]
            code = arg[1] if arg[0] == 'str' else None
            if code is not None and code[:1] != '\x1b':
                inner = lex(code)
                depth = sum((x[1] in ('(','[','{')) - (x[1] in (')',']','}')) for x in inner if x[0] == 'sym')
                if inner and depth == 0:
                    if out and (out[-1][0] in ('num','str') or out[-1][1] in (')',']','}','end')
                                or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS):
                        out.append(('sym', ';'))
                    out += [('sym','('), ('name','function'), ('sym','('), ('sym','...'), ('sym',')'),
                            *inner, ('name','end'), ('sym',')')]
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
    return None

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
    ('Moonveil', r'(?i)moonveil'),
    ('MoonSec', r'(?i)moonsec'),
    ('IronBrew', r'(?i)ironbrew|IB2'),
    ('Prometheus', r'(?i)prometheus'),
    ('WeAreDevs', r'(?i)wearedevs|WAD_OBF'),
    ('PSU', r'(?i)psu_?obf'),
    ('loadstring', r'\bloadstring\s*\('),
    ('string.char', r'string\.char\s*\('),
    ('XOR', r'bxor|bit32\.bxor'),
    ('Reversed', r'string\.reverse|:reverse\('),
    ('Remote loader', r'HttpGet|performHttpRequest'),
    ('Escaped strings', r'(\\\d{2,3}|\\x[0-9a-fA-F]{2}){6,}'),
    ('VM interpreter', r'while\s+true\s+do.*?pcall'),
]

def readable(s):
    return len(s) >= 6 and sum(c.isprintable() or c in '\r\n\t' for c in s) / len(s) > .95

def _looks_like_lua(text):
    if not text or len(text) < 8: return False
    hits = len(re.findall(r'\b(function|local|return|if|then|end|for|while|game|GetService|loadstring|print)\b', text))
    symbols = sum(text.count(x) for x in ('=', '(', ')', '.', ';'))
    return hits >= 1 and symbols >= 2 and sum(c.isprintable() or c in '\r\n\t' for c in text) / len(text) > .92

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

# ============================================================ DEOBF PIPELINE (STAGED)
def deobfuscate(src, mode=7):
    """Returns dict with code, note, detected, stages[]. Stages = list of {name, ok, ms}."""
    detected = [n for n, p in SIGNS if re.search(p, src)]
    stages = []
    def stage(name, fn):
        t0 = time.time()
        try:
            r = fn()
            stages.append({"name": name, "ok": True, "ms": int((time.time() - t0) * 1000)})
            return r
        except Exception as e:
            stages.append({"name": name, "ok": False, "err": str(e)[:200], "ms": int((time.time() - t0) * 1000)})
            return None

    if mode == 0:
        simple = set(detected) <= {'string.char','Escaped strings'} and 'load' not in src
        mode = 4 if simple and detected else 5

    t = stage("lex", lambda: lex(src)) or []
    layers, passes = 0, 0
    for _ in range(20 if mode >= 3 else 1):
        before = list(t)
        if mode >= 2:
            t = stage("decode_literals", lambda: decode_encoded_literals(t)) or t
            t = stage("fold_numbers", lambda: fold_numbers(t)) or t
            t = stage("fold_string_ops", lambda: fold_string_ops(t)) or t
            t = stage("fold_char", lambda: fold_char(t)) or t
            t = stage("fold_bit32", lambda: fold_bit32(t)) or t
            t = stage("fold_strings", lambda: fold_strings(t)) or t
            t = stage("fold_table_concat", lambda: fold_table_concat(t)) or t
            t = stage("fold_concat", lambda: fold_concat(t)) or t
            t = stage("inline_tables", lambda: inline_tables(t)) or t
        if mode >= 7:
            t = stage("propagate", lambda: propagate(t)) or t
            t = stage("fold_calls", lambda: fold_calls(t)) or t
            t = stage("fold_strings2", lambda: fold_strings(t)) or t
            t = stage("fold_char2", lambda: fold_char(t)) or t
            t = stage("fold_bit32_2", lambda: fold_bit32(t)) or t
            t = stage("fold_numbers2", lambda: fold_numbers(t)) or t
            t = stage("fold_string_ops2", lambda: fold_string_ops(t)) or t
        if mode >= 3:
            inner = stage("unwrap", lambda: unwrap(t))
            if inner is not None:
                t, layers = inner, layers + 1
        if mode >= 7:
            res = stage("expand_loads", lambda: expand_loads(t))
            if res: t, opened = res; layers += opened
        if t == before: break
        passes += 1

    strings = list(dict.fromkeys(v for k, v in t if k == 'str'))
    code = pretty(simplify(peel(t) if mode >= 7 else t) if mode >= 2 else "\n".join(str(v) for _, v in t))
    note = f"نفّذ {passes} جولة معالجة، طبقات تحميل مؤكدة: {layers}."
    extra = []
    if 4 <= mode < 7 and strings:
        names = [quote(s) for s in strings if readable(s)][:300]
        if names: extra += ['', '-- Constants:'] + ['-- ' + s[:400] for s in names]
    if mode >= 5:
        log = sandbox_run(src)
        if log and '-- stopped:' not in log[:200]:
            extra += ['', '-- ===== Sandbox log =====', log[:20000]]
    return {'code': code + '\n' + '\n'.join(extra), 'note': note,
            'detected': detected or ['غير معروف'], 'stages': stages}

# ============================================================ AUTH ANALYZER
AUTH_PATTERNS = {
    "network": [
        r'HttpGet\w*\s*\(', r'HttpPost\w*\s*\(', r'performHttpRequest',
        r'RequestAsync', r'\brequest\s*\(', r'http_request',
        r'http\.request', r'\bfetch\s*\(', r'\bhttp\.get', r'\bhttp\.post',
    ],
    "key": [
        r'\bkey\b', r'license_?key', r'product_?key', r'\bapi_?key',
        r'\bkeyValid\b', r'validate_?key', r'check_?key', r'\bAuthKey\b',
    ],
    "hwid": [
        r'\bhwid\b', r'HardwareId', r'GetHwid', r'hardware_?id',
        r'\bdevice_?id\b', r'\bdeviceId\b', r'\bmachine_?id\b',
    ],
    "token": [
        r'\btoken\b', r'auth_?token', r'\bbearer\b', r'Authorization',
        r'\bjwt\b', r'\baccess_?token\b', r'\bBearer\b',
    ],
    "session": [
        r'\bsession\b', r'session_?id', r'logged_?in', r'is_?logged',
        r'\blogin\b', r'user_?session', r'\blogout\b',
    ],
    "verify": [
        r'\bverify\b', r'\bvalidate\b', r'check_?auth', r'check_?license',
        r'verify_?key', r'verify_?license', r'authenticate', r'\bauth\b',
    ],
    "password": [
        r'\bpassword\b', r'\bpasswd\b', r'\bpwd\b', r'\bsecret\b',
    ],
}
URL_RE = re.compile(r'https?://[^\s"\'<>()]+')

def auth_analyze(src):
    """Real pattern-based analysis of authentication patterns in Lua/Luau."""
    report = {
        "detected_system": [],
        "findings": {},          # {category: [ {line, match, context} ]}
        "endpoints": [],
        "functions": [],
        "variables": [],
        "sequence": [],
        "security_notes": [],
        "limitations": [],
    }
    if not src or len(src) < 20:
        report["limitations"].append("Script too short or empty.")
        return report

    # Tokenize once for line-aware scanning
    lines = src.splitlines()
    # Build line index: for each line number, record matches
    def find_in(pattern, flags=re.I):
        return [(i + 1, m.group(0)) for i, ln in enumerate(lines) for m in re.finditer(pattern, ln, flags)]

    hits_by_cat = {}
    for cat, pats in AUTH_PATTERNS.items():
        hits = []
        for pat in pats:
            hits.extend(find_in(pat))
        # dedupe by line+match
        seen = set()
        uniq = []
        for ln, m in hits:
            k = (ln, m.lower())
            if k in seen: continue
            seen.add(k); uniq.append({"line": ln, "match": m})
        hits_by_cat[cat] = uniq
        report["findings"][cat] = uniq[:50]

    # Detect systems
    if hits_by_cat["key"]:     report["detected_system"].append("key/license validation")
    if hits_by_cat["hwid"]:    report["detected_system"].append("hwid check")
    if hits_by_cat["token"]:   report["detected_system"].append("token/bearer auth")
    if hits_by_cat["session"]: report["detected_system"].append("session management")
    if hits_by_cat["verify"]:  report["detected_system"].append("verify/validate calls")
    if hits_by_cat["network"]: report["detected_system"].append("remote validation")

    # Extract endpoints
    endpoints = []
    seen_urls = set()
    for ln, url in [(i + 1, m.group(0)) for i, ln in enumerate(lines) for m in URL_RE.finditer(ln)]:
        if url in seen_urls: continue
        seen_urls.add(url)
        # Look for method in the same line or previous line
        ctx = ""
        lo = max(0, ln - 2); hi = min(len(lines), ln + 1)
        ctx = "\n".join(lines[lo:hi])[:300]
        method = "GET"
        if re.search(r'HttpPost|POST|post\s*\(', ctx, re.I): method = "POST"
        endpoints.append({"url": url, "method": method, "line": ln, "context": ctx.strip()})
    report["endpoints"] = endpoints[:30]

    # Detect auth function definitions
    func_re = re.compile(
        r'(?:local\s+)?function\s+([A-Za-z_]\w*)\s*\([^)]*\)', re.I
    )
    auth_kw = re.compile(
        r'(auth|login|verify|valid|check|key|licen|hwid|token|session|password|passwd)',
        re.I
    )
    for i, ln in enumerate(lines):
        for m in func_re.finditer(ln):
            name = m.group(1)
            if auth_kw.search(name):
                report["functions"].append({
                    "name": name, "line": i + 1,
                    "role": _classify_role(name)
                })

    # Detect auth variable assignments
    assign_re = re.compile(r'(?:local\s+)?([A-Za-z_]\w*)\s*=\s*(.+)')
    for i, ln in enumerate(lines):
        m = assign_re.search(ln)
        if not m: continue
        name, value = m.group(1), m.group(2).strip()
        if auth_kw.search(name):
            report["variables"].append({
                "name": name, "line": i + 1,
                "kind": _classify_role(name),
                "value_preview": value[:80]
            })

    # Build plausible sequence: order all auth hits by line
    all_hits = []
    for cat, hits in hits_by_cat.items():
        for h in hits:
            all_hits.append({"line": h["line"], "cat": cat, "match": h["match"]})
    all_hits.sort(key=lambda x: x["line"])
    # dedupe near-identical
    seq, seen_seq = [], set()
    for h in all_hits:
        sig = (h["line"], h["cat"])
        if sig in seen_seq: continue
        seen_seq.add(sig)
        seq.append(f"L{h['line']}: {h['match']}  [{h['cat']}]")
    report["sequence"] = seq[:40]

    # Security notes (real, derived from findings)
    notes = []
    if endpoints:
        http = [e for e in endpoints if e["url"].lower().startswith("http://")]
        if http:
            notes.append(f"HIGH: {len(http)} endpoint(s) use HTTP (no TLS) — traffic is interceptable.")
        else:
            notes.append(f"INFO: {len(endpoints)} remote endpoint(s); all appear to use HTTPS.")
        report["detected_system"].append("remote server dependency")
        notes.append("MEDIUM: Remote validation depends on availability of external server.")
    if hits_by_cat["key"]:
        notes.append("MEDIUM: Key-based validation present — bypassable if key check runs client-side.")
    if hits_by_cat["hwid"]:
        notes.append("INFO: HWID checks are inherently bypassable client-side without server binding.")
    if hits_by_cat["password"]:
        notes.append("HIGH: Password/secret literals detected — never hardcode secrets in client scripts.")
    if not endpoints and hits_by_cat["verify"]:
        notes.append("MEDIUM: Local-only validation — no server handshake observed; trivially patchable.")
    if not notes:
        notes.append("No significant auth patterns identified.")
    report["security_notes"] = notes

    # Limitations
    if not report["functions"]:
        report["limitations"].append("No auth-named function definitions found (may be obfuscated).")
    if any(n in src for n in ("Luraph", "LPH_", "MoonSec", "IronBrew", "Prometheus")):
        report["limitations"].append("Script appears obfuscated — run through deobfuscator first for deeper analysis.")
    if len(src) > 100_000:
        report["limitations"].append("Large input: analysis may miss hits in obfuscated blobs.")

    return report

def _classify_role(name):
    n = name.lower()
    if any(x in n for x in ("hwid", "hardware", "device")): return "hwid"
    if any(x in n for x in ("key", "licen")): return "license_key"
    if any(x in n for x in ("token", "bearer", "jwt")): return "token"
    if any(x in n for x in ("session", "login", "logout")): return "session"
    if any(x in n for x in ("verify", "valid", "check", "auth")): return "verify"
    if any(x in n for x in ("pass", "secret")): return "credential"
    return "unknown"

# ============================================================ SANDBOX
LUA_SANDBOX = r"""
local src = ...
local stdout, size, n = io.stdout, 0, 0
local rawload, rawconcat, sub, fmt, tostr, typ, sel = loadstring, table.concat, string.sub, string.format, tostring, type, select
local repeats = {}
local function log(s)
  if s ~= "end" and s ~= "end)" then
    repeats[s] = (repeats[s] or 0) + 1
    if repeats[s] > 5 then return end
  end
  if n < 3000 and size < 600000 then
    n = n + 1; size = size + #s
    stdout:write(s, "\n"); stdout:flush()
  end
end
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
  log("--[[LAYER]]\n" .. sub(code, 1, 200000) .. "\n--[[END]]")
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
  if waits > 500 or os.clock() - t0 > budget then error("time budget exceeded", 0) end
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

_SANDBOX_SLOTS = threading.BoundedSemaphore(2)

def sandbox_run(src, timeout=None):
    timeout = timeout or int(os.environ.get("SANDBOX_TIMEOUT", "20"))
    if not _SANDBOX_SLOTS.acquire(timeout=10):
        return "-- busy: sandbox slots full"
    try:
        env = dict(os.environ, SANDBOX_TIMEOUT=str(timeout))
        try:
            r = subprocess.run(
                [sys.executable, os.path.abspath(__file__), "--sandbox"],
                input=src.encode("utf-8", "replace"),
                capture_output=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as e:
            return (e.stdout or b"").decode("utf-8", "replace") + "\n-- timeout"
        if r.returncode:
            err = r.stderr.decode("utf-8", "replace").strip().splitlines()
            return "-- sandbox failed: " + (err[-1][:200] if err else "no output")
        return r.stdout.decode("utf-8", "replace")
    finally:
        _SANDBOX_SLOTS.release()

def sandbox_child():
    """Child process entry: reads lua source from stdin, runs in lupa, writes log."""
    code = sys.stdin.buffer.read().decode("latin-1")
    try:
        from lupa.lua51 import LuaRuntime
    except ImportError:
        sys.stdout.write("-- sandbox engine unavailable (lupa not installed)\n")
        return
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    except Exception:
        pass
    if code.lstrip().startswith("\x1b"):
        sys.stdout.write("-- bytecode blocked\n")
        return
    lua = LuaRuntime(encoding="latin-1", register_eval=False, register_builtins=False,
                     unpack_returned_tuples=True)
    try:
        out = lua.execute(LUA_SANDBOX, code)
        sys.stdout.buffer.write(str(out).encode("latin-1", "replace"))
    except Exception as e:
        sys.stdout.write(f"-- sandbox error: {e}\n")

# ============================================================ JOBS
_jobs_lock = threading.RLock()
MAX_JOBS = 5

def create_job(user_id, kind, ip):
    jid = secrets.token_urlsafe(16)
    with db() as c:
        c.execute("""INSERT INTO jobs(id,user_id,kind,start,ip) VALUES(?,?,?,?,?)""",
                  (jid, user_id, kind, now(), ip))
    return jid

def get_job(jid):
    with db() as c:
        r = c.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
    return dict(r) if r else None

def update_job(jid, **kw):
    if not kw: return
    cols = ", ".join(f"{k}=?" for k in kw)
    with db() as c:
        c.execute(f"UPDATE jobs SET {cols} WHERE id=?", (*kw.values(), jid))

def run_deobf_job(jid, code, mode):
    try:
        update_job(jid, stage="بدء المعالجة", size=len(code))
        result = deobfuscate(code, mode)
        update_job(jid, stage="انتهى", code=result["code"], note=result["note"],
                   meta=json.dumps({"detected": result["detected"], "stages": result["stages"]}),
                   done=1)
    except Exception as e:
        update_job(jid, stage="خطأ", code=code, note=f"فشل: {e}", done=1)

def run_auth_job(jid, code):
    try:
        update_job(jid, stage="تحليل Auth", size=len(code))
        report = auth_analyze(code)
        update_job(jid, stage="انتهى", code=json.dumps(report, ensure_ascii=False),
                   note="تم التحليل", meta=json.dumps({"type": "auth_report"}), done=1)
    except Exception as e:
        update_job(jid, stage="خطأ", code="{}", note=f"فشل: {e}", done=1)

# ============================================================ ROUTES
def register_routes():

    @app.get("/")
    def home():
        return Response(HTML_UI, mimetype="text/html")

    @app.get("/health")
    def health():
        return jsonify(status="ok", version="3.0", db=os.path.exists(DB_PATH))

    @app.get("/metrics")
    def metrics():
        with db() as c:
            total = c.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            active = c.execute("SELECT COUNT(*) FROM jobs WHERE done=0").fetchone()[0]
            users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return jsonify(jobs_total=total, jobs_active=active, users=users,
                       slots_available=_SANDBOX_SLOTS._value, version="3.0")

    # ---------------- Auth ----------------
    @app.post("/api/register")
    def register():
        if rate_limited(): return jsonify(error="too many requests"), 429
        d = request.get_json(silent=True) or {}
        email = (d.get("email") or "").lower().strip()
        pw = d.get("password") or ""
        if not EMAIL_RE.match(email): return jsonify(error="invalid email"), 400
        if len(pw) < 8: return jsonify(error="password must be at least 8 chars"), 400
        with db() as c:
            if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                return jsonify(error="email already registered"), 409
            c.execute("INSERT INTO users(email,password_hash,role,plan,created) VALUES(?,?,'user','free',?)",
                      (email, generate_password_hash(pw), now()))
            uid = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()["id"]
        session["uid"] = uid
        audit(uid, "register", ip=request.remote_addr or "")
        return jsonify(ok=True, user={"id": uid, "email": email, "plan": "free", "role": "user"})

    @app.post("/api/login")
    def login():
        if rate_limited(): return jsonify(error="too many requests"), 429
        d = request.get_json(silent=True) or {}
        email = (d.get("email") or "").lower().strip()
        pw = d.get("password") or ""
        with db() as c:
            u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u or not check_password_hash(u["password_hash"], pw):
            return jsonify(error="invalid credentials"), 401
        session["uid"] = u["id"]
        with db() as c:
            c.execute("UPDATE users SET last_login=? WHERE id=?", (now(), u["id"]))
        audit(u["id"], "login", ip=request.remote_addr or "")
        return jsonify(ok=True, user={"id": u["id"], "email": u["email"],
                                       "plan": u["plan"], "role": u["role"]})

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/me")
    def me():
        u = current_user()
        if not u: return jsonify(user=None)
        plan = plan_of(u)
        return jsonify(user={
            "id": u["id"], "email": u["email"], "role": u["role"],
            "plan": u["plan"], "plan_label": plan["label"],
            "limits": {"max_bytes": plan["max_bytes"], "jobs_per_day": plan["jobs_per_day"]},
            "usage_today": {
                "deobf": get_usage(u["id"], "deobf"),
                "auth": get_usage(u["id"], "auth"),
                "dump": get_usage(u["id"], "dump"),
            }
        })

    # ---------------- Deobfuscate / Dump ----------------
    @app.post("/api/deobf")
    @login_required
    def api_deobf():
        if rate_limited(): return jsonify(error="too many requests"), 429
        u = g.user
        plan = plan_of(u)
        d = request.get_json(silent=True) or {}
        code = d.get("code")
        mode = d.get("mode", 7)
        if not isinstance(code, str) or not code.strip():
            return jsonify(error="code is required"), 400
        if len(code) > plan["max_bytes"]:
            return jsonify(error=f"input exceeds plan limit ({plan['max_bytes']} bytes)"), 413
        if get_usage(u["id"], "deobf") >= plan["jobs_per_day"]:
            return jsonify(error="daily limit reached for your plan"), 429
        bump_usage(u["id"], "deobf")
        jid = create_job(u["id"], "deobf", request.remote_addr or "")
        audit(u["id"], "deobf_start", f"mode={mode} size={len(code)}", request.remote_addr or "")
        threading.Thread(target=run_deobf_job, args=(jid, code, int(mode)), daemon=True).start()
        return jsonify(id=jid)

    @app.post("/api/dump")
    @login_required
    def api_dump():
        if rate_limited(): return jsonify(error="too many requests"), 429
        u = g.user
        plan = plan_of(u)
        d = request.get_json(silent=True) or {}
        code = d.get("code")
        if not isinstance(code, str) or not code.strip():
            return jsonify(error="code is required"), 400
        if len(code) > plan["max_bytes"]:
            return jsonify(error=f"input exceeds plan limit ({plan['max_bytes']} bytes)"), 413
        if get_usage(u["id"], "dump") >= plan["jobs_per_day"]:
            return jsonify(error="daily dump limit reached"), 429
        bump_usage(u["id"], "dump")
        jid = create_job(u["id"], "dump", request.remote_addr or "")
        threading.Thread(target=run_deobf_job, args=(jid, code, 7), daemon=True).start()
        return jsonify(id=jid)

    @app.post("/api/auth-analyze")
    @login_required
    def api_auth():
        if rate_limited(): return jsonify(error="too many requests"), 429
        u = g.user
        plan = plan_of(u)
        d = request.get_json(silent=True) or {}
        code = d.get("code")
        if not isinstance(code, str) or not code.strip():
            return jsonify(error="code is required"), 400
        if len(code) > plan["max_bytes"]:
            return jsonify(error=f"input exceeds plan limit ({plan['max_bytes']} bytes)"), 413
        if get_usage(u["id"], "auth") >= plan["jobs_per_day"]:
            return jsonify(error="daily auth limit reached"), 429
        bump_usage(u["id"], "auth")
        report = auth_analyze(code)  # fast enough to run sync
        audit(u["id"], "auth_analyze", f"size={len(code)}", request.remote_addr or "")
        return jsonify(report=report)

    # ---------------- Job API ----------------
    @app.get("/api/jobs/<jid>")
    @login_required
    def api_job(jid):
        job = get_job(jid)
        if not job: return jsonify(error="not found"), 404
        if job["user_id"] != g.user["id"] and g.user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return jsonify(job=_job_view(job))

    @app.get("/api/jobs/<jid>/stream")
    @login_required
    def api_job_stream(jid):
        job = get_job(jid)
        if not job: return jsonify(error="not found"), 404
        if job["user_id"] != g.user["id"] and g.user["role"] != "admin":
            return jsonify(error="forbidden"), 403

        def gen():
            while True:
                j = get_job(jid)
                if not j:
                    yield f"data: {json.dumps({'error': 'gone'})}\n\n"; break
                payload = _job_view(j, with_code=bool(j["done"]))
                yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                if j["done"]: break
                time.sleep(0.8)
        return Response(stream_with_context(gen()), mimetype="text/event-stream")

    @app.delete("/api/jobs/<jid>")
    @login_required
    def api_job_delete(jid):
        job = get_job(jid)
        if not job: return jsonify(ok=True)
        if job["user_id"] != g.user["id"] and g.user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        update_job(jid, stop=1)
        return jsonify(ok=True)

    @app.get("/api/jobs")
    @login_required
    def api_jobs_list():
        with db() as c:
            rows = c.execute(
                "SELECT id,kind,start,done,size,stage,note FROM jobs WHERE user_id=? ORDER BY start DESC LIMIT 100",
                (g.user["id"],)).fetchall()
        return jsonify(jobs=[dict(r) for r in rows])

    # ---------------- Admin ----------------
    @app.get("/api/admin/users")
    @admin_required
    def admin_users():
        with db() as c:
            rows = c.execute(
                "SELECT id,email,role,plan,created,last_login FROM users ORDER BY created DESC LIMIT 500"
            ).fetchall()
        return jsonify(users=[dict(r) for r in rows])

    @app.post("/api/admin/users/<int:uid>/plan")
    @admin_required
    def admin_set_plan(uid):
        d = request.get_json(silent=True) or {}
        plan = d.get("plan")
        if plan not in PLANS: return jsonify(error="invalid plan"), 400
        with db() as c:
            c.execute("UPDATE users SET plan=? WHERE id=?", (plan, uid))
        audit(g.user["id"], "admin_set_plan", f"uid={uid} plan={plan}", request.remote_addr or "")
        return jsonify(ok=True)

    @app.get("/api/admin/stats")
    @admin_required
    def admin_stats():
        with db() as c:
            users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            jobs = c.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            recent = c.execute("SELECT COUNT(*) FROM jobs WHERE start > ?", (now() - 86400,)).fetchone()[0]
            by_plan = [dict(r) for r in c.execute(
                "SELECT plan, COUNT(*) as n FROM users GROUP BY plan").fetchall()]
        return jsonify(users=users, jobs=jobs, jobs_24h=recent, by_plan=by_plan)

def _job_view(j, with_code=False):
    v = {
        "id": j["id"], "kind": j["kind"], "done": bool(j["done"]),
        "size": j["size"], "stage": j["stage"] or "",
        "seconds": int(now() - j["start"]),
        "note": j["note"],
    }
    if with_code: v["code"] = j["code"]
    if j.get("meta"):
        try: v["meta"] = json.loads(j["meta"])
        except Exception: pass
    return v

# ============================================================ HTML UI
HTML_UI = r"""<!doctype html>
<html lang="ar" dir="rtl" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MARAWAN DEOBF v3.0</title>
<style>
:root[data-theme="dark"]{--bg:#0d0a1a;--surface:#151228;--surface2:#1d1934;--border:#2a2347;--ink:#f4f0ff;--dim:#a89cc8;--hi:#7cf5d0;--accent:#ff5d8f;--warn:#ffb347;--ok:#4ade80;--err:#f87171;--mono:'JetBrains Mono','Fira Code',Consolas,monospace;--sans:'Inter',system-ui,Tahoma,sans-serif}
:root[data-theme="light"]{--bg:#f6f4ff;--surface:#ffffff;--surface2:#f0ecff;--border:#d6cff5;--ink:#1a1535;--dim:#5a5278;--hi:#0e7a5c;--accent:#d92668;--warn:#b86c00;--ok:#15803d;--err:#b91c1c}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--ink);font-family:var(--sans);height:100%}
body{display:flex;flex-direction:column}
a{color:var(--hi)}
button,input,textarea,select{font-family:inherit;color:inherit}
button{cursor:pointer;border:1px solid var(--border);background:var(--surface2);color:var(--ink);padding:.55rem 1rem;border-radius:.5rem;font-weight:600;transition:all .15s}
button:hover{background:var(--border)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover{filter:brightness(1.1)}
button:disabled{opacity:.5;cursor:not-allowed}
input[type=text],input[type=email],input[type=password],textarea,select{background:var(--surface2);border:1px solid var(--border);border-radius:.5rem;padding:.6rem .9rem;width:100%}
textarea{font-family:var(--mono);font-size:.8rem;line-height:1.5;resize:vertical;min-height:200px}
input:focus,textarea:focus{outline:2px solid var(--hi);border-color:var(--hi)}

.topbar{display:flex;align-items:center;justify-content:space-between;padding:.75rem 1.25rem;background:var(--surface);border-bottom:1px solid var(--border);gap:1rem;flex-wrap:wrap}
.brand{font-weight:900;font-size:1.1rem;letter-spacing:.05em;color:var(--hi);display:flex;align-items:center;gap:.5rem}
.brand::before{content:"◆";color:var(--accent)}
.topbar-controls{display:flex;gap:.5rem;align-items:center}
.user-chip{background:var(--surface2);border:1px solid var(--border);border-radius:999px;padding:.35rem .9rem;font-size:.8rem;display:flex;gap:.5rem;align-items:center}

.tabs{display:flex;gap:.25rem;padding:0 1rem;background:var(--surface);border-bottom:1px solid var(--border);overflow-x:auto}
.tab{padding:.75rem 1.1rem;border:none;background:transparent;border-bottom:2px solid transparent;border-radius:0;color:var(--dim);white-space:nowrap}
.tab.active{color:var(--hi);border-bottom-color:var(--hi)}
.tab:hover{background:var(--surface2);color:var(--ink)}

main{flex:1;overflow:auto;padding:1.25rem;max-width:1600px;margin:0 auto;width:100%}
.view{display:none}
.view.active{display:block}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:.75rem;padding:1rem;margin-bottom:1rem}
.panel h2{font-size:1rem;margin-bottom:.75rem;color:var(--hi);text-transform:uppercase;letter-spacing:.05em}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:1rem}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}

.action-row{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.75rem}
.mode-row{display:flex;gap:.75rem;align-items:center;margin:.5rem 0}
.mode-row label{font-size:.85rem;color:var(--dim);white-space:nowrap}
.mode-row select{flex:1}

.stages{display:flex;gap:.35rem;flex-wrap:wrap;margin-top:.5rem}
.stage-chip{padding:.2rem .55rem;font-size:.7rem;border-radius:999px;background:var(--surface2);border:1px solid var(--border)}
.stage-chip.ok{border-color:var(--ok);color:var(--ok)}
.stage-chip.fail{border-color:var(--err);color:var(--err)}

.notice{padding:.6rem .9rem;border-radius:.5rem;margin:.5rem 0;font-size:.85rem;border:1px solid var(--border)}
.notice.err{border-color:var(--err);color:var(--err);background:rgba(248,113,113,.08)}
.notice.ok{border-color:var(--ok);color:var(--ok);background:rgba(74,222,128,.08)}
.notice.info{border-color:var(--hi);color:var(--hi);background:rgba(124,245,208,.06)}

.auth-panel{max-width:420px;margin:4rem auto;padding:2rem}
.auth-panel h1{text-align:center;font-size:1.5rem;color:var(--hi);margin-bottom:1rem}
.auth-panel .field{margin-bottom:.75rem}
.auth-panel .field label{display:block;font-size:.8rem;color:var(--dim);margin-bottom:.25rem}
.auth-switch{text-align:center;font-size:.85rem;margin-top:1rem;color:var(--dim)}

.job-list{display:flex;flex-direction:column;gap:.5rem}
.job{display:flex;justify-content:space-between;align-items:center;padding:.6rem .9rem;background:var(--surface2);border-radius:.5rem;font-size:.85rem;gap:.75rem;flex-wrap:wrap}
.job .badge{padding:.15rem .55rem;font-size:.7rem;border-radius:999px;background:var(--border)}
.job .badge.done{background:var(--ok);color:#000}
.job .badge.active{background:var(--warn);color:#000}

.report-section{margin-bottom:1rem}
.report-section h3{font-size:.9rem;color:var(--hi);margin-bottom:.5rem}
.report-section ul{list-style:none;padding:0}
.report-section li{padding:.35rem .6rem;background:var(--surface2);border-radius:.35rem;margin-bottom:.25rem;font-size:.8rem;font-family:var(--mono);word-break:break-word}
.kv{display:grid;grid-template-columns:auto 1fr;gap:.35rem .75rem;font-size:.85rem}
.kv .k{color:var(--dim)}
code{font-family:var(--mono);font-size:.8rem;background:var(--surface2);padding:.1rem .35rem;border-radius:.25rem}

.modal-backdrop{position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;z-index:100;padding:1rem}
.modal{background:var(--surface);border:1px solid var(--border);border-radius:1rem;padding:1.5rem;max-width:600px;width:100%;max-height:90vh;overflow:auto}
.modal h2{color:var(--hi);margin-bottom:1rem;font-size:1.1rem}

.small{font-size:.75rem;color:var(--dim)}
.spinner{display:inline-block;width:1rem;height:1rem;border:2px solid var(--border);border-top-color:var(--hi);border-radius:50%;animation:spin .8s linear infinite;vertical-align:middle;margin-right:.35rem}
@keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>

<div id="app">
  <div class="topbar">
    <div class="brand">MARAWAN DEOBF <span class="small">v3.0</span></div>
    <div class="topbar-controls">
      <button id="theme-btn" title="Theme">◐</button>
      <button id="lang-btn" title="Language">EN</button>
      <div id="user-chip" class="user-chip" hidden>
        <span id="chip-email"></span>
        <span id="chip-plan" class="small"></span>
        <button id="logout-btn" style="padding:.15rem .5rem;font-size:.75rem">✕</button>
      </div>
    </div>
  </div>

  <nav id="tabs" class="tabs" hidden>
    <button class="tab active" data-tab="deobf">🔓 Deobfuscate</button>
    <button class="tab" data-tab="auth">🔐 Auth Analyzer</button>
    <button class="tab" data-tab="dashboard">📊 Dashboard</button>
    <button class="tab" data-tab="admin" id="tab-admin" hidden>⚙️ Admin</button>
  </nav>

  <main>
    <section id="view-auth" class="view">
      <div class="panel auth-panel">
        <h1>MARAWAN DEOBF</h1>
        <p class="small" style="text-align:center;margin-bottom:1.25rem">Professional Lua/Luau Deobfuscation Platform</p>

        <div id="login-form">
          <div class="field"><label>Email</label><input type="email" id="l-email" autocomplete="email"></div>
          <div class="field"><label>Password</label><input type="password" id="l-password" autocomplete="current-password"></div>
          <button class="primary" id="login-btn" style="width:100%">Login</button>
          <p class="auth-switch">No account? <a href="#" id="to-register">Register</a></p>
        </div>

        <div id="register-form" hidden>
          <div class="field"><label>Email</label><input type="email" id="r-email" autocomplete="email"></div>
          <div class="field"><label>Password (min 8 chars)</label><input type="password" id="r-password" autocomplete="new-password"></div>
          <button class="primary" id="register-btn" style="width:100%">Register</button>
          <p class="auth-switch">Already have one? <a href="#" id="to-login">Login</a></p>
        </div>

        <div id="auth-msg"></div>
      </div>
    </section>

    <section id="view-deobf" class="view">
      <div class="panel">
        <h2>🔓 Lua/Luau Deobfuscator</h2>
        <div class="grid2">
          <div>
            <textarea id="deobf-input" placeholder="Paste Lua/Luau code here..." spellcheck="false"></textarea>
            <div class="action-row">
              <button id="deobf-run" class="primary">Deobfuscate</button>
              <button id="deobf-dump">Aggressive Dump</button>
              <button id="deobf-clear">Clear</button>
              <span id="deobf-input-info" class="small" style="margin-left:auto;align-self:center"></span>
            </div>
            <div class="mode-row">
              <label>Mode:</label>
              <select id="deobf-mode">
                <option value="7">Full & Clean (Best)</option>
                <option value="0">Auto</option>
                <option value="5">Sandbox + Log</option>
                <option value="4">Static Only</option>
                <option value="2">Quick Clean</option>
              </select>
            </div>
            <div id="deobf-progress"></div>
            <div id="deobf-stages" class="stages"></div>
          </div>
          <div>
            <textarea id="deobf-output" readonly placeholder="Result appears here..." spellcheck="false"></textarea>
            <div class="action-row">
              <button id="deobf-copy">Copy</button>
              <button id="deobf-download">Download</button>
            </div>
            <div id="deobf-note" class="small" style="margin-top:.5rem"></div>
          </div>
        </div>
      </div>
    </section>

    <section id="view-auth" class="view" data-view="auth">
      <div class="panel">
        <h2>🔐 MARAWAN AUTH ANALYZER</h2>
        <p class="small" style="margin-bottom:.75rem">Detect and analyze authentication, licensing, HWID, token, and session patterns in Lua/Luau scripts. Analysis is static and non-invasive.</p>
        <div class="grid2">
          <div>
            <textarea id="auth-input" placeholder="Paste Lua/Luau script..." spellcheck="false"></textarea>
            <div class="action-row">
              <button id="auth-run" class="primary">Analyze Auth</button>
              <button id="auth-clear">Clear</button>
            </div>
          </div>
          <div>
            <div id="auth-report" style="max-height:60vh;overflow:auto"></div>
            <div class="action-row">
              <button id="auth-copy">Copy JSON</button>
              <button id="auth-download">Download JSON</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="view-dashboard" class="view">
      <div class="panel">
        <h2>📊 Dashboard</h2>
        <div id="dash-stats" class="kv" style="margin-bottom:1rem"></div>
        <h3 style="font-size:.9rem;color:var(--hi);margin:.75rem 0 .5rem">Recent Jobs</h3>
        <div id="dash-jobs" class="job-list"></div>
      </div>
    </section>

    <section id="view-admin" class="view">
      <div class="panel">
        <h2>⚙️ Admin</h2>
        <div id="admin-stats" class="kv" style="margin-bottom:1rem"></div>
        <h3 style="font-size:.9rem;color:var(--hi);margin:.75rem 0 .5rem">Users</h3>
        <div id="admin-users" class="job-list"></div>
      </div>
    </section>
  </main>
</div>

<script>
const $ = id => document.getElementById(id);
const API = '/api';

// ---- Theme + lang ----
const themeKey = 'marawan_theme';
const langKey = 'marawan_lang';
document.documentElement.dataset.theme = localStorage.getItem(themeKey) || 'dark';
function toggleTheme(){
  const cur = document.documentElement.dataset.theme;
  const nxt = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = nxt;
  localStorage.setItem(themeKey, nxt);
}
$('theme-btn').onclick = toggleTheme;

let LANG = localStorage.getItem(langKey) || 'en';
function applyLang(){
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === 'ar' ? 'rtl' : 'ltr';
  $('lang-btn').textContent = LANG === 'ar' ? 'EN' : 'AR';
}
$('lang-btn').onclick = () => { LANG = LANG === 'ar' ? 'en' : 'ar'; localStorage.setItem(langKey, LANG); applyLang(); };
applyLang();

// ---- API helper ----
async function api(path, opts={}){
  const r = await fetch(path, {
    method: opts.method || 'GET',
    headers: {'Content-Type': 'application/json', ...(opts.headers || {})},
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  let data = null;
  try { data = await r.json(); } catch(e){}
  if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
  return data;
}

// ---- State ----
let USER = null;
let currentJobId = null;
let currentEventSource = null;

// ---- Bootstrap ----
async function bootstrap(){
  try {
    const me = await api(API + '/me');
    USER = me.user;
  } catch(e){ USER = null; }
  if (USER) { showApp(); } else { showAuth(); }
}

function showAuth(){
  $('tabs').hidden = true;
  $('user-chip').hidden = true;
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.querySelector('.view').classList.add('active'); // first = auth login
  $('view-auth').classList.add('active');
}

function showApp(){
  $('tabs').hidden = false;
  $('user-chip').hidden = false;
  $('chip-email').textContent = USER.email;
  $('chip-plan').textContent = '· ' + USER.plan_label;
  $('tab-admin').hidden = USER.role !== 'admin';
  switchTab('deobf');
}

function switchTab(name){
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('main .view').forEach(v => v.classList.remove('active'));
  const el = document.querySelector(`.view[data-view="${name}"]`) || $('view-' + name);
  if (el) el.classList.add('active');
  if (name === 'dashboard') loadDashboard();
  if (name === 'admin') loadAdmin();
}

document.querySelectorAll('.tab').forEach(t => t.onclick = () => switchTab(t.dataset.tab));

// ---- Auth ----
$('to-register').onclick = e => { e.preventDefault(); $('login-form').hidden = true; $('register-form').hidden = false; };
$('to-login').onclick = e => { e.preventDefault(); $('register-form').hidden = true; $('login-form').hidden = false; };

$('login-btn').onclick = async () => {
  $('auth-msg').innerHTML = '';
  try {
    const r = await api(API + '/login', {method: 'POST', body: {
      email: $('l-email').value, password: $('l-password').value
    }});
    USER = r.user;
    USER.plan_label = {free:'Free',pro:'Pro',business:'Business'}[USER.plan] || USER.plan;
    showApp();
  } catch(e){ $('auth-msg').innerHTML = `<div class="notice err">${e.message}</div>`; }
};

$('register-btn').onclick = async () => {
  $('auth-msg').innerHTML = '';
  try {
    const r = await api(API + '/register', {method: 'POST', body: {
      email: $('r-email').value, password: $('r-password').value
    }});
    USER = r.user;
    USER.plan_label = 'Free';
    showApp();
  } catch(e){ $('auth-msg').innerHTML = `<div class="notice err">${e.message}</div>`; }
};

$('logout-btn').onclick = async () => {
  await api(API + '/logout', {method: 'POST'});
  USER = null; showAuth();
};

// ---- Deobfuscate ----
$('deobf-input').addEventListener('input', () => {
  $('deobf-input-info').textContent = $('deobf-input').value.length.toLocaleString() + ' chars';
});
$('deobf-clear').onclick = () => { $('deobf-input').value = ''; $('deobf-output').value = ''; $('deobf-note').textContent = ''; $('deobf-stages').innerHTML = ''; $('deobf-progress').innerHTML = ''; };

$('deobf-copy').onclick = async () => {
  try { await navigator.clipboard.writeText($('deobf-output').value); }
  catch(e){ $('deobf-output').select(); document.execCommand('copy'); }
};
$('deobf-download').onclick = () => {
  const blob = new Blob([$('deobf-output').value], {type:'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = 'result.lua'; a.click();
  URL.revokeObjectURL(a.href);
};

$('deobf-run').onclick = () => runDeobf(false);
$('deobf-dump').onclick = () => runDeobf(true);

async function runDeobf(isDump){
  if (currentEventSource) { currentEventSource.close(); currentEventSource = null; }
  $('deobf-output').value = ''; $('deobf-note').textContent = ''; $('deobf-stages').innerHTML = '';
  const code = $('deobf-input').value;
  if (!code.trim()) return $('deobf-progress').innerHTML = '<div class="notice err">Paste code first</div>';
  $('deobf-progress').innerHTML = '<div class="notice info"><span class="spinner"></span> Processing...</div>';
  const mode = +$('deobf-mode').value;
  try {
    const endpoint = isDump ? '/dump' : '/deobf';
    const r = await api(API + endpoint, {method:'POST', body: {code, mode}});
    watchJob(r.id, true);
  } catch(e){
    $('deobf-progress').innerHTML = `<div class="notice err">${e.message}</div>`;
  }
}

function watchJob(jid, isDeobf){
  currentJobId = jid;
  const es = new EventSource(API + '/jobs/' + jid + '/stream');
  currentEventSource = es;
  es.onmessage = ev => {
    const d = JSON.parse(ev.data);
    if (d.error) { es.close(); $('deobf-progress').innerHTML = `<div class="notice err">${d.error}</div>`; return; }
    $('deobf-progress').innerHTML = `<div class="notice info"><span class="spinner"></span> ${d.stage || 'working'} · ${d.seconds}s · ${Math.round(d.size/1024)}KB</div>`;
    if (d.done) {
      es.close(); currentEventSource = null;
      $('deobf-progress').innerHTML = '';
      if (isDeobf) {
        $('deobf-output').value = d.code || '';
        $('deobf-note').textContent = d.note || 'done';
        if (d.meta && d.meta.stages) {
          $('deobf-stages').innerHTML = d.meta.stages.map(s =>
            `<span class="stage-chip ${s.ok ? 'ok' : 'fail'}">${s.ok ? '✓' : '✗'} ${s.name} (${s.ms}ms)</span>`
          ).join('');
        }
      } else {
        $('deobf-output').value = d.code || '';
        $('deobf-note').textContent = d.note || '';
      }
    }
  };
  es.onerror = () => { es.close(); currentEventSource = null; };
}

// ---- Auth Analyzer ----
$('auth-clear').onclick = () => { $('auth-input').value = ''; $('auth-report').innerHTML = ''; };

$('auth-run').onclick = async () => {
  const code = $('auth-input').value;
  if (!code.trim()) return $('auth-report').innerHTML = '<div class="notice err">Paste script first</div>';
  $('auth-report').innerHTML = '<div class="notice info"><span class="spinner"></span> Analyzing...</div>';
  try {
    const r = await api(API + '/auth-analyze', {method:'POST', body:{code}});
    renderAuthReport(r.report);
  } catch(e){
    $('auth-report').innerHTML = `<div class="notice err">${e.message}</div>`;
  }
};

$('auth-copy').onclick = async () => {
  try { await navigator.clipboard.writeText(JSON.stringify(window._lastAuthReport || {}, null, 2)); }
  catch(e){}
};
$('auth-download').onclick = () => {
  const blob = new Blob([JSON.stringify(window._lastAuthReport || {}, null, 2)], {type:'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = 'auth-report.json'; a.click();
  URL.revokeObjectURL(a.href);
};

function renderAuthReport(rep){
  window._lastAuthReport = rep;
  const h = [];
  h.push('<div class="report-section"><h3>Detected System</h3>');
  if (rep.detected_system.length) {
    h.push('<ul>' + rep.detected_system.map(s => `<li>${escapeHtml(s)}</li>`).join('') + '</ul>');
  } else {
    h.push('<div class="small">No auth system patterns detected.</div>');
  }
  h.push('</div>');

  if (rep.endpoints.length) {
    h.push('<div class="report-section"><h3>Endpoints (' + rep.endpoints.length + ')</h3><ul>');
    rep.endpoints.forEach(e => {
      h.push(`<li><b>${escapeHtml(e.method)}</b> ${escapeHtml(e.url)} <span class="small">(line ${e.line})</span></li>`);
    });
    h.push('</ul></div>');
  }

  if (rep.functions.length) {
    h.push('<div class="report-section"><h3>Auth Functions (' + rep.functions.length + ')</h3><ul>');
    rep.functions.forEach(f => {
      h.push(`<li><code>${escapeHtml(f.name)}</code> <span class="small">line ${f.line} · ${escapeHtml(f.role)}</span></li>`);
    });
    h.push('</ul></div>');
  }

  if (rep.variables.length) {
    h.push('<div class="report-section"><h3>Auth Variables (' + rep.variables.length + ')</h3><ul>');
    rep.variables.slice(0, 30).forEach(v => {
      h.push(`<li><code>${escapeHtml(v.name)}</code> = <span class="small">${escapeHtml(v.value_preview)}</span> <span class="small">(line ${v.line} · ${escapeHtml(v.kind)})</span></li>`);
    });
    h.push('</ul></div>');
  }

  if (rep.sequence.length) {
    h.push('<div class="report-section"><h3>Analysis Sequence</h3><ul>');
    rep.sequence.slice(0, 25).forEach(s => h.push(`<li>${escapeHtml(s)}</li>`));
    h.push('</ul></div>');
  }

  h.push('<div class="report-section"><h3>Security Assessment</h3><ul>');
  rep.security_notes.forEach(n => h.push(`<li>${escapeHtml(n)}</li>`));
  h.push('</ul></div>');

  if (rep.limitations.length) {
    h.push('<div class="report-section"><h3>Limitations</h3><ul>');
    rep.limitations.forEach(l => h.push(`<li>${escapeHtml(l)}</li>`));
    h.push('</ul></div>');
  }
  $('auth-report').innerHTML = h.join('');
}

function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// ---- Dashboard ----
async function loadDashboard(){
  try {
    const me = await api(API + '/me');
    const u = me.user;
    $('dash-stats').innerHTML = `
      <div class="k">Plan</div><div>${escapeHtml(u.plan_label)}</div>
      <div class="k">Max input</div><div>${(u.limits.max_bytes/1024).toFixed(0)} KB</div>
      <div class="k">Daily limit</div><div>${u.limits.jobs_per_day}</div>
      <div class="k">Used today</div><div>deobf: ${u.usage_today.deobf} · auth: ${u.usage_today.auth} · dump: ${u.usage_today.dump}</div>
    `;
    const r = await api(API + '/jobs');
    if (!r.jobs.length) {
      $('dash-jobs').innerHTML = '<div class="small">No jobs yet.</div>';
    } else {
      $('dash-jobs').innerHTML = r.jobs.map(j => `
        <div class="job">
          <span><code>${j.kind}</code> · ${new Date(j.start * 1000).toLocaleString()}</span>
          <span class="badge ${j.done ? 'done' : 'active'}">${j.done ? 'done' : j.stage || 'running'}</span>
          <span class="small">${Math.round(j.size/1024)}KB</span>
        </div>
      `).join('');
    }
  } catch(e){
    $('dash-stats').innerHTML = `<div class="notice err">${e.message}</div>`;
  }
}

// ---- Admin ----
async function loadAdmin(){
  try {
    const s = await api(API + '/admin/stats');
    $('admin-stats').innerHTML = `
      <div class="k">Users</div><div>${s.users}</div>
      <div class="k">Total jobs</div><div>${s.jobs}</div>
      <div class="k">Jobs (24h)</div><div>${s.jobs_24h}</div>
      <div class="k">By plan</div><div>${s.by_plan.map(p => `${p.plan}: ${p.n}`).join(' · ')}</div>
    `;
    const u = await api(API + '/admin/users');
    $('admin-users').innerHTML = u.users.map(x => `
      <div class="job">
        <span>${escapeHtml(x.email)}</span>
        <span class="badge">${escapeHtml(x.role)}</span>
        <span class="badge">${escapeHtml(x.plan)}</span>
      </div>
    `).join('');
  } catch(e){
    $('admin-stats').innerHTML = `<div class="notice err">${e.message}</div>`;
  }
}

// ---- Start ----
bootstrap();
</script>
</body>
</html>
"""

# ============================================================ MAIN
def create_app():
    init_db()
    bootstrap_admin()
    register_routes()
    return app

if __name__ == "__main__":
    if "--sandbox" in sys.argv:
        sandbox_child()
    else:
        create_app()
        app.run(host="0.0.0.0", port=PORT, debug=(ENV == "development"))
