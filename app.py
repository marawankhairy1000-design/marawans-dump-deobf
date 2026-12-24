"""MARAWAN DEOBF WEBSITE v1.7 — Full aggressive Lua/Luau deobfuscator.
- 5-strategy aggressive dump (static ×4 + sandbox 180s + deeper + bytecode + strings + links depth 3)
- Never fails: falls back to original source + full diagnostic report
- SLOTS-limited sandbox (max 2 concurrent), cancellable, isolated subprocess
- Luau → Lua transpiler (if-expressions, continue→goto, types, interpolation)
- Endpoints: /, /api, /dump, /dump/<id>, /test
"""
import base64, codecs, hashlib, http.client, time, ipaddress, os, re, subprocess, sys, threading, urllib.parse, secrets, tempfile
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import Flask, request, jsonify, Response

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
SLOTS = threading.BoundedSemaphore(2)
LOCK = threading.Lock()
HITS = {}
JOBS = {}
CACHE = {}
DUMP_LIMIT = 20 * 60
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


class JobCancelled(Exception):
    pass


# ============================================================
# TOKENIZER + UNESCAPE
# ============================================================
TOKEN = re.compile(r'''
 (?P<com>--\[(?P<ce>=*)\[.*?\](?P=ce)\]|--[^\n]*)
|(?P<long>\[(?P<le>=*)\[.*?\](?P=le)\])
|(?P<str>"(?:\\z\s*|\\.|[^"\\\n])*"|'(?:\\z\s*|\\.|[^'\\\n])*')
|(?P<raw>`(?:\\.|[^`\\])*`)
|(?P<num>0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*\.?[\d_]*|\.\d+)(?:[eE][+-]?\d+)?)
|(?P<name>[A-Za-z_]\w*)
|(?P<sym>\.\.\.|\.\.=|//=|\.\.|==|~=|<=|>=|::|->|//|<<|>>|[-+*/%^]=|\S)
''', re.S | re.X)

ESC = {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'f': '\f', 'v': '\v',
       '\\': '\\', '"': '"', "'": "'", '\n': '\n'}


def unescape(body):
    def rep(m):
        e = m.group(1)
        if e[0] == 'x' and len(e) == 3:
            return chr(int(e[1:], 16))
        if e[0] == 'u' and len(e) > 1:
            return chr(min(int(e[2:-1], 16), 0x10FFFF)).encode('utf-8', 'replace').decode('latin-1')
        if e[0].isdigit():
            return chr(int(e) & 255)
        if e[0] == 'z':
            return ''
        return ESC.get(e, '\\' + e)
    return re.sub(r'\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|\d{1,3}|z\s*|.)', rep, body, flags=re.S)


def lex(src):
    out = []
    for m in TOKEN.finditer(src):
        k, v = m.lastgroup, m.group()
        if k == 'com':
            continue
        if k == 'str':
            out.append(('str', unescape(v[1:-1])))
        elif k == 'long':
            n = len(m.group('le')) + 2
            out.append(('str', v[n:-n].removeprefix('\n')))
        else:
            out.append((k, v))
    return out


def quote(s):
    try:
        text = s.encode('latin-1').decode('utf-8')
    except UnicodeError:
        text = s
    r = {'\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t'}
    return '"' + ''.join(r.get(c) or (c if c.isprintable() else '\\%03d' % (ord(c) & 255)) for c in text) + '"'


def number(v):
    v = v.replace('_', '')
    if v[:2].lower() in ('0x', '0b'):
        return int(v, 0)
    return float(v) if any(c in v for c in '.eE') else int(v)


ARITH = {'+', '-', '*', '/', '%', '^', '//'}


# ============================================================
# STATIC FOLDING PASSES
# ============================================================
def fold_numbers(t):
    before = {None, '(', ',', '[', '{', '=', ';', 'return', 'and', 'or', 'then', 'do', 'else',
              '==', '~=', '<', '>', '<=', '>=', '..', 'if', 'while', 'elseif', 'until', 'in'}
    after = {None, ')', ',', ']', '}', ';', 'and', 'or', 'then', 'do', 'end', 'else', 'elseif',
             'until', '==', '~=', '<', '>', '<=', '>=', '..'}

    def sym(i):
        return t[i][1] if i < len(t) and t[i][0] != 'str' else None

    def chain(i, ops, sub, depth):
        v, i = sub(i, depth)
        while sym(i) in ops:
            op = sym(i)
            r, i = sub(i + 1, depth)
            if op == '+': v += r
            elif op == '-': v -= r
            elif op == '*': v *= r
            elif op == '/': v /= r
            elif op == '//': v //= r
            else: v %= r
            if abs(v) >= 2 ** 53:
                raise ValueError
        return v, i

    def add(i, d): return chain(i, ('+', '-'), mul, d)
    def mul(i, d): return chain(i, ('*', '/', '//', '%'), unary, d)

    def unary(i, d):
        if d > 60:
            raise ValueError
        if sym(i) == '-':
            v, i = unary(i + 1, d + 1)
            return -v, i
        v, i = atom(i, d)
        if sym(i) == '^':
            e, i = unary(i + 1, d + 1)
            if abs(e) > 64 or abs(v) > 1e6:
                raise ValueError
            v = v ** e
            if isinstance(v, complex) or abs(v) >= 2 ** 53:
                raise ValueError
        return v, i

    def atom(i, d):
        if sym(i) == '(':
            v, i = add(i + 1, d + 1)
            if sym(i) != ')':
                raise ValueError
            return v, i + 1
        if i < len(t) and t[i][0] == 'num':
            return number(t[i][1]), i + 1
        raise ValueError

    out, i = [], 0
    while i < len(t):
        prev = None if not out else (out[-1][1] if out[-1][0] != 'str' else '"')
        if prev in before and (t[i][0] == 'num' or sym(i) in ('(', '-')):
            try:
                v, j = add(i, 0)
                nxt = None if j >= len(t) else (t[j][1] if t[j][0] != 'str' else '"')
                ends = nxt in after or (j < len(t) and t[j][0] == 'name')
                if j - i > 1 and ends and v == int(v):
                    v = int(v)
                    out += [('sym', '-'), ('num', str(-v))] if v < 0 else [('num', str(v))]
                    i = j
                    continue
            except (ValueError, ZeroDivisionError, OverflowError, RecursionError):
                pass
        out.append(t[i])
        i += 1
    return out


def evaluate(items):
    total, sign, term, op = 0, 1, items[0], None
    for op, n in zip(items[1::2], items[2::2]):
        if op == '*': term *= n
        elif op == '%': term %= n
        elif op in ('+', '-'):
            total += sign * term
            sign, term = (1 if op == '+' else -1), n
        else:
            raise ValueError('operator')
    return total + sign * term


def fold_string_ops(t):
    out, i = [], 0
    while i < len(t):
        w = [x[1] for x in t[i:i + 4]]
        if (len(w) == 4 and w[0] in ('string', 'math') and w[1] == '.'
                and w[3] == '(' and not (out and out[-1][1] in ('.', ':'))):
            j, args = i + 4, []
            while j + 1 < len(t) and t[j][0] in ('str', 'num'):
                args.append(t[j])
                j += 1
                if t[j][1] != ',':
                    break
                j += 1
            if args and j < len(t) and t[j][1] == ')':
                try:
                    v = [x[1] if x[0] == 'str' else number(x[1]) for x in args]
                    name, r = w[0] + '.' + w[2], None
                    if name == 'string.sub' and args[0][0] == 'str' and len(v) in (2, 3):
                        n = len(v[0])
                        a, b = v[1], v[2] if len(v) == 3 else -1
                        a = max(a + n + 1 if a < 0 else a, 1)
                        b = min(b + n + 1 if b < 0 else b, n)
                        r = ('str', v[0][a - 1:max(b, 0)])
                    elif name == 'string.len' and args[0][0] == 'str':
                        r = ('num', str(len(v[0])))
                    elif (name == 'string.rep' and len(v) == 2 and args[0][0] == 'str'
                          and 0 <= v[1] <= 1000 and len(v[0]) <= 1000):
                        r = ('str', v[0] * v[1])
                    elif (name in ('math.floor', 'math.ceil', 'math.abs') and len(v) == 1
                          and args[0][0] == 'num' and v[0] >= 0):
                        if name == 'math.abs':
                            r = args[0]
                        else:
                            r = ('num', str(int(v[0]) + (name == 'math.ceil' and v[0] != int(v[0]))))
                    if r:
                        out.append(r)
                        i = j + 1
                        continue
                except (ValueError, TypeError, OverflowError):
                    pass
        out.append(t[i])
        i += 1
    return out


def fold_math(t):
    bitops = {'bxor': lambda a, b: a ^ b, 'band': lambda a, b: a & b, 'bor': lambda a, b: a | b}
    plain = lambda x: x[0] == 'num' and re.fullmatch(r'\d{1,10}|0[xX][0-9a-fA-F]{1,8}', x[1])
    out, i = [], 0
    while i < len(t):
        w = t[i:i + 8]
        if (len(w) == 8 and w[0][1] == 'bit32' and w[1][1] == '.' and w[2][1] in bitops
                and w[3][1] == '(' and plain(w[4]) and w[5][1] == ',' and plain(w[6])
                and w[7][1] == ')' and not (out and out[-1][1] in ('.', ':'))):
            out.append(('num', str(bitops[w[2][1]](number(w[4][1]), number(w[6][1])) & 0xFFFFFFFF)))
            i += 8
            continue
        if out and out[-1][1] in ('(', ',', '[') and plain(t[i]):
            j = i + 1
            while (j - i < 30 and j + 1 < len(t)
                   and t[j][1] in ('+', '-', '*', '%') and plain(t[j + 1])):
                j += 2
            if j > i + 1 and j < len(t) and t[j][1] in (')', ',', ']'):
                try:
                    r = evaluate([number(x[1]) if x[0] == 'num' else x[1] for x in t[i:j]])
                    if 0 <= r < 2 ** 53:
                        out.append(('num', str(r)))
                        i = j
                        continue
                except ZeroDivisionError:
                    pass
        out.append(t[i])
        i += 1
    return out


def fold_table_concat(t):
    out, i = [], 0
    while i < len(t):
        if (i + 5 < len(t) and [x[1] for x in t[i:i + 4]] == ['table', '.', 'concat', '(']
                and t[i + 4][1] == '{' and not (out and out[-1][1] in ('.', ':'))):
            j, values, valid = i + 5, [], True
            while j < len(t) and t[j][1] != '}':
                if t[j][0] != 'str':
                    valid = False
                    break
                values.append(t[j][1])
                j += 1
                if j < len(t) and t[j][1] in (',', ';'):
                    j += 1
                    continue
                if j < len(t) and t[j][1] == '}':
                    break
                valid = False
                break
            if valid and j < len(t) and t[j][1] == '}':
                j += 1
                sep = ''
                if (j < len(t) and t[j][1] == ',' and j + 2 < len(t)
                        and t[j + 1][0] == 'str' and t[j + 2][1] == ')'):
                    sep = t[j + 1][1]
                    j += 3
                elif j < len(t) and t[j][1] == ')':
                    j += 1
                else:
                    out.append(t[i])
                    i += 1
                    continue
                out.append(('str', sep.join(values)))
                i = j
                continue
        out.append(t[i])
        i += 1
    return out


def fold_bit32(t):
    funcs = {'band': lambda a, b: a & b, 'bor': lambda a, b: a | b, 'bxor': lambda a, b: a ^ b}
    out, i = [], 0
    while i < len(t):
        if (i + 4 < len(t) and t[i][1] == 'bit32' and t[i + 1][1] == '.'
                and t[i + 2][1] in (*funcs, 'bnot', 'lshift', 'rshift')
                and t[i + 3][1] == '(' and not (out and out[-1][1] in ('.', ':'))):
            name, j, args, expect = t[i + 2][1], i + 4, [], True
            while j < len(t) and len(args) < 8:
                if t[j][0] != 'num':
                    expect = False
                    break
                try:
                    args.append(number(t[j][1]))
                except (ValueError, OverflowError):
                    expect = False
                    break
                j += 1
                if j < len(t) and t[j][1] == ',':
                    j += 1
                    continue
                break
            if expect and j < len(t) and t[j][1] == ')' and args:
                try:
                    if name in funcs and len(args) >= 2:
                        value = args[0]
                        for n in args[1:]:
                            value = funcs[name](value, n)
                    elif name == 'bnot' and len(args) == 1:
                        value = ~args[0]
                    elif name == 'lshift' and len(args) == 2:
                        value = args[0] << max(0, min(31, int(args[1])))
                    elif name == 'rshift' and len(args) == 2:
                        value = (args[0] & 0xFFFFFFFF) >> max(0, min(31, int(args[1])))
                    else:
                        value = None
                    if value is not None:
                        out.append(('num', str(value & 0xFFFFFFFF)))
                        i = j + 1
                        continue
                except (ValueError, TypeError, OverflowError):
                    pass
        out.append(t[i])
        i += 1
    return out


def fold_char(t):
    out, i = [], 0
    while i < len(t):
        if ([x[1] for x in t[i:i + 4]] == ['string', '.', 'char', '(']
                and not (out and out[-1][1] in ('.', ':'))):
            j, vals = i + 4, []
            while j + 1 < len(t) and t[j][0] == 'num':
                try:
                    n = number(t[j][1])
                except ValueError:
                    break
                if not (isinstance(n, int) and 0 <= n < 256):
                    break
                vals.append(chr(n))
                j += 1
                if t[j][1] != ',':
                    break
                j += 1
            if j < len(t) and t[j][1] == ')' and vals:
                out.append(('str', ''.join(vals)))
                i = j + 1
                continue
        out.append(t[i])
        i += 1
    return out


def fold_concat(t):
    out, i = [], 0
    while i < len(t):
        if (t[i][0] == 'str' and i + 2 < len(t) and t[i + 1][1] == '..' and t[i + 2][0] == 'str'
                and not (out and out[-1][1] in ARITH | {'#', 'not'})
                and not (i + 3 < len(t) and t[i + 3][1] in ARITH)):
            parts = [t[i][1], t[i + 2][1]]
            i += 3
            while (i + 1 < len(t) and t[i][1] == '..' and t[i + 1][0] == 'str'
                   and not (i + 2 < len(t) and t[i + 2][1] in ARITH)):
                parts.append(t[i + 1][1])
                i += 2
            out.append(('str', ''.join(parts)))
            continue
        out.append(t[i])
        i += 1
    return out


def inline_tables(t):
    for i in range(len(t) - 4):
        if not (t[i][1] == 'local' and t[i + 1][0] == 'name'
                and t[i + 2][1] == '=' and t[i + 3][1] == '{'):
            continue
        name, j, items = t[i + 1][1], i + 4, []
        while j + 1 < len(t) and t[j][0] == 'str':
            items.append(t[j])
            j += 1
            if t[j][1] not in (',', ';'):
                break
            j += 1
        if not items or j >= len(t) or t[j][1] != '}':
            continue
        uses = [k for k, x in enumerate(t) if x == ('name', name) and k != i + 1]

        def safe(k):
            return (j < k < len(t) - 3 and t[k + 1][1] == '['
                    and t[k + 2][0] == 'num' and t[k + 3][1] == ']'
                    and t[k + 2][1].isdigit() and 1 <= int(t[k + 2][1]) <= len(items)
                    and (k + 4 >= len(t) or t[k + 4][1] not in ('=', ',', '[', '.', ':', '(', '{'))
                    and t[k - 1][1] not in ('.', ':', '#'))

        if uses and all(safe(k) for k in uses):
            out, k, found = [], 0, set(uses)
            while k < len(t):
                if k in found:
                    out.append(items[int(t[k + 2][1]) - 1])
                    k += 4
                else:
                    out.append(t[k])
                    k += 1
            return out
    return t


JUNK = re.compile(r'_0x[0-9a-fA-F]+|[Il1_]{3,}|[Oo0_]{3,}|(?=\w*\d)(?=\w*[a-z])(?=\w*[A-Z])\w{10,}')
BUILTINS = {'print', 'warn', 'error', 'pairs', 'ipairs', 'type', 'tostring', 'tonumber',
            'string', 'table', 'math', 'game', 'loadstring', 'pcall'}
KEYWORDS = set('and break do else elseif end false for function goto if in local nil not or '
               'repeat return then true until while continue'.split())


def declared_names(t):
    found = set()
    for i, (k, v) in enumerate(t):
        if v not in ('local', 'for', 'function'):
            continue
        j = i + 1
        if v == 'function':
            while j < len(t) and t[j][1] != '(':
                j += 1
            j += 1
        elif j < len(t) and t[j][1] == 'function':
            j += 1
        while j < len(t) and t[j][0] == 'name' and t[j][1] not in KEYWORDS:
            found.add(t[j][1])
            if j + 1 < len(t) and t[j + 1][1] == ',':
                j += 2
            else:
                break
    return found


def simplify(t):
    declared, out, i = declared_names(t), [], 0
    while i < len(t):
        if (t[i][1] == '[' and i + 2 < len(t) and t[i + 1][0] == 'str'
                and t[i + 2][1] == ']' and out
                and (out[-1][1] in (')', ']') or (out[-1][0] == 'name' and out[-1][1] not in KEYWORDS))
                and re.fullmatch(r'[A-Za-z_]\w*', t[i + 1][1])
                and t[i + 1][1] not in KEYWORDS):
            out += [('sym', '.'), ('name', t[i + 1][1])]
            i += 3
            continue
        out.append(t[i])
        i += 1

    t, out, i = out, [], 0
    while i < len(t):
        if (t[i][1] == '_G' and i + 2 < len(t) and t[i + 1][1] == '.'
                and t[i + 2][1] in BUILTINS - declared
                and not (out and out[-1][1] in ('.', ':'))):
            i += 2
        out.append(t[i])
        i += 1
    t = out

    used, new, count = {v for k, v in t if k == 'name'}, {}, 0
    for i in range(len(t) - 7):
        w = [x[1] for x in t[i:i + 7]]
        if w[0] == 'local' and w[2:4] == ['=', 'game'] and w[4] in (':', '.') and w[5] == 'GetService':
            a = t[i + 7] if t[i + 6][1] == '(' else t[i + 6]
            if a[0] == 'str' and a[1].isidentifier() and a[1] not in used and JUNK.fullmatch(w[1]):
                new[w[1]] = a[1]
                used.add(a[1])
    for k, v in t:
        if k == 'name' and v in declared and v not in new and JUNK.fullmatch(v):
            count += 1
            while f'var{count}' in used:
                count += 1
            new[v] = f'var{count}'

    braces, result = [], []
    for i, (k, v) in enumerate(t):
        if k == 'sym' and v in '([{':
            braces.append(v)
        elif k == 'sym' and v in ')]}' and braces:
            braces.pop()
        if k == 'name' and v in new:
            before = t[i - 1][1] if i else ''
            field = before in ('.', ':') or (
                braces and braces[-1] == '{' and before in ('{', ',', ';')
                and i + 1 < len(t) and t[i + 1][1] == '=')
            if not field:
                v = new[v]
        result.append((k, v))
    return result


def fold_strings(t):
    funcs = {'reverse': lambda x: x[::-1],
             'lower': lambda x: x.encode('latin-1', 'replace').lower().decode('latin-1'),
             'upper': lambda x: x.encode('latin-1', 'replace').upper().decode('latin-1')}
    out, i = [], 0
    while i < len(t):
        m = t[i:i + 7]
        if (len(m) == 7 and m[0][1] == '(' and m[1][0] == 'str' and m[2][1] == ')'
                and m[3][1] == ':' and m[4][1] in funcs and m[5][1] == '(' and m[6][1] == ')'
                and not (out and (out[-1][1] in (')', ']') or out[-1][0] == 'str'
                                    or (out[-1][0] == 'name' and out[-1][1] not in KEYWORDS)))):
            out.append(('str', funcs[m[4][1]](m[1][1])))
            i += 7
            continue
        w = t[i:i + 6]
        if (len(w) == 6 and w[0][1] == 'string' and w[1][1] == '.'
                and w[2][1] in funcs and w[3][1] == '('
                and w[4][0] == 'str' and w[5][1] == ')'
                and not (out and out[-1][1] in ('.', ':'))):
            out.append(('str', funcs[w[2][1]](w[4][1])))
            i += 6
            continue
        out.append(t[i])
        i += 1
    return out


def _constant_string_expr(tokens):
    if not tokens:
        return None
    t = tokens
    for _ in range(8):
        before = t
        t = fold_concat(fold_table_concat(fold_string_ops(
            fold_strings(fold_char(fold_bit32(fold_math(fold_numbers(t))))))))
        if t == before:
            break
    if len(t) == 1 and t[0][0] == 'str':
        return t[0][1]
    return None


def expand_loads(t):
    counts = {}
    for k, v in t:
        if k == 'name':
            counts[v] = counts.get(v, 0) + 1
    consts = {}
    for i in range(len(t) - 3):
        if t[i][1] != 'local' or t[i + 1][0] != 'name' or t[i + 2][1] != '=':
            continue
        name = t[i + 1][1]
        if counts.get(name) != 2:
            continue
        j, depth = i + 3, 0
        while j < len(t):
            k, v = t[j]
            if k != 'str':
                if v in ('(', '[', '{'): depth += 1
                elif v in (')', ']', '}'): depth = max(0, depth - 1)
                if depth == 0 and (v == ';' or v in ('local', 'return', 'if', 'for', 'while', 'function')):
                    break
            j += 1
        value = _constant_string_expr(t[i + 3:j])
        if value is not None:
            consts[name] = value
    if consts:
        replaced, out = set(), []
        for i, item in enumerate(t):
            if item[0] == 'name' and item[1] in consts and item[1] not in replaced:
                if i >= 2 and t[i - 1][1] == '=' and t[i - 2][1] == 'local':
                    out.append(item)
                    continue
                if i + 1 < len(t) and t[i + 1][1] == '=':
                    out.append(item)
                    continue
                if i and t[i - 1][1] in ('.', ':'):
                    out.append(item)
                    continue
                out.append(('str', consts[item[1]]))
                replaced.add(item[1])
            else:
                out.append(item)
        t = out
    out, i, opened = [], 0, 0
    while i < len(t):
        if (t[i][1] in ('loadstring', 'load') and i + 3 < len(t)
                and t[i + 1][1] == '(' and t[i + 3][1] == ')'
                and not (out and out[-1][1] in ('.', ':', 'function'))):
            arg = t[i + 2]
            code = arg[1] if arg[0] == 'str' else None
            if code is not None and code[:1] != '\x1b':
                inner = lex(code)
                depth = sum((x[1] in ('(', '[', '{')) - (x[1] in (')', ']', '}'))
                            for x in inner if x[0] == 'sym')
                if inner and depth == 0:
                    if out and (out[-1][0] in ('num', 'str')
                                or out[-1][1] in (')', ']', '}', 'end')
                                or (out[-1][0] == 'name' and out[-1][1] not in KEYWORDS)):
                        out.append(('sym', ';'))
                    out += [('sym', '('), ('name', 'function'), ('sym', '('),
                            ('sym', '...'), ('sym', ')'), *inner,
                            ('name', 'end'), ('sym', ')')]
                    i += 4
                    opened += 1
                    continue
        out.append(t[i])
        i += 1
    return out, opened


def peel(t):
    head = ['(', 'function', '(', '...', ')']
    tail = ['end', ')', '(', ')']
    while True:
        a, b = 0, len(t)
        while a < b and t[a][1] in (';', 'return'):
            a += 1
        while b > a and t[b - 1][1] == ';':
            b -= 1
        if [x[1] for x in t[a:a + 5]] != head or [x[1] for x in t[b - 4:b]] != tail:
            return t
        depth = 0
        for i in range(a, b - 3):
            k, v = t[i]
            if k == 'sym' and v == '(': depth += 1
            elif k == 'sym' and v == ')': depth -= 1
            if depth == 0:
                return t
        t = t[a + 5:b - 4]


def unwrap(t):
    v = [x for x in t if x[1] != ';' or x[0] == 'str']
    if v and v[0][1] == 'return':
        v = v[1:]
    if (len(v) >= 6 and v[0][1] in ('loadstring', 'load') and v[1][1] == '('
            and v[2][0] == 'str' and [x[1] for x in v[3:]] == [')', '(', ')']):
        return lex(v[2][1])


def pretty(t):
    lines, cur, depth, parens, header, prev = [], '', 0, 0, None, None

    def flush():
        nonlocal cur
        if cur.strip():
            lines.append('    ' * max(depth, 0) + cur.strip())
        cur = ''

    for k, v in t:
        s = quote(v) if k == 'str' else v
        word = k in ('name', 'sym')
        ends = prev and (prev[0] in ('num', 'str', 'raw')
                         or prev[1] in (')', ']', '}', 'end', 'true', 'false', 'nil', 'break')
                         or (prev[0] == 'name' and prev[1] not in KEYWORDS))
        if word and v in ('end', 'until', 'else', 'elseif'):
            flush()
            depth -= 1
        elif ((word and v in ('local', 'if', 'for', 'while', 'repeat', 'return', 'break'))
              or (ends and k == 'name' and (v not in KEYWORDS or v in ('function', 'do')))):
            if not (v == 'do' and re.match(r'\s*(for|while)\b', cur)) \
               and not (v == 'if' and cur.rstrip().endswith(('=', '(', ',', 'else'))):
                flush()
        glue = (not cur or s in (',', ';', ')', ']', '.', ':')
                or (cur.endswith(('(', '[', '.', ':', '#')) and not cur.endswith('..'))
                or (s in ('(', '[') and ends))
        cur += s if glue else ' ' + s
        if word:
            if v == 'function':
                header = parens
            if v == '(':
                parens += 1
            elif v == ')':
                parens -= 1
                if header is not None and parens == header:
                    header = None
                    flush()
                    depth += 1
            elif v in ('then', 'do', 'repeat', 'else'):
                flush()
                depth += 1
            elif v == ';':
                flush()
            elif v == 'end':
                if parens == 0:
                    flush()
        prev = (k, v)
    flush()
    return '\n'.join(lines)


# ============================================================
# DEOBFUSCATION SIGNATURES + HELPERS
# ============================================================
SIGNS = [
    ('Lua bytecode', r'\\27Lua|\\x1bLua|\x1bLua'),
    ('Luraph', r'(?i)luraph|LPH[!_$%&|~+]'),
    ('Moonveil', r'(?i)moonveil'),
    ('MoonSec', r'(?i)moonsec'),
    ('IronBrew', r'(?i)ironbrew|IronBrikked'),
    ('Prometheus', r'(?i)prometheus'),
    ('WeAreDevs', r'(?i)wearedevs'),
    ('loadstring', r'\bloadstring\s*\('),
    ('string.char', r'string\.char\s*\('),
    ('XOR', r'bxor'),
    ('Reversed string', r'string\.reverse|:reverse\('),
    ('Remote loader', r'HttpGet'),
    ('Escaped strings', r'(\\\d{2,3}|\\x[0-9a-fA-F]{2}){6,}'),
]


def readable(s):
    return len(s) >= 6 and sum(c.isprintable() or c in '\r\n\t' for c in s) / len(s) > .95


def hidden_strings(strings):
    found = []
    for s in strings[:3000]:
        if 12 <= len(s) <= 100000 and len(s) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
            try:
                d = base64.b64decode(s, validate=True).decode('latin-1')
                if readable(d):
                    found.append('base64: ' + quote(d[:2000]))
            except ValueError:
                pass
        elif 20 <= len(s) <= 5000 and not readable(s):
            data = s.encode('latin-1', 'ignore')
            for key in range(1, 256):
                d = bytes(b ^ key for b in data).decode('latin-1')
                if re.search(r'https?://|\bfunction\b|\blocal \w|game:|GetService', d):
                    found.append(f'XOR {key}: ' + quote(d[:2000]))
                    break
    for s in strings[:3000]:
        if 12 <= len(s) <= 5000:
            for label, d in (('ROT13', codecs.encode(s, 'rot13')),
                             ('XOR 0xAA', ''.join(chr(ord(c) ^ 0xAA) for c in s))):
                if d != s and re.search(r'https?://|\bfunction\b|\blocal \w|GetService', d):
                    found.append(f'{label}: ' + quote(d[:2000]))
    return list(dict.fromkeys(found))[:200]


def _looks_like_lua(text):
    if not text or len(text) < 8:
        return False
    hits = len(re.findall(r'\b(function|local|return|if|then|end|for|while|game|GetService|loadstring|print)\b', text))
    symbols = sum(text.count(x) for x in ('=', '(', ')', '.', ';'))
    return hits >= 1 and symbols >= 2 and sum(c.isprintable() or c in '\r\n\t' for c in text) / len(text) > .92


def decode_encoded_literals(tokens):
    out = []
    for kind, value in tokens:
        if kind != 'str' or not isinstance(value, str) or len(value) < 12:
            out.append((kind, value))
            continue
        candidates = []
        if len(value) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value):
            try:
                raw = base64.b64decode(value, validate=True)
                candidates.append(raw.decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                pass
        compact = value.removeprefix('0x').removeprefix('0X')
        if len(compact) >= 16 and len(compact) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', compact):
            try:
                candidates.append(bytes.fromhex(compact).decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                pass
        candidates.extend((value[::-1], codecs.encode(value, 'rot13')))
        if not value.startswith(('http://', 'https://')):
            raw = value.encode('latin-1', 'ignore')
            if len(raw) <= 12000:
                for key in range(1, 256):
                    try:
                        decoded = bytes(b ^ key for b in raw).decode('utf-8')
                    except UnicodeDecodeError:
                        continue
                    if _looks_like_lua(decoded):
                        candidates.append(decoded)
                        break
        decoded = next((x for x in candidates if x != value and _looks_like_lua(x)), None)
        out.append(('str', decoded) if decoded is not None else (kind, value))
    return out


def _operand(x):
    return x is not None and (x[0] in ('num', 'str', 'raw')
                              or x[1] in (')', ']', '}', 'end', 'true', 'false', 'nil')
                              or (x[0] == 'name' and x[1] not in KEYWORDS))


def fold_calls(t):
    own = declared_names(t) | {t[i][1] for i in range(len(t) - 1) if t[i + 1][1] == '='}
    out, i = [], 0

    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    def is_str(k): return k < len(t) and t[k][0] == 'str'

    def integer(k):
        return (int(number(t[k][1])) if k < len(t) and t[k][0] == 'num'
                and re.fullmatch(r'\d{1,9}', t[k][1]) else None)

    while i < len(t):
        prev = out[-1] if out else None
        field = prev is not None and prev[1] in ('.', ':', 'function')
        name = v(i)
        if (name == '(' and is_str(i + 1) and v(i + 2) == ')' and v(i + 3) == ':'
                and v(i + 4) in ('sub', 'byte', 'rep', 'len') and v(i + 5) == '('
                and not _operand(prev) and 'string' not in own):
            comma = [] if v(i + 6) == ')' else [('sym', ',')]
            t = t[:i] + [('name', 'string'), ('sym', '.'), t[i + 4], ('sym', '('), t[i + 1], *comma] + t[i + 6:]
            continue
        if name == '#' and is_str(i + 1) and v(i + 2) not in ('^', '[', '.', ':', '('):
            out.append(('num', str(len(t[i + 1][1]))))
            i += 2
            continue
        if (not field and name == 'tonumber' and name not in own
                and v(i + 1) == '(' and is_str(i + 2)):
            text, base, end = t[i + 2][1].strip(), 10, i + 3
            if v(end) == ',':
                base, end = integer(end + 1), end + 2
            if v(end) == ')' and base and 2 <= base <= 36 and re.fullmatch(r'[0-9a-zA-Z]{1,12}', text):
                try:
                    n = int(text, base)
                    if n < 2 ** 53:
                        out.append(('num', str(n)))
                        i = end + 1
                        continue
                except ValueError:
                    pass
        if (not field and name == 'tostring' and name not in own
                and v(i + 1) == '(' and integer(i + 2) is not None and v(i + 3) == ')'):
            out.append(('str', str(integer(i + 2))))
            i += 4
            continue
        if (not field and name == 'string' and name not in own
                and v(i + 1) == '.' and v(i + 2) == 'byte' and v(i + 3) == '('
                and is_str(i + 4)):
            pos, end = 1, i + 5
            if v(end) == ',':
                pos, end = integer(end + 1), end + 2
            if v(end) == ')' and pos and pos <= len(t[i + 4][1]):
                out.append(('num', str(ord(t[i + 4][1][pos - 1]))))
                i = end + 1
                continue
        out.append(t[i])
        i += 1
    return out


def propagate(t):
    if any(t[i][1] == 'if' and i and t[i - 1][1] in ('=', '(', ',', 'return', '{', '..', 'and', 'or')
           for i in range(len(t))):
        return t
    where = {}
    for i, (k, v) in enumerate(t):
        if k == 'name' and not (i and t[i - 1][1] in ('.', ':')):
            where.setdefault(v, []).append(i)
    raws = ' '.join(v for k, v in t if k == 'raw')

    def assigned(i):
        j = i + 1
        while j + 1 < len(t) and t[j][1] == ',' and t[j + 1][0] == 'name':
            j += 2
        return j < len(t) and t[j][1] in ('=', '+=', '-=', '*=', '/=', '%=', '^=', '..=')

    consts, drop, tried = {}, set(), 0
    for i in range(len(t) - 3):
        if not (t[i][1] == 'local' and t[i + 1][0] == 'name'
                and t[i + 2][1] == '=' and t[i + 3][0] in ('num', 'str')):
            continue
        after = t[i + 4] if i + 4 < len(t) else None
        if after and not (after[1] in (';', 'local', 'return', 'if', 'for', 'while',
                                       'function', 'end', 'do', 'repeat')
                          or (after[0] == 'name' and after[1] not in ('and', 'or'))):
            continue
        name = t[i + 1][1]
        uses = [k for k in where.get(name, []) if k != i + 1]
        tried += 1
        if tried > 300:
            break
        if (not uses or uses[0] < i or name in raws or len(uses) > 500
                or (len(t[i + 3][1]) > 200 and len(uses) > 1)):
            continue
        if any(assigned(k) or t[k - 1][1] in ('local', 'function', 'for') for k in uses):
            continue
        depth, end = 0, len(t)
        for j in range(i + 4, len(t)):
            word = t[j][1] if t[j][0] == 'name' else None
            if word in ('function', 'if', 'do', 'repeat'): depth += 1
            elif word in ('end', 'until'): depth -= 1
            if depth < 0 or (depth == 0 and word in ('else', 'elseif')):
                end = j
                break
        shadow = any(t[k - 1][1] in ('(', ',') and k + 1 < len(t)
                     and t[k + 1][1] in (')', ',')
                     and any(t[m][1] == 'function' for m in range(max(k - 12, 0), k))
                     for k in uses)
        if shadow or uses[-1] >= end:
            continue
        for k in uses:
            consts[k] = t[i + 3]
        drop.update(range(i, i + 4))
    if not consts:
        return t
    out = []
    for i, x in enumerate(t):
        if i in drop:
            continue
        if i not in consts:
            out.append(x)
            continue
        nxt = t[i + 1][1] if i + 1 < len(t) and t[i + 1][0] != 'str' else None
        if nxt in ('.', ':', '[', '^'):
            if _operand(out[-1] if out else None):
                out.append(('sym', ';'))
            out += [('sym', '('), consts[i], ('sym', ')')]
        else:
            out.append(consts[i])
    return out


def deobfuscate(src, mode):
    detected = [n for n, p in SIGNS if re.search(p, src)]
    if mode == 0:
        simple = set(detected) <= {'string.char', 'Escaped strings'} and 'load' not in src
        mode = 4 if simple and detected else 5
    t, layers, passes = lex(src), 0, 0
    for _ in range(20 if mode >= 3 else 1):
        before = t
        if mode >= 2:
            t = decode_encoded_literals(t)
            t = fold_concat(fold_table_concat(inline_tables(fold_char(fold_bit32(fold_math(fold_numbers(t)))))))
        if mode >= 7:
            t = propagate(fold_calls(t))
        if mode >= 7:
            t = fold_concat(fold_table_concat(fold_string_ops(fold_strings(fold_char(fold_bit32(fold_math(t)))))))
        inner = unwrap(t) if mode >= 3 else None
        if inner is not None:
            t, layers = inner, layers + 1
        if mode >= 7:
            t, opened = expand_loads(t)
            layers += opened
        if t != before:
            passes += 1
        if t == before:
            break
    strings = list(dict.fromkeys(v for k, v in t if k == 'str'))
    whiles = sum(v == 'while' for _, v in t)
    vm = (any(n in detected for n in ('Luraph', 'Moonveil', 'MoonSec', 'IronBrew'))
          or (whiles and len(src) > 5000 and len(strings) and src.count('[') > 200))
    code = pretty(simplify(peel(t) if mode >= 7 else t) if mode >= 2 else t)
    links, clean = [], mode >= 7
    extra = []
    if 4 <= mode < 7:
        hid = hidden_strings(strings)
        if hid:
            extra += ['', '-- Hidden strings:'] + ['-- ' + h for h in hid[:200]]
        names = [quote(s) for s in strings if readable(s)]
        if names:
            extra += ['', '-- Constants:'] + ['-- ' + s[:500] for s in names[:500]]
    note = f'تم تنفيذ {passes} جولة معالجة، واستخراج {layers} طبقة تحميل مؤكدة. الجولات ليست عدد طبقات التشفير.'
    if vm:
        note += ' السكربت ده محمي بـ VM: الناتج تنظيف وثوابت ظاهرة فقط، مش الكود الأصلي.'
    if mode >= 5:
        log = run_sandbox(src)
        links = INNER.findall(log)
        if '--[[LAYER]]' not in log and re.search(r'function|local', log) and clean:
            extra += ['', '-- ===== Raw sandbox log =====', log]
        layers_found = re.findall(r'--\[\[LAYER\]\]\n(.*?)\n--\[\[END\]\]', log, re.S)
        if layers_found:
            def opened(text):
                tokens = fold_concat(fold_table_concat(fold_strings(
                    fold_char(fold_bit32(fold_math(lex(text)))))))
                return pretty(simplify(peel(expand_loads(inline_tables(tokens))[0])))
            shown = [opened(x) for x in dict.fromkeys(layers_found[:40])]
            shown = list(dict.fromkeys(shown))
            final = [x for x in shown if not re.search(r'\bload(string)?\s*\(', x)] or shown[-1:]
            decoded = '\n\n'.join(final[-6:])
            code = decoded if clean else decoded + '\n\n-- ===== Original (cleaned) =====\n' + code
            note += f' الـ Sandbox لقط {len(layers_found)} طبقة.'
        if not clean:
            extra += ['', '-- ===== Sandbox log =====', log]
        did = re.sub(r'--\[\[LAYER\]\]\n.*?\n--\[\[END\]\]\n?', '', log, flags=re.S).strip()
        heavy = vm or (len(src) > 1500 and re.match(r'\s*(--[^\n]*\n\s*)*return\s*\(?\s*function', src))
        if heavy and did and not did.startswith('--'):
            code = ('-- ===== اللي سواه السكربت وقت التشغيل (مو الكود الأصلي) =====\n'
                    + did[:100000] + '\n\n-- ===== الكود بعد التنظيف =====\n' + code)
            note += ' السكربت ثقيل التشفير، فحطيت لك سلوكه وقت التشغيل في البداية.'
    if clean and re.search(r'\bload(string)?\s*\(', code):
        note += ' بقيت طبقة loadstring ديناميكية أو تعتمد على قيم وقت التشغيل ولم يمكن إثبات محتواها بالتحليل الساكن.'
    return {'links': links, 'code': code + '\n' + '\n'.join(extra),
            'detected': detected or ['غير معروف'], 'note': note}


# ============================================================
# LUA SANDBOX (runs inside Python subprocess via lupa)
# ============================================================
LUA = r"""
local src = ...
local stdout, size, n = io.stdout, 0, 0
local DUMP = os.getenv("SANDBOX_DUMP") == "1"
local rawload, rawconcat, sub, fmt, tostr, typ, sel = loadstring, table.concat, string.sub, string.format, tostring, type, select
local repeats = {}
local function log(s)
  if s ~= "end" and s ~= "end)" then
    repeats[s] = (repeats[s] or 0) + 1
    if repeats[s] > 5 then return end
  end
  if n < (DUMP and 200000 or 3000) and size < (DUMP and 8000000 or 600000) then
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
      if k:match("^HttpGet") then hint = "source"
      elseif typ(arg) == "string" and #arg < 30 then hint = arg end
      result = var(hint)
      log("local " .. result .. " = " .. call)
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
  return p
end
for _, k in ipairs({"assert","error","ipairs","next","pairs","pcall","rawequal","rawget","rawset","select","setmetatable","getmetatable","tonumber","tostring","type","unpack","xpcall","newproxy"}) do
  env[k] = _G[k]
end
local function copy(t) local c = {} for k, v in pairs(t) do c[k] = v end return c end
env.string, env.table, env.math, env.coroutine = copy(string), copy(table), copy(math), copy(coroutine)
env.string.dump = nil
env._G = env
env.getfenv = function() return env end
env.setfenv = function(f) return f end
env.print = function(...)
  local a = {}
  for i = 1, sel("#", ...) do a[i] = show((sel(i, ...))) end
  log("print(" .. rawconcat(a, ", ") .. ")")
end
env.warn = env.print
env.loadstring = function(code, name)
  if names[code] then
    log("loadstring(" .. names[code] .. ")()")
    return function() return proxy("loaded") end
  end
  if typ(code) ~= "string" or sub(code, 1, 1) == "\27" then return nil, "blocked" end
  log("--[[LAYER]]\n" .. sub(code, 1, 300000) .. "\n--[[END]]")
  local f, e = rawload(code, name)
  if f then setfenv(f, env) end
  return f, e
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
env.debug = {getinfo = function() return {source = "", currentline = 0} end,
  traceback = function() return "" end, sethook = nothing,
  getupvalue = nothing, setupvalue = nothing, getlocal = nothing}
env.Vector3 = {new = function(x, y, z)
  x, y, z = x or 0, y or 0, z or 0
  return {X = x, Y = y, Z = z, Magnitude = math.sqrt(x*x + y*y + z*z)}
end}
local function color(r, g, b) return {R = r, G = g, B = b} end
env.Color3 = {new = color, fromRGB = color}
local function wait()
  waits = waits + 1
  if waits > (DUMP and 2000000 or 500) or os.clock() - t0 > budget then
    error("time budget exceeded", 0)
  end
  return 0.03
end
local function run(f, ...)
  if typ(f) == "function" then
    local ok, e = pcall(f, ...)
    if not ok then log("-- task error: " .. tostr(e)) end
  end
end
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
if DUMP then
  local seen, count = {}, 0
  local function keep(s)
    if typ(s) == "string" and #s >= 4 and #s <= 20000 and count < 20000 and not seen[s] then
      seen[s] = true; count = count + 1
      log("--[[STR]] " .. fmt("%q", s):gsub("\\\n", "\\n"))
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
        sys.stdout.write('-- sandbox engine unavailable: ' + str(e) + '\n')
        sys.exit(0)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (600 * 1024 * 1024,) * 2)
    except (ImportError, ValueError, OSError):
        pass
    if code.removeprefix('--luajit\n').lstrip('\ufeff').startswith('\x1b'):
        sys.stdout.write('-- bytecode is blocked\n')
        return
    lua = LuaRuntime(encoding='latin-1', register_eval=False,
                     register_builtins=False, unpack_returned_tuples=True)
    sys.stdout.buffer.write(str(lua.execute(LUA, code)).encode('latin-1', 'replace'))


# ============================================================
# LUAU -> LUA TRANSPILER
# ============================================================
def lua_quote(s):
    return '"' + ''.join(c if 32 <= ord(c) < 127 and c not in '"\\'
                         else '\\%03d' % ord(c) for c in s) + '"'


def skip_group(t, i):
    depth = 0
    while i < len(t):
        if t[i][0] != 'str':
            v = t[i][1]
            if v in ('(', '{', '[', '<'): depth += 1
            elif v in (')', '}', ']', '>'): depth -= 1
            elif v == '>>': depth -= 2
            if depth <= 0:
                return i + 1
        i += 1
    return i


def skip_type(t, i):
    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    if v(i) in ('|', '&'):
        i += 1
    while i < len(t):
        if v(i) == '(':
            i = skip_group(t, i)
            if v(i) == '->':
                i = skip_type(t, i + 1)
        elif v(i) in ('{', '<'):
            i = skip_group(t, i)
        elif v(i) == 'typeof':
            i = skip_group(t, i + 1)
        else:
            i += 1
            while v(i) == '.':
                i += 2
            if v(i) == '<':
                i = skip_group(t, i)
        while v(i) == '?':
            i += 1
        if v(i) not in ('|', '&'):
            break
        i += 1
    return i


def strip_types(t):
    def v(k): return t[k][1] if 0 <= k < len(t) and t[k][0] != 'str' else None
    out, i = [], 0
    params, decl, want = 0, False, False
    while i < len(t):
        x = v(i)
        if (x == 'type' and i + 2 < len(t) and t[i + 1][0] == 'name'
                and v(i + 2) in ('=', '<') and v(i - 1) not in ('.', ':', 'local')):
            j = i + 2
            if v(j) == '<':
                j = skip_group(t, j)
            if v(j) == '=':
                if out and out[-1][1] == 'export':
                    out.pop()
                i = skip_type(t, j + 1)
                continue
        if x == '::':
            i = skip_type(t, i + 1)
            continue
        if x == 'function':
            want = True
        elif want and x == '<':
            i = skip_group(t, i)
            continue
        elif want and x == '(':
            want, params = False, 1
        elif params:
            if x == '(':
                params += 1
            elif x == ')':
                params -= 1
                if not params and v(i + 1) == ':':
                    out.append(t[i])
                    i = skip_type(t, i + 2)
                    continue
            elif x == ':' and params == 1:
                i = skip_type(t, i + 1)
                continue
        if x in ('local', 'for') and v(i + 1) != 'function':
            decl = True
        elif decl:
            if x == ':':
                i = skip_type(t, i + 1)
                continue
            if x != ',' and not (t[i][0] == 'name' and x not in KEYWORDS):
                decl = False
        out.append(t[i])
        i += 1
    return out


def interpolate(t):
    out = []
    for k, val in t:
        if k != 'raw':
            out.append((k, val))
            continue
        parts, text, expr, depth = [], '', '', 0
        for c in val[1:-1]:
            if c == '{':
                if not depth:
                    parts.append([('str', unescape(text))])
                    text = ''
                else:
                    expr += c
                depth += 1
            elif c == '}' and depth:
                depth -= 1
                if not depth:
                    parts.append([('name', 'tostring'), ('sym', '('),
                                  *interpolate(lex(expr)), ('sym', ')')])
                    expr = ''
                else:
                    expr += c
            elif depth:
                expr += c
            else:
                text += c
        parts.append([('str', unescape(text))])
        out.append(('sym', '('))
        for n, part in enumerate(parts):
            if n:
                out.append(('sym', '..'))
            out += part
        out.append(('sym', ')'))
    return out


def rewrite_continue(t):
    stack, inserts, pending, n = [], {}, False, 0
    out = list(t)
    for i, (k, v) in enumerate(t):
        if k != 'name':
            continue
        prev = t[i - 1][1] if i else None
        nxt = t[i + 1][1] if i + 1 < len(t) else None
        if v in ('for', 'while'):
            pending = True
        elif v == 'do':
            stack.append(['loop' if pending else 'do', i, None])
            pending = False
        elif v in ('function', 'repeat'):
            stack.append([v, i, None])
        elif v == 'if' and prev not in ('=', '(', ',', 'return', '{', '..', 'and', 'or'):
            stack.append(['if', i, None])
        elif v == 'continue' and nxt in (None, ';', 'end', 'else', 'elseif', 'until'):
            loop = next((f for f in reversed(stack) if f[0] in ('loop', 'repeat')), None)
            if loop:
                if not loop[2]:
                    n += 1
                    loop[2] = f'__c{n}'
                out[i] = ('name', 'goto ' + loop[2])
        elif v in ('end', 'until') and stack:
            kind, start, label = stack.pop()
            if label:
                mark = [('sym', '::'), ('name', label), ('sym', '::')]
                if kind == 'loop':
                    inserts.setdefault(start + 1, []).append(('name', 'do'))
                    mark.insert(0, ('name', 'end'))
                inserts.setdefault(i, []).extend(mark)
    final = []
    for i, x in enumerate(out):
        final += inserts.get(i, []) + [x]
    return final, n > 0


BINOPS = {'+', '-', '*', '/', '//', '%', '^', '..', '==', '~=', '<', '>', '<=', '>=', 'and', 'or'}


def skip_expr(t, i):
    def v(k): return t[k][1] if k < len(t) and t[k][0] != 'str' else None
    while i < len(t):
        while v(i) in ('-', 'not', '#'):
            i += 1
        if i >= len(t):
            break
        if v(i) in ('(', '{'):
            i = skip_group(t, i)
        elif v(i) == 'function':
            depth = 0
            while i < len(t):
                if v(i) in ('function', 'if', 'do'): depth += 1
                elif v(i) == 'end':
                    depth -= 1
                    if not depth:
                        break
                i += 1
            i += 1
        else:
            i += 1
        while i < len(t):
            if v(i) in ('.', ':'):
                i += 2
            elif v(i) in ('(', '[', '{'):
                i = skip_group(t, i)
            elif t[i][0] == 'str':
                i += 1
            else:
                break
        if v(i) not in BINOPS:
            break
        i += 1
    return i


def if_expressions(t):
    before = BINOPS | {'=', '(', ',', 'return', '{', '[', 'not'}
    sym = lambda x: ('sym', x)
    word = lambda x: ('name', x)
    for i in range(len(t) - 1, 0, -1):
        if (i >= len(t) or t[i] != ('name', 'if')
                or t[i - 1][0] == 'str' or t[i - 1][1] not in before):
            continue
        out, j, ok = [sym('('), word('function'), sym('('), sym(')'), word('if')], i + 1, True
        while ok:
            k = skip_expr(t, j)
            ok = k < len(t) and t[k][1] == 'then'
            if not ok:
                break
            m = skip_expr(t, k + 1)
            ok = m < len(t) and t[m][1] in ('elseif', 'else')
            if not ok:
                break
            out += t[j:k] + [word('then'), word('return')] + t[k + 1:m]
            if t[m][1] == 'elseif':
                out.append(word('elseif'))
                j = m + 1
                continue
            end = skip_expr(t, m + 1)
            out += ([word('else'), word('return')] + t[m + 1:end]
                    + [word('end'), word('end'), sym(')'), sym('('), sym(')')])
            t = t[:i] + out + t[end:]
            break
    return t


def luau_to_lua(src):
    ops = {'+=', '-=', '*=', '/=', '%=', '^=', '..='}
    t = lex(src.encode('utf-8', 'replace').decode('latin-1'))
    original = list(t)
    t = if_expressions(interpolate(strip_types(t)))
    t, jumps = rewrite_continue(t)
    if t == original and not any(k == 'sym' and v in ops for k, v in t):
        return src
    binary = ARITH | {'..', '==', '~=', '<=', '>=', '<', '>', 'and', 'or', '.', ':', '(', '[', '{'}

    def operand_end(x):
        return (x[0] in ('num', 'str')
                or x[1] in (')', ']', '}', 'end', 'true', 'false', 'nil')
                or (x[0] == 'name' and x[1] not in KEYWORDS))

    i = 0
    while i < len(t):
        k, v = t[i]
        if k == 'sym' and v in ops and i and t[i - 1][0] == 'name':
            a = i - 1
            while a >= 2 and t[a - 1][1] == '.' and t[a - 2][0] == 'name':
                a -= 2
            j, depth = i + 1, 0
            while j < len(t):
                x = t[j]
                if (depth == 0 and j > i + 1 and operand_end(t[j - 1])
                        and x[0] != 'str' and x[1] not in binary):
                    break
                if x[0] != 'str':
                    if x[1] in ('(', '[', '{'): depth += 1
                    elif x[1] in (')', ']', '}'): depth -= 1
                j += 1
            rhs = t[i + 1:j]
            if not (a and t[a - 1][1] in ('.', ':')) and ('name', 'function') not in rhs:
                new = [('sym', '='), *t[a:i], ('sym', v[:-1]), ('sym', '('), *rhs, ('sym', ')')]
                t[i:j] = new
        i += 1
    code = ' '.join(lua_quote(v) if k == 'str' else v for k, v in t)
    return '--luajit\n' + code if jumps else code


# ============================================================
# SANDBOX WRAPPERS
# ============================================================
def run_sandbox(src):
    if not SLOTS.acquire(timeout=10):
        return '-- السيرفر مشغول، جرب بعد شوي'
    try:
        return _run_sandbox(src)
    finally:
        SLOTS.release()


def _run_sandbox(src):
    timeout = int(os.environ.get('SANDBOX_TIMEOUT', '20'))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path), SANDBOX_TIMEOUT=str(timeout))
    try:
        r = subprocess.run(
            [sys.executable, os.path.abspath(__file__), '--sandbox'],
            input=luau_to_lua(src).encode('utf-8'),
            capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b'').decode('utf-8', 'replace') + '\n-- انتهى الوقت، دي النتيجة لحد ما وقف'
    if r.returncode:
        stderr = r.stderr.decode('utf-8', 'replace').strip().splitlines()
        msg = stderr[-1][:300] if stderr else 'بدون رسالة (غالبا الذاكرة)'
        return '-- المحرك فشل: ' + msg
    return r.stdout.decode('utf-8', 'replace')


def sandbox_run_verbose(code, timeout=180, dump_mode=True, job=None):
    """Runs sandbox with cancel + timeout support. Parses layers/strings/built."""
    if not SLOTS.acquire(timeout=30):
        return {'log': '', 'layers': [], 'strings': [], 'built': [],
                'behaviour': '', 'error': 'busy'}
    try:
        with tempfile.TemporaryFile() as fin, tempfile.TemporaryFile() as fout:
            fin.write(luau_to_lua(code).encode('utf-8'))
            fin.seek(0)
            env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path),
                       SANDBOX_TIMEOUT=str(timeout),
                       SANDBOX_DUMP='1' if dump_mode else '0')
            proc = subprocess.Popen(
                [sys.executable, os.path.abspath(__file__), '--sandbox'],
                stdin=fin, stdout=fout, stderr=subprocess.DEVNULL, env=env)
            start = time.time()
            killed = None
            while proc.poll() is None:
                if job and job.get('stop'):
                    killed = 'stopped'
                    proc.kill()
                    proc.wait()
                    break
                if time.time() - start > timeout:
                    killed = 'timeout'
                    proc.kill()
                    proc.wait()
                    break
                time.sleep(0.3)
            fout.seek(0)
            log = fout.read(8_000_000).decode('utf-8', 'replace')
        result = {'log': log, 'layers': [], 'strings': [], 'built': [],
                  'behaviour': '', 'error': killed}
        if killed is None and proc.returncode:
            result['error'] = f'rc={proc.returncode}'
        result['layers'] = list(dict.fromkeys(
            re.findall(r'--\[\[LAYER\]\]\n(.*?)\n--\[\[END\]\]', log, re.S)))
        result['strings'] = re.findall(r'^--\[\[STR\]\] (.*)$', log, re.M)
        result['built'] = list(dict.fromkeys(
            re.findall(r'--\[\[BUILT\]\]\n(.*?)(?=\n--\[\[|\Z)', log, re.S)))
        result['behaviour'] = re.sub(
            r'--\[\[(?:LAYER|STR|BUILT)\]\].*?(?:--\[\[END\]\]|\n|$)',
            '', log, flags=re.S | re.M).strip()
        return result
    finally:
        SLOTS.release()


# ============================================================
# LINK FETCHING
# ============================================================
def public_only(base):
    class Conn(base):
        def connect(self):
            super().connect()
            ip = ipaddress.ip_address(self.sock.getpeername()[0])
            if not ip.is_global:
                self.close()
                raise ValueError('private address')
    return Conn


def raw_link(url):
    url = re.sub(r'^https?://github\.com/([^/]+/[^/]+)/blob/', r'https://raw.githubusercontent.com/\1/', url)
    return re.sub(r'^https?://pastebin\.com/(?!raw/)(\w{8})$', r'https://pastebin.com/raw/\1', url)


INNER = re.compile(
    r"""(?:HttpGet(?:Async)?|performHttpRequest|loadstring|load|(?:RequestAsync|request|http_request)\s*\(\s*\{[^}]*?Url\s*=)\s*\(?[^"'(){}]*["'](https?://[^"'\s]+)["']"""
)
LINK = re.compile(
    r"""^\s*(?:loadstring\s*\(\s*game\s*:\s*HttpGet(?:Async)?\s*\(\s*)?["']?(https?://[^\s"')]+)["']?(?:\s*(?:,\s*true)?\s*\)\s*\)\s*\(\s*\))?\s*;?\s*$"""
)


def why(e):
    if isinstance(e, TimeoutError):
        return 'السيرفر ما ردش في الوقت'
    if isinstance(e, ValueError):
        return str(e)
    return type(e).__name__


def follow_links(result, mode, seen=None, depth=0):
    seen = set() if seen is None else seen
    deep = mode >= 6
    for url in dict.fromkeys(INNER.findall(result['code']) + result.get('links', [])):
        if (url in seen
                or len(seen) >= (8 if deep else 4)
                or sum(urllib.parse.urlsplit(u).netloc == urllib.parse.urlsplit(url).netloc
                       for u in seen) >= 2):
            continue
        seen.add(url)
        try:
            inner = deobfuscate(fetch(url), mode if deep and len(seen) == 1 else 4)
            if deep and depth < 2:
                inner = follow_links(inner, mode, seen, depth + 1)
            result['code'] += f'\n\n-- ===== From link: {url} =====\n' + inner['code']
        except Exception as e:
            result['code'] += f'\n\n-- ===== Link failed: {url} ({why(e)}) ====='
    return result


def fetch(url):
    url = raw_link(url)
    for _ in range(4):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ('http', 'https') or not u.hostname or u.port not in (None, 80, 443):
            raise ValueError('bad url')
        cls = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
        c = public_only(cls)(u.hostname, u.port, timeout=5)
        try:
            path = urllib.parse.quote(u.path or '/', safe="/%:@!$&'()*+,;=-._~")
            c.request('GET', path + ('?' + u.query if u.query else ''),
                      headers={'User-Agent': 'Roblox/WinInet'})
            r = c.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                url = urllib.parse.urljoin(url, r.headers.get('Location', ''))
                continue
            if r.status != 200:
                raise ValueError(f'HTTP {r.status}')
            data = r.read(3_000_001)
            if len(data) > 3_000_000:
                raise ValueError('الملف أكبر من 3MB')
            if data.startswith(b'\x1bLua'):
                return '-- bytecode payload, cannot decode statically'
            return data.decode('utf-8', 'replace')
        finally:
            c.close()
    raise ValueError('redirects')


# ============================================================
# CACHED DEOBFUSCATE WRAPPER
# ============================================================
_deobfuscate = deobfuscate


def deobfuscate(src, mode):
    key = hashlib.sha256(f'{src}:{mode}'.encode('utf-8', 'replace')).hexdigest()
    hit = CACHE.get(key)
    if hit and time.time() - hit[1] < 300:
        return dict(hit[0])
    if len(src) > 500_000:
        detected = [n for n, p in SIGNS if re.search(p, src)] or ['غير معروف']
        return {'links': [], 'code': src, 'detected': detected,
                'note': f'السكربت حجمه {len(src) // 1000}KB: تم إرجاعه دون معالجة '
                        f'لتجنب استهلاك موارد السيرفر. جرّب تقسيمه.'}
    result = _deobfuscate(src, mode)
    with LOCK:
        if len(CACHE) >= 50:
            CACHE.pop(min(CACHE, key=lambda k: CACHE[k][1]), None)
        CACHE[key] = (dict(result), time.time())
    return result


# ============================================================
# AGGRESSIVE DUMP ENGINE v1.7
# ============================================================
def _bytes_from_text(text):
    try:
        return text.encode('latin-1')
    except UnicodeEncodeError:
        return text.encode('utf-8', 'replace')


def extract_strings_aggressive(data, min_len=5, max_out=1000):
    """Extract strings via 7 methods. Returns up to max_out unique strings."""
    if len(data) > 5_000_000:
        data = data[:5_000_000]
    found, seen = [], set()

    def add(s, prefix=''):
        if len(found) >= max_out or not s or len(s) < min_len:
            return
        key = prefix + s[:100]
        if key in seen:
            return
        seen.add(key)
        found.append(prefix + s[:500])

    # 1. ASCII runs
    for m in re.finditer(rb'[\x20-\x7e\n\r\t]{' + str(min_len).encode() + rb',500}', data):
        add(m.group().decode('latin-1'))
        if len(found) >= max_out:
            break

    # 2. UTF-8 (includes Arabic)
    if len(found) < max_out:
        try:
            text = data.decode('utf-8', 'ignore')
            pat = r'[\x20-\x7e\u0600-\u06FF\n\r\t]{' + str(min_len) + r',500}'
            for m in re.finditer(pat, text):
                add(m.group())
                if len(found) >= max_out:
                    break
        except Exception:
            pass

    # 3. Base64 decode candidates
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out:
                break
            if len(s) >= 12 and len(s) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
                try:
                    add(base64.b64decode(s, validate=True).decode('latin-1'), 'base64: ')
                except Exception:
                    pass

    # 4. XOR brute force (bounded)
    if len(found) < max_out and len(data) <= 200_000:
        keywords = ('function', 'local', 'loadstring', 'http', 'game', 'GetService',
                    'print', 'return')
        t0 = time.time()
        keys = [0xAA, 0x55, 0xFF, 0x42, 0x13, 0x37, 0x7F, 0x80] + list(range(1, 33))
        for key in keys:
            if time.time() - t0 > 10 or len(found) >= max_out:
                break
            decoded = bytes(b ^ key for b in data)
            for m in re.finditer(rb'[\x20-\x7e]{8,200}', decoded):
                s = m.group().decode('latin-1')
                if any(kw in s for kw in keywords):
                    add(s, f'XOR-{key:02x}: ')
                    break

    # 5. Reversed
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out:
                break
            if len(s) >= 8 and not s.startswith(('XOR', 'base64', 'reversed', 'rot13', 'hex')):
                add(s[::-1], 'reversed: ')

    # 6. ROT13
    if len(found) < max_out:
        for s in list(found)[:200]:
            if len(found) >= max_out:
                break
            if len(s) >= 8 and not s.startswith(('XOR', 'base64', 'reversed', 'rot13', 'hex')):
                r = codecs.encode(s, 'rot13')
                if r != s:
                    add(r, 'rot13: ')

    # 7. Hex decode
    if len(found) < max_out:
        for m in re.finditer(r'\b[0-9a-fA-F]{20,}\b', data.decode('latin-1', 'ignore')):
            if len(found) >= max_out:
                break
            try:
                decoded = bytes.fromhex(m.group()).decode('latin-1')
                if readable(decoded):
                    add(decoded, 'hex: ')
            except Exception:
                pass

    return found[:max_out]


def decompile_bytecode(data):
    parts = []
    if data.startswith(b'\x1bLua'):
        version = data[4] if len(data) > 4 else 0
        vm = {0x51: 'Lua 5.1', 0x52: 'Lua 5.2/Luau', 0x53: 'Lua 5.3', 0x54: 'Lua 5.4'}
        parts.append(f'-- Bytecode: {vm.get(version, f"Lua 0x{version:02x}")}')
    elif data.startswith(b'\x1bLJ'):
        parts.append('-- Bytecode: LuaJIT')
    else:
        parts.append('-- Binary data (not standard bytecode)')
    strings = extract_strings_aggressive(data, min_len=6, max_out=1000)
    if strings:
        parts.append('-- ===== Extracted from bytecode =====')
        for s in strings:
            parts.append(f'-- {s[:300]}')
    return '\n'.join(parts)


def follow_links_aggressive(result, depth=0, max_depth=3, seen=None):
    if seen is None:
        seen = set()
    if depth >= max_depth:
        return result
    urls = list(dict.fromkeys(
        INNER.findall(result.get('code', '')) + result.get('links', [])))[:10]
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        try:
            fetched = fetch(url)
            inner = deobfuscate(fetched, 7)
            result['code'] = (result.get('code', '')
                              + f'\n\n-- ===== LINK: {url} =====\n' + inner['code'])
            sub = {'code': inner['code'], 'links': inner.get('links', [])}
            follow_links_aggressive(sub, depth + 1, max_depth, seen)
            if sub['code'] != inner['code']:
                result['code'] += sub['code'][len(inner['code']):]
        except Exception as e:
            result['code'] = (result.get('code', '')
                              + f'\n\n-- ===== LINK FAILED: {url} ({why(e)}) =====')
    return result


def aggressive_dump(code, job=None):
    """5-strategy dump. Never fails — falls back to original + report."""
    original = code
    detected = [n for n, p in SIGNS if re.search(p, code)] or ['غير معروف']
    report, sections = [], []
    best, best_score = None, -1

    def prog(stage, size=None):
        if job is not None:
            job['stage'] = stage
            if size:
                job['size'] = size
            if job.get('stop'):
                raise JobCancelled()

    def score(text):
        if not text:
            return -1
        # Penalize obvious error messages
        if re.search(
            r'^--\s*(?:sandbox engine|المحرك فشل|السيرفر مشغول|انتهى الوقت|syntax error|المحرك|DUMP FAILED)',
            text
        ):
            return -1
        kw = len(re.findall(
            r'\b(function|local|return|if|then|end|for|while|print|game|GetService|loadstring)\b',
            text))
        loads = len(re.findall(r'\bload(string)?\s*\(', text))
        return kw * 10 - loads * 5

    def consider(label, text):
        nonlocal best, best_score
        if not text:
            return
        s = score(text)
        sections.append(f'-- ===== {label} =====\n{text[:500000]}')
        report.append(f'{label}: score={s}, len={len(text)}')
        if s > 0 and s > best_score:
            best_score, best = s, text

    # ---- Strategy 1: static modes ----
    prog('تحليل ثابت', len(code))
    for mode in (7, 5, 4, 2):
        if job and job.get('stop'):
            raise JobCancelled()
        try:
            r = deobfuscate(code, mode)
            consider(f'STATIC mode={mode}', r['code'])
            if detected == ['غير معروف']:
                detected = r.get('detected', detected)
        except Exception as e:
            report.append(f'static mode={mode} failed: {e}')

    # ---- Strategy 2: sandbox aggressive ----
    prog('Sandbox 180s', len(code))
    if job and job.get('stop'):
        raise JobCancelled()
    try:
        sb = sandbox_run_verbose(code, timeout=180, dump_mode=True, job=job)
        if job and job.get('stop'):
            raise JobCancelled()
        if sb['log']:
            sections.append('-- ===== SANDBOX LOG =====\n' + sb['log'][:500000])
            report.append(
                f'sandbox: {len(sb["log"])}B, layers={len(sb["layers"])}, '
                f'strings={len(sb["strings"])}, built={len(sb.get("built", []))}')
        for n, layer in enumerate(sb['layers'][-20:], 1):
            try:
                consider(f'SANDBOX LAYER {n}', pretty(simplify(lex(layer))))
            except Exception as e:
                report.append(f'layer {n} failed: {e}')
                consider(f'SANDBOX LAYER {n} (raw)', layer[:100000])
        for n, built in enumerate(sb.get('built', [])[-10:], 1):
            try:
                consider(f'SANDBOX BUILT {n}', pretty(simplify(lex(built))))
            except Exception:
                consider(f'SANDBOX BUILT {n} (raw)', built[:100000])
        if sb['behaviour']:
            sections.append('-- ===== BEHAVIOUR =====\n' + sb['behaviour'][:300000])
        if sb['strings']:
            block = '\n'.join(f'-- {s[:300]}' for s in sb['strings'][:1000])
            sections.append('-- ===== RUNTIME STRINGS =====\n' + block)
            report.append(f'runtime strings: {len(sb["strings"])}')
        if sb['error']:
            report.append(f'sandbox error: {sb["error"]}')
        # Deeper sandbox (limited to 3 layers to save time)
        prog('Sandbox أعمق', len(code))
        for n, layer in enumerate(sb['layers'][-3:], 1):
            if job and job.get('stop'):
                raise JobCancelled()
            if 80 <= len(layer) < 80_000:
                try:
                    deeper = sandbox_run_verbose(layer, timeout=60, dump_mode=True, job=job)
                    if deeper['log']:
                        sections.append(
                            f'-- ===== SANDBOX LAYER {n} (deeper) =====\n'
                            + deeper['log'][:300000])
                        for m, d in enumerate(deeper['layers'][-5:], 1):
                            try:
                                consider(f'SANDBOX LAYER {n}.{m}', pretty(simplify(lex(d))))
                            except Exception:
                                pass
                except Exception as e:
                    report.append(f'deeper sandbox {n} failed: {e}')
    except JobCancelled:
        raise
    except Exception as e:
        report.append(f'sandbox strategy failed: {e}')

    # ---- Strategy 3: bytecode ----
    prog('Bytecode', len(code))
    if job and job.get('stop'):
        raise JobCancelled()
    try:
        raw = _bytes_from_text(code)
        if (raw.startswith(b'\x1b') or b'\x1bLua' in raw[:200]
                or b'\x1bLJ' in raw[:200]):
            sections.append('-- ===== BYTECODE =====\n' + decompile_bytecode(raw))
            report.append('bytecode detected')
    except Exception as e:
        report.append(f'bytecode failed: {e}')

    # ---- Strategy 4: aggressive string extraction ----
    prog('استخراج نصوص', len(code))
    if job and job.get('stop'):
        raise JobCancelled()
    try:
        raw = _bytes_from_text(code)
        strings = extract_strings_aggressive(raw, min_len=6, max_out=1000)
        if strings:
            block = '\n'.join(f'-- {s[:300]}' for s in strings)
            sections.append('-- ===== EXTRACTED STRINGS =====\n' + block)
            report.append(f'extracted {len(strings)} strings')
    except Exception as e:
        report.append(f'string extraction failed: {e}')

    # ---- Strategy 5: link following ----
    prog('تتبع روابط', len(code))
    if job and job.get('stop'):
        raise JobCancelled()
    try:
        prelim = {'code': best or '', 'links': []}
        followed = follow_links_aggressive(prelim, max_depth=3)
        if followed['code'] and followed['code'] != (best or ''):
            consider('LINKS FOLLOWED', followed['code'])
    except Exception as e:
        report.append(f'link following failed: {e}')

    # ---- Final assembly ----
    if best and best_score > 0:
        final = best
        note = f'✅ فك التشفير نجح (score={best_score})'
    else:
        final = original
        note = '⚠️ ما قدرتش أفك التشفير — ده السورس الأصلي مع تقرير كامل'

    analysis = (
        '\n\n-- ============ AGGRESSIVE DUMP REPORT v1.7 ============\n'
        '-- ' + '\n-- '.join(report[:50]) + '\n\n'
        + '\n\n'.join(sections[:25])
    )

    output = (
        f'-- ============ MARAWAN AGGRESSIVE DUMP ============\n'
        f'-- Detected: {", ".join(detected)}\n'
        f'-- Status: {note}\n\n'
        f'-- ============ BEST RESULT ============\n'
        f'{final}\n{analysis}\n'
    )
    prog('انتهى', len(output))
    return {'code': output, 'note': note, 'detected': detected}


def dump_worker(job, code):
    try:
        job['size'] = len(code)
        job['stage'] = 'بدء'
        result = aggressive_dump(code, job)
        job['code'] = result['code']
        job['note'] = result['note']
    except JobCancelled:
        job['code'] = ('-- ⏹️ تم الإيقاف بناءً على طلبك\n'
                       '-- ===== ORIGINAL =====\n\n' + code)
        job['note'] = 'تم الإيقاف بناءً على طلبك'
    except Exception as e:
        job['code'] = (f'-- DUMP FAILED: {why(e)}\n'
                       f'-- ===== ORIGINAL =====\n\n' + code)
        job['note'] = f'فشل الـ dump: {why(e)} — رجعتلك السورس الأصلي'
    finally:
        job['done'] = True


# ============================================================
# FRONTEND
# ============================================================
PAGE = '''<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MARAWAN DEOBF v1.7</title><style>
:root{color-scheme:dark;--bg:#1b1035;--box:#120a26;--line:#4b3a7a;--ink:#f4f0ff;--dim:#b3a6d9;--hi:#7cf5d0;--go:#ff5d8f}
*{box-sizing:border-box}body{margin:auto;max-width:1200px;padding:16px;background:var(--bg);color:var(--ink);font:16px/1.6 Tahoma,sans-serif}
h1{direction:ltr;text-align:center;font:900 clamp(26px,7vw,48px)/1.1 "Arial Black",sans-serif;color:var(--hi);text-shadow:4px 4px 0 var(--go);margin:16px 0 4px}
.sub{text-align:center;color:var(--dim);margin:0 0 20px}
main{display:grid;gap:20px;grid-template-columns:minmax(0,1fr)}@media(min-width:850px){main{grid-template-columns:repeat(2,minmax(0,1fr))}}
h2{font-size:17px;margin:0;display:flex;justify-content:space-between;gap:8px}small{color:var(--dim);font-weight:normal}
textarea,select,button{width:100%;margin:6px 0;padding:12px;border:2px solid var(--line);border-radius:10px;background:var(--box);color:var(--ink);font:inherit}
textarea{height:46vh;direction:ltr;text-align:left;font:13px/1.5 Consolas,monospace;resize:vertical;white-space:pre;tab-size:4}
textarea.drop{border-color:var(--hi);border-style:dashed}
button{cursor:pointer;font-weight:bold}#go{background:var(--go);border-color:var(--go);color:var(--bg);font-size:20px}
button:disabled{opacity:.45;cursor:default}:focus-visible{outline:3px solid var(--hi)}
.row{display:flex;gap:8px}#s{min-height:1.6em;color:var(--hi);margin:6px 0}#s.bad{color:var(--go)}
#tags span{display:inline-block;border:1px solid var(--hi);border-radius:20px;padding:0 10px;margin:2px;direction:ltr;font-size:13px}
#ask{border:2px dashed var(--go);border-radius:10px;padding:12px;margin-top:10px}
</style></head><body>
<h1>MARAWAN DEOBF</h1><p class="sub">فك تشفير سكربتات Lua و Luau — v1.7 AGGRESSIVE</p>
<main><section>
<h2>السكربت <small id="count">0 / 800,000</small></h2>
<textarea id="i" spellcheck="false" placeholder="الصق الكود أو رابط raw أو loadstring، أو اسحب الملف هنا"></textarea>
<div class="row"><button id="pick">رفع ملف</button><button id="clear">مسح الكل</button></div>
<input type="file" id="f" accept=".lua,.luau,.txt" hidden>
<label for="mode">طريقة الفك</label>
<select id="mode"><option value="7">كامل ونظيف (الأفضل)</option><option value="0">تلقائي</option><option value="5">تشغيل معزول مع السجل</option><option value="4">تحليل بدون تشغيل</option><option value="2">تنظيف سريع</option></select>
<button id="go">فك التشفير</button>
<div id="ask" hidden><p>🔨 <b>Dump عنيف:</b> يحاول 5 استراتيجيات متسلسلة (static ×4 + sandbox 180s + deeper + bytecode + strings + links depth 3). <b>مستحيل يفشل</b> — لو كل الطرق فشلت، يرجّع السورس الأصلي + تقرير كامل.</p>
<p>⏱️ المدة: 3–15 دقيقة حسب قوة الحماية.</p>
<div class="row"><button id="yes">🚀 ابدأ Dump عنيف</button><button id="no">لا، فك سريع</button></div></div>
</section><section>
<h2>الناتج <small id="info"></small></h2>
<textarea id="o" readonly spellcheck="false" placeholder="الناتج يظهر هنا"></textarea>
<div class="row"><button id="c">نسخ</button><button id="dl">تنزيل</button><button id="again">فكه مرة ثانية</button></div>
<p id="s" role="status"></p><div id="tags"></div>
</section></main>
<script>
const $=id=>document.getElementById(id),MAX=800000;
let ctl=null;
function say(t,bad){$('s').textContent=t;$('s').className=bad?'bad':''}
function sync(){const n=$('i').value.length,has=!!$('o').value;$('count').textContent=n.toLocaleString('en')+' / '+MAX.toLocaleString('en');
for(const id of ['c','dl','again'])$(id).disabled=!has;$('info').textContent=has?$('o').value.split(String.fromCharCode(10)).length+' سطر':''}
function save(){try{localStorage.setItem('draft',$('i').value)}catch(e){}}
async function load(x){if(!x)return;if(x.size>MAX)return say('الملف أكبر من 800KB',true);$('i').value=await x.text();say('تم تحميل '+x.name);save();sync()}
$('pick').onclick=()=>$('f').click();$('f').onchange=()=>{load($('f').files[0]);$('f').value=''};
document.ondragover=e=>{e.preventDefault();$('i').classList.add('drop')};
document.ondragleave=()=>$('i').classList.remove('drop');
document.ondrop=e=>{e.preventDefault();$('i').classList.remove('drop');load(e.dataTransfer.files[0])};
$('i').oninput=()=>{save();sync()};
$('clear').onclick=()=>{if(ctl)ctl.abort();$('i').value='';$('o').value='';$('tags').textContent='';say('');save();sync()};
$('again').onclick=()=>{$('i').value=$('o').value;save();sync();run()};
$('c').onclick=async()=>{try{await navigator.clipboard.writeText($('o').value)}catch(e){$('o').select();document.execCommand('copy')}say('تم النسخ')};
$('dl').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([$('o').value]));a.download='result.lua';a.click();URL.revokeObjectURL(a.href)};
async function run(){
if(ctl){ctl.abort();return}
const code=$('i').value;if(!code.trim())return say('الصق السكربت أول',true);
if(code.length>MAX)return say('السكربت أكبر من 800KB',true);
ctl=new AbortController();const t0=Date.now();$('go').textContent='إلغاء';$('o').value='';$('tags').textContent='';sync();
const timer=setInterval(()=>say('جاري الفك... '+Math.round((Date.now()-t0)/1000)+' ثانية'),500);say('جاري الفك...');
try{const r=await fetch('/api?json=1',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,mode:+$('mode').value}),signal:ctl.signal});
const d=await r.json().catch(()=>({}));if(!r.ok||!d.code)throw new Error(d.error||'السيرفر رجع خطأ '+r.status);
clearInterval(timer);$('o').value=d.code;say(d.note);
for(const x of d.detected){const e=document.createElement('span');e.textContent=x;$('tags').append(e)}}
catch(e){clearInterval(timer);say(e.name=='AbortError'?'تم الإلغاء':e.message,true)}
ctl=null;$('go').textContent='فك التشفير';sync()}
let job=null;
async function dump(){
$('ask').hidden=true;const code=$('i').value;$('o').value='';$('tags').textContent='';sync();say('يبدأ الـ Dump العنيف...');
try{const r=await fetch('/dump',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
const d=await r.json();if(!r.ok)return say(d.error,true);try{localStorage.setItem('job',d.id)}catch(e){}watch(d.id)}catch(e){say('تعذر الاتصال بالسيرفر',true)}}
async function watch(id){
job=id;$('go').textContent='إيقاف الـ Dump';let fails=0;
while(job==id){
try{const r=await fetch('/dump/'+id);const d=await r.json();if(!r.ok){say(d.error,true);break}fails=0;
if(d.done){$('o').value=d.code;say(d.note);break}
const kb=Math.round(d.size/1024),st=d.stage||'تحليل';
say('Dump شغال ['+st+']: '+Math.floor(d.seconds/60)+'د '+d.seconds%60+'ث — '+kb+'KB')}
catch(e){if(++fails>5){say('انقطع الاتصال',true);break}}
await new Promise(f=>setTimeout(f,2000))}
if(job==id){job=null;try{localStorage.removeItem('job')}catch(e){}$('go').textContent='فك التشفير';sync()}}
$('go').onclick=()=>{if(job){fetch('/dump/'+job,{method:'DELETE'});return}if(ctl){ctl.abort();return}
if(!$('i').value.trim())return say('الصق السكربت أول',true);$('ask').hidden=false};
$('yes').onclick=()=>{if(!job&&!ctl)dump()};
$('no').onclick=()=>{$('ask').hidden=true;run()};
try{const old=localStorage.getItem('job');if(old)watch(old)}catch(e){}
document.onkeydown=e=>{if((e.ctrlKey||e.metaKey)&&e.key=='Enter')run()};
try{$('i').value=localStorage.getItem('draft')||''}catch(e){}
sync();
</script></body></html>'''


# ============================================================
# ROUTES
# ============================================================
@app.get('/')
def home():
    return Response(PAGE, mimetype='text/html')


@app.get('/test')
def selftest():
    out = run_sandbox('local x = 1 x += 2 loadstring("print(" .. x .. ")")()')
    ok = 'LAYER' in out and 'print(3)' in out
    return Response(('SANDBOX OK\n' if ok else 'SANDBOX FAILED\n') + out, mimetype='text/plain')


def limited():
    now = time.time()
    with LOCK:
        if len(HITS) > 5000:
            HITS.clear()
        recent = [x for x in HITS.get(request.remote_addr, []) if now - x < 60]
        if len(recent) >= 15:
            return True
        HITS[request.remote_addr] = recent + [now]
    return False


@app.post('/dump')
def dump_start():
    if limited():
        return jsonify(error='طلبات كثيرة، انتظر دقيقة'), 429
    code = (request.get_json(silent=True) or {}).get('code')
    if not isinstance(code, str) or not code.strip():
        return jsonify(error='الصق السكربت أول'), 400
    if len(code) > 800_000:
        return jsonify(error='الملف أكبر من 800KB'), 400
    link = LINK.match(code)
    if link:
        try:
            code = fetch(link.group(1))
        except Exception as e:
            return jsonify(error=f'ما قدرت أجيب الرابط: {why(e)}'), 400
    with LOCK:
        for k in [k for k, j in JOBS.items()
                  if j['done'] and time.time() - j['start'] > 3600]:
            del JOBS[k]
        if any(not j['done'] for j in JOBS.values()):
            return jsonify(error='فيه Dump شغال الحين، جرب بعد شوي'), 429
        if len(JOBS) >= 5:
            JOBS.pop(next(iter(JOBS)))
        key = secrets.token_urlsafe(16)
        job = JOBS[key] = {'start': time.time(), 'size': 0, 'done': False,
                           'stop': False, 'stage': 'بدء'}
    threading.Thread(target=dump_worker, args=(job, code), daemon=True).start()
    return jsonify(id=key)


@app.route('/dump/<key>', methods=['GET', 'DELETE'])
def dump_status(key):
    job = JOBS.get(key)
    if not job:
        return jsonify(error='المهمة غير موجودة (يمكن السيرفر أعاد التشغيل)'), 404
    if request.method == 'DELETE':
        job['stop'] = True
    return jsonify(done=job['done'],
                   seconds=int(time.time() - job['start']),
                   size=job['size'],
                   stage=job.get('stage', 'تحليل'),
                   code=job.get('code'),
                   note=job.get('note'))


@app.post('/api')
def api():
    if limited():
        return jsonify(error='طلبات كثيرة، انتظر دقيقة'), 429
    data = request.get_json(silent=True) or {}
    code, mode = data.get('code'), data.get('mode', 4)
    if not isinstance(code, str) or not code.strip():
        return jsonify(error='الصق السكربت الأول'), 400
    if len(code) > 800_000:
        return jsonify(error='الملف أكبر من 800KB'), 400
    link = LINK.match(code)
    if link:
        try:
            code = fetch(link.group(1))
        except Exception as e:
            return jsonify(error=f'ما قدرتش أجيب الرابط: {why(e)}'), 400
    try:
        try:
            m = max(0, min(7, int(mode)))
        except (TypeError, ValueError):
            m = 4
        result = follow_links(deobfuscate(code, m), m)
        if request.args.get('json') == '1':
            result.pop('links', None)
        result['code'] = '-- DEOBF BY WEBSITE V1.7{MARAWAN}\n\n' + result['code']
        return jsonify(result)
    except Exception:
        return jsonify(
            code='-- DEOBF BY WEBSITE V1.7{MARAWAN}\n-- ما قدرتش أفكه، ده السورس زي ما هو\n\n' + code,
            detected=['غير معروف'],
            note='الفك فشل، رجعتلك السورس الأصلي.')


if __name__ == '__main__':
    if '--sandbox' in sys.argv:
        sandbox_child()
    else:
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
