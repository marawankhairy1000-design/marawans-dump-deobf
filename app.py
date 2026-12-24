"""MARAWAN DEOBF WEBSITE v1.6 - Lua deobfuscator (static folding + sandbox).
CHANGELOG: Render deploy; sandbox timeout/env/import guard, debug/Vector3/Color3 stubs, time budget;
string/math folding; eval() removed; 20 passes; bytecode detection; more URL forms, 8 links, per-host limit;
/api?json=1; TTL cache; mode validation; ROT13 and XOR 0xAA; raw sandbox log.
"""
import base64, codecs, hashlib, http.client, time, ipaddress, os, re, subprocess, sys, urllib.parse
from flask import Flask, request, jsonify, Response

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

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

ARITH = {'+','-','*','/','%','^','//'}

def fold_numbers(t):
    """Solve constant maths: nested ( ), + - * / // % ^ and unary minus."""
    before = {None,'(',',','[','{','=',';','return','and','or','then','do','else','==','~=','<','>','<=','>=','..','if','while','elseif','until','in'}
    after = {None,')',',',']','}',';','and','or','then','do','end','else','elseif','until','==','~=','<','>','<=','>=','..'}
    def sym(i): return t[i][1] if i < len(t) and t[i][0] != 'str' else None
    def chain(i, ops, sub, depth):
        v, i = sub(i, depth)
        while sym(i) in ops:
            op = sym(i); r, i = sub(i + 1, depth)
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
        if sym(i) == '-':
            v, i = unary(i + 1, d + 1); return -v, i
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
def evaluate(items):
    """Precedence evaluator for num (+ - * %) num ... ; no eval()."""
    total, sign, term, op = 0, 1, items[0], None
    for op, n in zip(items[1::2], items[2::2]):
        if op == '*': term *= n
        elif op == '%': term %= n
        elif op in ('+', '-'):
            total += sign * term; sign, term = (1 if op == '+' else -1), n
        else: raise ValueError('operator')
    return total + sign * term

def fold_string_ops(t):
    """Constant string.sub/len/rep and math.floor/ceil/abs calls."""
    out, i = [], 0
    while i < len(t):
        w = [x[1] for x in t[i:i+4]]
        if len(w) == 4 and w[0] in ('string','math') and w[1] == '.' and w[3] == '(' and not (out and out[-1][1] in ('.', ':')):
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
                    elif name in ('math.floor','math.ceil','math.abs') and len(v) == 1 and args[0][0] == 'num' and v[0] >= 0:
                        r = ('num', str(int(v[0]) + (name == 'math.ceil' and v[0] != int(v[0]))) if name != 'math.abs' else args[0][1])
                    if r: out.append(r); i = j + 1; continue
                except (ValueError, TypeError, OverflowError): pass
        out.append(t[i]); i += 1
    return out

def fold_math(t):
    """bit32.bxor(1,2) and sums such as 100+4*2 between delimiters -> one number."""
    bitops = {'bxor': lambda a, b: a ^ b, 'band': lambda a, b: a & b, 'bor': lambda a, b: a | b}
    plain = lambda x: x[0] == 'num' and re.fullmatch(r'\d{1,10}|0[xX][0-9a-fA-F]{1,8}', x[1])
    out, i = [], 0
    while i < len(t):
        w = t[i:i+8]
        if (len(w) == 8 and w[0][1] == 'bit32' and w[1][1] == '.' and w[2][1] in bitops and w[3][1] == '('
                and plain(w[4]) and w[5][1] == ',' and plain(w[6]) and w[7][1] == ')'
                and not (out and out[-1][1] in ('.', ':'))):
            out.append(('num', str(bitops[w[2][1]](number(w[4][1]), number(w[6][1])) & 0xFFFFFFFF))); i += 8; continue
        if out and out[-1][1] in ('(', ',', '[') and plain(t[i]):
            j = i + 1
            while j - i < 30 and j + 1 < len(t) and t[j][1] in ('+','-','*','%') and plain(t[j+1]): j += 2
            if j > i + 1 and j < len(t) and t[j][1] in (')', ',', ']'):
                try:
                    r = evaluate([number(x[1]) if x[0] == 'num' else x[1] for x in t[i:j]])
                    if 0 <= r < 2**53: out.append(('num', str(r))); i = j; continue
                except ZeroDivisionError: pass
        out.append(t[i]); i += 1
    return out


def fold_table_concat(t):
    """Fold table.concat({constant strings}, separator) without executing Lua."""
    out, i = [], 0
    while i < len(t):
        if (i + 5 < len(t) and [x[1] for x in t[i:i+4]] == ['table', '.', 'concat', '(']
                and t[i+4][1] == '{' and not (out and out[-1][1] in ('.', ':'))):
            j, values = i + 5, []
            valid = True
            while j < len(t) and t[j][1] != '}':
                if t[j][0] != 'str':
                    valid = False
                    break
                values.append(t[j][1]); j += 1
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
                if j < len(t) and t[j][1] == ',' and j + 2 < len(t) and t[j+1][0] == 'str' and t[j+2][1] == ')':
                    sep = t[j+1][1]; j += 3
                elif j < len(t) and t[j][1] == ')':
                    j += 1
                else:
                    out.append(t[i]); i += 1; continue
                out.append(('str', sep.join(values)))
                i = j
                continue
        out.append(t[i]); i += 1
    return out


def fold_bit32(t):
    """Fold constant bit32 operations with one or more numeric arguments."""
    funcs = {
        'band': lambda a, b: a & b,
        'bor': lambda a, b: a | b,
        'bxor': lambda a, b: a ^ b,
    }
    out, i = [], 0
    while i < len(t):
        if (i + 4 < len(t) and t[i][1] == 'bit32' and t[i+1][1] == '.'
                and t[i+2][1] in (*funcs, 'bnot', 'lshift', 'rshift')
                and t[i+3][1] == '(' and not (out and out[-1][1] in ('.', ':'))):
            name, j, args, expect = t[i+2][1], i+4, [], True
            while j < len(t) and len(args) < 8:
                if t[j][0] != 'num':
                    expect = False; break
                try: args.append(number(t[j][1]))
                except (ValueError, OverflowError): expect = False; break
                j += 1
                if j < len(t) and t[j][1] == ',':
                    j += 1
                    continue
                break
            if expect and j < len(t) and t[j][1] == ')' and args:
                try:
                    if name in funcs and len(args) >= 2:
                        value = args[0]
                        for n in args[1:]: value = funcs[name](value, n)
                    elif name == 'bnot' and len(args) == 1:
                        value = ~args[0]
                    elif name == 'lshift' and len(args) == 2:
                        value = (args[0] << max(0, min(31, int(args[1]))))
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

def inline_tables(t):
    """local T={"a","b"} ... T[2]  ->  "b", only when T is never written or passed around."""
    for i in range(len(t) - 4):
        if not (t[i][1] == 'local' and t[i+1][0] == 'name' and t[i+2][1] == '=' and t[i+3][1] == '{'):
            continue
        name, j, items = t[i+1][1], i + 4, []
        while j + 1 < len(t) and t[j][0] == 'str':
            items.append(t[j]); j += 1
            if t[j][1] not in (',', ';'): break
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
    """a["b"] -> a.b, _G.print -> print, junk local names -> readable ones."""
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
                and not (out and out[-1][1] in ('.', ':'))):
            i += 2
        out.append(t[i]); i += 1
    t = out
    used, new, count = {v for k, v in t if k == 'name'}, {}, 0
    for i in range(len(t) - 7):
        w = [x[1] for x in t[i:i+7]]
        if w[0] == 'local' and w[2:4] == ['=', 'game'] and w[4] in (':', '.') and w[5] == 'GetService':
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
            field = before in ('.', ':') or (braces and braces[-1] == '{' and before in ('{', ',', ';')
                                             and i+1 < len(t) and t[i+1][1] == '=')
            if not field: v = new[v]
        result.append((k, v))
    return result

def fold_strings(t):
    """string.reverse/lower/upper("x") -> the result."""
    funcs = {'reverse': lambda x: x[::-1],
             'lower': lambda x: x.encode('latin-1','replace').lower().decode('latin-1'),
             'upper': lambda x: x.encode('latin-1','replace').upper().decode('latin-1')}
    out, i = [], 0
    while i < len(t):
        m = t[i:i+7]
        if (len(m) == 7 and m[0][1] == '(' and m[1][0] == 'str' and m[2][1] == ')' and m[3][1] == ':' and m[4][1] in funcs
                and m[5][1] == '(' and m[6][1] == ')'
                and not (out and (out[-1][1] in (')', ']') or out[-1][0] == 'str' or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS))):
            out.append(('str', funcs[m[4][1]](m[1][1]))); i += 7; continue
        w = t[i:i+6]
        if (len(w) == 6 and w[0][1] == 'string' and w[1][1] == '.' and w[2][1] in funcs and w[3][1] == '('
                and w[4][0] == 'str' and w[5][1] == ')' and not (out and out[-1][1] in ('.', ':'))):
            out.append(('str', funcs[w[2][1]](w[4][1]))); i += 6; continue
        out.append(t[i]); i += 1
    return out

def _constant_string_expr(tokens):
    """Evaluate a deliberately small, side-effect-free subset of Lua string expressions."""
    if not tokens:
        return None
    t = tokens
    # Resolve nested compile-time operations, but never execute user Lua.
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
    """Resolve safe constant locals and open literal/constant loadstring payloads."""
    # Only propagate locals whose identifier appears exactly twice (declaration + one use),
    # and whose RHS is a statically evaluable string expression.
    counts = {}
    for k, v in t:
        if k == 'name':
            counts[v] = counts.get(v, 0) + 1

    consts = {}
    for i in range(len(t) - 3):
        if t[i][1] != 'local' or t[i+1][0] != 'name' or t[i+2][1] != '=':
            continue
        name = t[i+1][1]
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
        value = _constant_string_expr(t[i+3:j])
        if value is not None:
            consts[name] = value

    # Replace only the single safe use of a propagated local.
    if consts:
        replaced = set()
        out = []
        for i, item in enumerate(t):
            if item[0] == 'name' and item[1] in consts and item[1] not in replaced:
                # Do not rewrite declaration, field names, labels, or assignment targets.
                if i >= 2 and t[i-1][1] == '=' and t[i-2][1] == 'local':
                    out.append(item); continue
                if i + 1 < len(t) and t[i+1][1] == '=':
                    out.append(item); continue
                if i and t[i-1][1] in ('.', ':'):
                    out.append(item); continue
                out.append(('str', consts[item[1]]))
                replaced.add(item[1])
            else:
                out.append(item)
        t = out

    out, i, opened = [], 0, 0
    while i < len(t):
        if (t[i][1] in ('loadstring', 'load') and i+3 < len(t)
                and t[i+1][1] == '(' and t[i+3][1] == ')'
                and not (out and out[-1][1] in ('.', ':', 'function'))):
            arg = t[i+2]
            code = arg[1] if arg[0] == 'str' else None
            if code is not None and code[:1] != '\x1b':
                inner = lex(code)
                depth = sum((x[1] in ('(', '[', '{')) - (x[1] in (')', ']', '}'))
                            for x in inner if x[0] == 'sym')
                if inner and depth == 0:
                    if out and (out[-1][0] in ('num','str') or out[-1][1] in (')',']','}','end')
                                or out[-1][0] == 'name' and out[-1][1] not in KEYWORDS):
                        out.append(('sym', ';'))
                    out += [('sym','('), ('name','function'), ('sym','('), ('sym','...'),
                            ('sym',')'), *inner, ('name','end'), ('sym',')')]
                    i += 4
                    opened += 1
                    continue
        out.append(t[i])
        i += 1
    return out, opened

def peel(t):
    """Drop the (function(...) X end)() wrapper when it holds the whole script."""
    head, tail = ['(', 'function', '(', '...', ')'], ['end', ')', '(', ')']
    while True:
        a, b = 0, len(t)
        while a < b and t[a][1] in (';', 'return'): a += 1
        while b > a and t[b-1][1] == ';': b -= 1
        if [x[1] for x in t[a:a+5]] != head or [x[1] for x in t[b-4:b]] != tail: return t
        depth = 0
        for i in range(a, b - 3):
            k, v = t[i]
            if k == 'sym' and v == '(': depth += 1
            elif k == 'sym' and v == ')': depth -= 1
            if depth == 0: return t   # wrapper closed early: these are two separate calls
        t = t[a+5:b-4]

def unwrap(t):
    """Replace a script that is only loadstring("...")() with its payload."""
    v = [x for x in t if x[1] != ';' or x[0] == 'str']
    if v and v[0][1] == 'return': v = v[1:]
    if (len(v) >= 6 and v[0][1] in ('loadstring','load') and v[1][1] == '(' and v[2][0] == 'str'
            and [x[1] for x in v[3:]] == [')','(',')']):
        return lex(v[2][1])

KEYWORDS = set('and break do else elseif end false for function goto if in local nil not or repeat return then true until while continue'.split())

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
        glue = (not cur or s in (',',';',')',']','.',':') or cur.endswith(('(','[','.',':','#'))
                and not cur.endswith('..') or (s in ('(','[') and ends))
        cur += s if glue else ' ' + s
        if word:
            if v == 'function': header = parens
            if v == '(': parens += 1
            elif v == ')':
                parens -= 1
                if header is not None and parens == header:
                    header = None; flush(); depth += 1
            elif v in ('then','do','repeat','else'): flush(); depth += 1
            elif v == ';': flush()
            elif v == 'end': flush() if parens == 0 else None
        prev = (k, v)
    flush()
    return '\n'.join(lines)

SIGNS = [
    ('Lua bytecode', r'\\27Lua|\\x1bLua|\x1bLua'), ('Luraph', r'(?i)luraph|LPH[!_$%&|~+]'), ('Moonveil', r'(?i)moonveil'),
    ('MoonSec', r'(?i)moonsec'), ('IronBrew', r'(?i)ironbrew|IronBrikked'),
    ('Prometheus', r'(?i)prometheus'), ('WeAreDevs', r'(?i)wearedevs'),
    ('loadstring', r'\bloadstring\s*\('), ('string.char', r'string\.char\s*\('),
    ('XOR', r'bxor'), ('Reversed string', r'string\.reverse|:reverse\('), ('Remote loader', r'HttpGet'),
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


def _looks_like_lua(text):
    if not text or len(text) < 8:
        return False
    hits = len(re.findall(r'\b(function|local|return|if|then|end|for|while|game|GetService|loadstring|print)\b', text))
    symbols = sum(text.count(x) for x in ('=', '(', ')', '.', ';'))
    return hits >= 1 and symbols >= 2 and sum(c.isprintable() or c in '\r\n\t' for c in text) / len(text) > .92

def decode_encoded_literals(tokens):
    """Decode common encoded Lua source literals only when the result looks like code."""
    out = []
    for kind, value in tokens:
        if kind != 'str' or not isinstance(value, str) or len(value) < 12:
            out.append((kind, value)); continue
        candidates = []
        # Base64
        if len(value) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value):
            try:
                raw = base64.b64decode(value, validate=True)
                candidates.append(raw.decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                pass
        # Hexadecimal byte strings
        compact = value.removeprefix('0x').removeprefix('0X')
        if len(compact) >= 16 and len(compact) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', compact):
            try: candidates.append(bytes.fromhex(compact).decode('utf-8'))
            except (ValueError, UnicodeDecodeError): pass
        # Reversal and ROT13 are common lightweight wrappers
        candidates.extend((value[::-1], codecs.encode(value, 'rot13')))
        # Single-byte XOR: accept only a strong Lua-source match
        if not value.startswith(('http://', 'https://')):
            raw = value.encode('latin-1', 'ignore')
            if len(raw) <= 12000:
                for key in range(1, 256):
                    try: decoded = bytes(b ^ key for b in raw).decode('utf-8')
                    except UnicodeDecodeError: continue
                    if _looks_like_lua(decoded):
                        candidates.append(decoded); break
        decoded = next((x for x in candidates if x != value and _looks_like_lua(x)), None)
        out.append(('str', decoded) if decoded is not None else (kind, value))
    return out

def deobfuscate(src, mode):
    detected = [n for n, p in SIGNS if re.search(p, src)]
    if mode == 0:  # auto: run the sandbox whenever the text shows runtime encoding
        simple = set(detected) <= {'string.char', 'Escaped strings'} and 'load' not in src
        mode = 4 if simple and detected else 5
    t, layers, passes = lex(src), 0, 0
    for _ in range(20 if mode >= 3 else 1):
        before = t
        if mode >= 2:
            t = decode_encoded_literals(t)
            t = fold_concat(fold_table_concat(inline_tables(fold_char(fold_bit32(fold_math(fold_numbers(t)))))))
        if mode >= 7: t = fold_concat(fold_table_concat(fold_string_ops(fold_strings(fold_char(fold_bit32(fold_math(t)))))))
        inner = unwrap(t) if mode >= 3 else None
        if inner is not None: t, layers = inner, layers + 1
        if mode >= 7:
            t, opened = expand_loads(t); layers += opened
        if t != before: passes += 1
        if t == before: break
    strings = list(dict.fromkeys(v for k, v in t if k == 'str'))
    whiles = sum(v == 'while' for _, v in t)
    vm = any(n in detected for n in ('Luraph','Moonveil','MoonSec','IronBrew')) or (whiles and len(src) > 5000 and len(strings) and src.count('[') > 200)
    code = pretty(simplify(peel(t) if mode >= 7 else t) if mode >= 2 else t)
    links, clean = [], mode >= 7
    extra = []
    if 4 <= mode < 7:
        hid = hidden_strings(strings)
        if hid: extra += ['', '-- Hidden strings:'] + ['-- ' + h for h in hid[:200]]
        names = [quote(s) for s in strings if readable(s)]
        if names: extra += ['', '-- Constants:'] + ['-- ' + s[:500] for s in names[:500]]
    note = f'تم تنفيذ {passes} جولة معالجة، واستخراج {layers} طبقة تحميل مؤكدة. الجولات ليست عدد طبقات التشفير.'
    if vm: note += ' السكربت ده محمي بـ VM: الناتج تنظيف وثوابت ظاهرة فقط، مش الكود الأصلي.'
    if mode >= 5:
        log = run_sandbox(src)
        links = INNER.findall(log)
        if '--[[LAYER]]' not in log and re.search(r'function|local', log) and clean:
            extra += ['', '-- ===== Raw sandbox log =====', log]
        layers_found = re.findall(r'--\[\[LAYER\]\]\n(.*?)\n--\[\[END\]\]', log, re.S)
        if layers_found:
            def opened(text):
                tokens = fold_concat(fold_table_concat(fold_strings(fold_char(fold_bit32(fold_math(lex(text)))))))
                return pretty(simplify(peel(expand_loads(inline_tables(tokens))[0])))
            shown = [opened(x) for x in dict.fromkeys(layers_found[:40])]
            shown = list(dict.fromkeys(shown))
            final = [x for x in shown if not re.search(r'\bload(string)?\s*\(', x)] or shown[-1:]
            decoded = '\n\n'.join(final[-6:])
            code = decoded if clean else decoded + '\n\n-- ===== Original (cleaned) =====\n' + code
            note += f' الـ Sandbox لقط {len(layers_found)} طبقة.'
        if not clean: extra += ['', '-- ===== Sandbox log =====', log]
    if clean and re.search(r'\bload(string)?\s*\(', code): note += ' بقيت طبقة loadstring ديناميكية أو تعتمد على قيم وقت التشغيل ولم يمكن إثبات محتواها بالتحليل الساكن.'
    return {'links': links, 'code': code + '\n' + '\n'.join(extra), 'detected': detected or ['غير معروف'], 'note': note}

# ---------- Sandbox engine: real Lua 5.1 in an isolated, time-limited process ----------
LUA = r"""
local src = ...
local stdout, size, n = io.stdout, 0, 0
local rawload, rawconcat, sub, fmt, tostr, typ, sel = loadstring, table.concat, string.sub, string.format, tostring, type, select
local function log(s) if n < 3000 and size < 600000 then n = n + 1; size = size + #s; stdout:write(s, "\n"); stdout:flush() end end
local function show(v)
  if typ(v) == "string" then return fmt("%q", sub(v, 1, 4000)) end
  if typ(v) == "number" or typ(v) == "boolean" or v == nil then return tostr(v) end
  return "<" .. typ(v) .. ">"
end
local env = {}
local names = setmetatable({}, {__mode = "k"})
local function proxy(name)
  local p = newproxy(true); local m = getmetatable(p); names[p] = name
  m.__index = function(_, k) return proxy(name .. "." .. tostr(k)) end
  m.__newindex = function(_, k, v) log(name .. "." .. tostr(k) .. " = " .. show(v)) end
  m.__call = function(_, ...)
    local a = {}
    for i = 1, sel("#", ...) do local v = sel(i, ...); a[i] = names[v] or show(v) end
    local c = name .. "(" .. rawconcat(a, ", ") .. ")"; log(c); return proxy(c)
  end
  m.__tostring = function() return name end
  m.__concat = function(a, b) return tostr(a) .. tostr(b) end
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
env.debug = {getinfo = function() return {source = "", currentline = 0} end, traceback = function() return "" end,
  sethook = nothing, getupvalue = nothing, setupvalue = nothing, getlocal = nothing}
env.Vector3 = {new = function(x, y, z) x, y, z = x or 0, y or 0, z or 0; return {X = x, Y = y, Z = z, Magnitude = math.sqrt(x*x + y*y + z*z)} end}
local function color(r, g, b) return {R = r, G = g, B = b} end
env.Color3 = {new = color, fromRGB = color}
local function wait() waits = waits + 1; if waits > 500 or os.clock() - t0 > budget then error("time budget exceeded", 0) end return 0.03 end
local function run(f, ...) if typ(f) == "function" then local ok, e = pcall(f, ...); if not ok then log("-- task error: " .. tostr(e)) end end end
env.wait, env.spawn, env.tick, env.time = wait, run, os.clock, os.clock
env.delay = function(_, f, ...) run(f, ...) end
env.task = {wait = wait, spawn = run, defer = run, delay = env.delay}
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
env.typeof = typ
setmetatable(env, {__index = function(_, k) return proxy(tostr(k)) end})
getmetatable("").__index = env.string
local f, e = rawload(src, "input")
if not f then return "-- syntax error: " .. tostr(e) end
setfenv(f, env)
local ok, err = pcall(f)
if not ok then log("-- stopped: " .. tostr(err)) end
return ""
"""

def sandbox_child():
    try: from lupa.lua51 import LuaRuntime
    except ImportError as e:
        sys.stdout.write('-- sandbox engine unavailable: ' + str(e) + '\n'); sys.exit(0)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (600 * 1024 * 1024,) * 2)
    except (ImportError, ValueError, OSError): pass
    lua = LuaRuntime(encoding='latin-1', register_eval=False, register_builtins=False, unpack_returned_tuples=True)
    sys.stdout.buffer.write(str(lua.execute(LUA, sys.stdin.buffer.read().decode('latin-1'))).encode('latin-1', 'replace'))

def luau_to_lua(src):
    """Rewrite name += expr (also -= *= /= %= ^= ..=) so Lua 5.1 can run it."""
    ops = {'+=', '-=', '*=', '/=', '%=', '^=', '..='}
    t = lex(src)
    if not any(k == 'sym' and v in ops for k, v in t): return src
    binary = ARITH | {'..','==','~=','<=','>=','<','>','and','or','.',':','(','[','{'}
    def operand_end(x):
        return x[0] in ('num','str') or x[1] in (')',']','}','end','true','false','nil') or x[0] == 'name' and x[1] not in KEYWORDS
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
            if not (a and t[a-1][1] in ('.', ':')) and ('name','function') not in rhs:
                new = [('sym','='), *t[a:i], ('sym', v[:-1]), ('sym','('), *rhs, ('sym',')')]
                t[i:j] = new
        i += 1
    return ' '.join(quote(v) if k == 'str' else v for k, v in t)

def run_sandbox(src):
    timeout = int(os.environ.get('SANDBOX_TIMEOUT', '20'))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path), SANDBOX_TIMEOUT=str(timeout))
    try:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), '--sandbox'], input=luau_to_lua(src).encode('utf-8'),
                           capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b'').decode('utf-8', 'replace') + '\n-- انتهى الوقت، دي النتيجة لحد ما وقف'
    if r.returncode: return '-- المحرك فشل: ' + (r.stderr.decode('utf-8', 'replace').strip().splitlines() or ['بدون رسالة (غالبا الذاكرة)'])[-1][:300]
    return r.stdout.decode('utf-8', 'replace')

# ---------- Fetch a script from a public link (private addresses are refused) ----------
def public_only(base):
    class Conn(base):
        def connect(self):
            super().connect()
            ip = ipaddress.ip_address(self.sock.getpeername()[0])
            if not ip.is_global:
                self.close(); raise ValueError('private address')
    return Conn

def raw_link(url):
    url = re.sub(r'^https?://github\.com/([^/]+/[^/]+)/blob/', r'https://raw.githubusercontent.com/\1/', url)
    return re.sub(r'^https?://pastebin\.com/(?!raw/)(\w{8})$', r'https://pastebin.com/raw/\1', url)

INNER = re.compile(r"""(?:HttpGet(?:Async)?|performHttpRequest|loadstring|load|(?:RequestAsync|request|http_request)\s*\(\s*\{[^}]*?Url\s*=)\s*\(?[^"'(){}]*["'](https?://[^"'\s]+)["']""")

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
            # v1.2 runs the first linked script in the sandbox too, then follows its links once more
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
        if u.scheme not in ('http', 'https') or not u.hostname or u.port not in (None, 80, 443): raise ValueError('bad url')
        cls = http.client.HTTPSConnection if u.scheme == 'https' else http.client.HTTPConnection
        c = public_only(cls)(u.hostname, u.port, timeout=5)
        try:
            path = urllib.parse.quote(u.path or '/', safe="/%:@!$&'()*+,;=-._~")
            c.request('GET', path + ('?' + u.query if u.query else ''), headers={'User-Agent': 'Roblox/WinInet'})
            r = c.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                url = urllib.parse.urljoin(url, r.headers.get('Location', '')); continue
            if r.status != 200: raise ValueError(f'HTTP {r.status}')
            data = r.read(3_000_001)
            if len(data) > 3_000_000: raise ValueError('الملف أكبر من 3MB')
            if data.startswith(b'\x1bLua'): return '-- bytecode payload, cannot decode statically'
            return data.decode('utf-8', 'replace')
        finally: c.close()
    raise ValueError('redirects')

LINK = re.compile(r"""^\s*(?:loadstring\s*\(\s*game\s*:\s*HttpGet(?:Async)?\s*\(\s*)?["']?(https?://[^\s"')]+)["']?(?:\s*(?:,\s*true)?\s*\)\s*\)\s*\(\s*\))?\s*;?\s*$""")

CACHE = {}
_deobfuscate = deobfuscate

def deobfuscate(src, mode):
    key = hashlib.sha256(f'{src}:{mode}'.encode('utf-8', 'replace')).hexdigest()
    hit = CACHE.get(key)
    if hit and time.time() - hit[1] < 300: return dict(hit[0])
    if len(src) > 500_000:  # too heavy for the folding passes on a small server
        detected = [n for n, p in SIGNS if re.search(p, src)] or ['غير معروف']
        return {'links': [], 'code': src, 'detected': detected,
                'note': f'السكربت حجمه {len(src)//1000}KB: تم إرجاعه دون معالجة لتجنب استهلاك موارد السيرفر. جرّب تقسيمه.'}
    result = _deobfuscate(src, mode)
    if len(CACHE) >= 50: CACHE.pop(min(CACHE, key=lambda k: CACHE[k][1]), None)
    CACHE[key] = (dict(result), time.time())
    return result

PAGE = '''<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MARAWAN DEOBF WEBSITE v1.6</title><style>
:root{--bg:#1b1035;--box:#120a26;--line:#4b3a7a;--ink:#f4f0ff;--hi:#7cf5d0;--go:#ff5d8f}
*{box-sizing:border-box}body{margin:auto;max-width:1100px;padding:16px;background:var(--bg);color:var(--ink);font:16px/1.6 Tahoma,sans-serif}
h1{direction:ltr;text-align:center;font:900 clamp(24px,6vw,46px)/1.1 "Arial Black",sans-serif;color:var(--hi);text-shadow:4px 4px 0 var(--go);margin:18px 0 24px}
textarea,select,button,#d{width:100%;margin:6px 0;padding:14px;border:2px solid var(--line);border-radius:10px;background:var(--box);color:var(--ink);font:inherit}
textarea{height:42vh;direction:ltr;font:13px/1.5 Consolas,monospace;resize:vertical}
#d{display:block;border-style:dashed;text-align:center;cursor:pointer}#f{display:none}
button{cursor:pointer;font-weight:bold}#go{background:var(--go);border-color:var(--go);color:#1b1035;font-size:20px}
button:disabled{opacity:.5}:focus-visible{outline:3px solid var(--hi)}
#s{color:var(--hi);min-height:1.6em}
@media(min-width:800px){main{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
</style>
<h1>MARAWAN DEOBF WEBSITE v1.6</h1>
<main><section><label id="d" for="f">ارفع ملف أو اسحبه هنا</label><textarea id="i" maxlength="800000" placeholder="الصق سكربت Lua/Luau أو رابط raw أو loadstring(game:HttpGet(...))"></textarea><small id="count">0 / 800000</small>
<input type="file" id="f" accept=".lua,.luau,.txt">
<select id="m"><option value="7" selected>v1.6: فك تعبيرات المتغيرات + loadstring + bit32 + table.concat</option><option value="6">v1.2: كل المحركات + كل الطبقات + الروابط</option><option value="0">تلقائي: يتعرف على التشفير ويختار</option><option value="1">1 - ترتيب الكود</option><option value="2">2 - فك النصوص والأرقام</option>
<option value="3">3 - فك طبقات loadstring</option><option value="4">4 - أقصى: كشف base64 و XOR والثوابت</option><option value="5">5 - Sandbox: تشغيل معزول ولقط الطبقات والسلوك</option></select>
<button id="go">فك التشفير</button><button type="button" id="clear">مسح الكل</button><p id="s" role="status"></p></section><section>
<textarea id="o" readonly placeholder="الناتج"></textarea><button id="c">نسخ الناتج</button><button id="dl">تنزيل result.lua</button></section></main>
<script>
const $=id=>document.getElementById(id);
async function load(x){if(!x)return;if(x.size>800000){$('s').textContent='الملف أكبر من 800KB';return}$('i').value=await x.text();$('d').textContent=x.name;count()}\nfunction count(){$('count').textContent=$('i').value.length.toLocaleString()+' / 800000'}\n$('i').addEventListener('input',count);$('clear').onclick=()=>{$('i').value='';$('o').value='';$('s').textContent='';$('d').textContent='ارفع ملف أو اسحبه هنا';count()};
$('f').onchange=()=>load($('f').files[0]);
document.ondragover=e=>e.preventDefault();document.ondrop=e=>{e.preventDefault();load(e.dataTransfer.files[0])};
$('dl').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([$('o').value]));a.download='result.lua';a.click()};
$('c').onclick=async()=>{try{await navigator.clipboard.writeText($('o').value);$('s').textContent='تم نسخ الناتج'}catch(e){$('o').select();document.execCommand('copy');$('s').textContent='تم النسخ'}};
$('go').onclick=async()=>{$('s').textContent='جاري الفك...';$('go').disabled=true;$('o').value='';
try{const r=await fetch('/api?json=1',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:$('i').value,mode:+$('m').value})});
const d=await r.json();if(!r.ok)throw d.error;$('o').value=d.code;$('s').textContent='الكشف: '+d.detected.join(', ')+' | '+d.note}
catch(e){$('o').value=$('i').value;$('s').textContent='فشل الفك: '+(typeof e=='string'?e:'تأكد من حجم الملف والاتصال')}
$('go').disabled=false};
</script></html>'''

@app.get('/')
def home():
    return Response(PAGE, mimetype='text/html')

@app.get('/test')
def selftest():
    out = run_sandbox('local x = 1 x += 2 loadstring("print(" .. x .. ")")()')
    ok = 'LAYER' in out and 'print(3)' in out
    return Response(('SANDBOX OK\n' if ok else 'SANDBOX FAILED\n') + out, mimetype='text/plain')

@app.post('/api')
def api():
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
        result['code'] = '-- DEOBF BY WEBSITE V1.6{MARAWAN}\n\n' + result['code']
        return jsonify(result)
    except Exception:
        return jsonify(code='-- DEOBF BY WEBSITE V1.6{MARAWAN}\n-- ما قدرتش أفكه، ده السورس زي ما هو\n\n' + code,
                       detected=['غير معروف'], note='الفك فشل، رجعتلك السورس الأصلي.')

if __name__ == '__main__':
    if '--sandbox' in sys.argv:
        sandbox_child()
    else:
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
