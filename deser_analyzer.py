#!/usr/bin/env python3
"""
deser-risk-analyzer

Two jobs:

  blob   - take a serialized payload (a captured cookie, a hidden field, a
           message off a queue) and tell you what it is and whether it smells
           like a deserialization-RCE primitive. For Java it digs the class
           names out of the stream and matches them against the usual gadget
           chains; for Python pickle it disassembles the opcodes and flags the
           ones that call code.

  scan   - walk a source tree and point at the places that hand untrusted data
           to an unsafe deserializer (readObject, pickle.loads, unserialize,
           yaml.load, BinaryFormatter, Marshal.load, ...).

No third-party packages - this is all standard library.
"""

import argparse
import base64
import binascii
import gzip
import io
import os
import pickletools
import re
import sys
from collections import namedtuple

Finding = namedtuple("Finding", "severity label detail")

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# --------------------------------------------------------------------------- #
# blob analysis
# --------------------------------------------------------------------------- #

# class/substring markers that show up in public Java gadget chains
JAVA_GADGETS = [
    "InvokerTransformer", "InstantiateTransformer", "ChainedTransformer",
    "ConstantTransformer", "TransformingComparator", "TemplatesImpl",
    "AnnotationInvocationHandler", "LazyMap", "DefaultedMap", "PriorityQueue",
    "BeanComparator", "ToStringBean", "JdbcRowSetImpl", "JndiLookup",
    "CommonsCollections", "CommonsBeanutils", "Clojure", "Groovy", "Spring",
    "Rome", "Hibernate", "C3P0", "Jdk7u21", "FileUpload", "XBean",
]

JAVA_SUSPECT_SCHEMES = ("ldap:", "rmi:", "jndi:", "http:", "dns:")


def _unwrap(raw_bytes):
    """Return a list of (how, bytes) candidates: the input itself, plus base64
    and gzip decodings when they look valid. Lets you paste a cookie as-is."""
    out = [("raw", raw_bytes)]
    text = raw_bytes.strip()
    # base64 / base64url
    try:
        pad = text + b"=" * (-len(text) % 4)
        dec = base64.b64decode(pad.replace(b"-", b"+").replace(b"_", b"/"), validate=False)
        if dec and dec != raw_bytes and len(dec) >= 4:
            out.append(("base64", dec))
    except (binascii.Error, ValueError):
        pass
    # gzip
    for how, b in list(out):
        if b[:2] == b"\x1f\x8b":
            try:
                out.append((how + "+gzip", gzip.decompress(b)))
            except OSError:
                pass
    return out


def _java_classes(blob):
    """Heuristic: pull plausible class names following TC_CLASSDESC (0x72).
    Good enough to spot gadget chains without a full stream parser."""
    names = []
    i = 0
    n = len(blob)
    while i < n:
        if blob[i] == 0x72 and i + 3 <= n:  # TC_CLASSDESC + UTF length
            ln = (blob[i + 1] << 8) | blob[i + 2]
            if 1 <= ln <= 255 and i + 3 + ln <= n:
                chunk = blob[i + 3:i + 3 + ln]
                if re.fullmatch(rb"[\w.$/]+", chunk) and (b"." in chunk or b"/" in chunk):
                    names.append(chunk.decode("latin-1"))
                    i += 3 + ln
                    continue
        i += 1
    seen = []
    for c in names:
        if c not in seen:
            seen.append(c)
    return seen


def analyze_java(blob, findings):
    classes = _java_classes(blob)
    findings.append(Finding("high", "java serialized object",
                             "Stream header AC ED 00 05. Native Java deserialization of "
                             "attacker data is RCE if a gadget chain is on the classpath."))
    if classes:
        findings.append(Finding("info", "classes in stream",
                                ", ".join(classes[:20]) + (" ..." if len(classes) > 20 else "")))
    hits = sorted({g for g in JAVA_GADGETS for c in classes if g.lower() in c.lower()})
    if hits:
        findings.append(Finding("critical", "known gadget markers",
                                "matched " + ", ".join(hits) + " - this looks weaponized, "
                                "not just vulnerable."))
    joined = " ".join(classes).lower()
    if any(s in blob.decode("latin-1", "ignore").lower() for s in JAVA_SUSPECT_SCHEMES) \
            or "jndi" in joined:
        findings.append(Finding("high", "jndi/remote lookup reference",
                                "Payload references ldap/rmi/jndi - a Log4Shell-style "
                                "fetch-and-execute is in play."))


_STRING_OPS = ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
               "STRING", "BINSTRING", "SHORT_BINSTRING")


def analyze_pickle(blob, findings):
    bad = []
    modules = []        # names that are definitely an import (GLOBAL arg)
    strings = []        # string literals (protocol 4+ feeds STACK_GLOBAL from these)
    try:
        for op, arg, _pos in pickletools.genops(blob):
            if op.name in ("GLOBAL", "INST", "OBJ") and arg:
                modules.append(str(arg).replace("\n", "."))
            elif op.name in _STRING_OPS and arg:
                strings.append(str(arg))
            if op.name in ("REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "EXT1", "EXT2", "EXT4"):
                bad.append(op.name)
    except Exception as e:
        findings.append(Finding("medium", "python pickle (truncated?)",
                                "looks like pickle but opcode walk failed: %s" % e))
        return
    findings.append(Finding("high", "python pickle",
                            "pickle.loads on untrusted input is arbitrary code execution "
                            "by design."))
    rx = re.compile(r"\b(os|posix|nt|subprocess|system|popen|exec|eval|builtins|"
                    r"importlib|pty|socket|commands|__import__)\b", re.I)
    dangerous_imports = [m for m in (modules + strings) if rx.search(m)]
    if dangerous_imports:
        findings.append(Finding("critical", "pickle imports code-exec callables",
                                "references: " + ", ".join(sorted(set(dangerous_imports))[:10])))
    elif modules:
        findings.append(Finding("info", "pickle globals", ", ".join(sorted(set(modules))[:10])))
    if "REDUCE" in bad:
        findings.append(Finding("critical", "pickle REDUCE opcode",
                                "__reduce__ is invoked on load - the classic RCE trigger."))


def analyze_php(blob, findings):
    text = blob.decode("latin-1", "ignore")
    objs = re.findall(r'O:\d+:"([^"]+)":', text)
    findings.append(Finding("high", "php serialized data",
                            "Reaches unserialize() -> PHP object injection if a POP chain "
                            "(class with __wakeup/__destruct) exists."))
    if objs:
        findings.append(Finding("medium", "instantiated classes",
                                ", ".join(sorted(set(objs))[:20])))


def analyze_dotnet(blob, findings):
    findings.append(Finding("high", ".net BinaryFormatter / LosFormatter payload",
                            "Base64 begins AAEAAAD///// (BinaryFormatter) or carries a "
                            "ViewState/LosFormatter blob. ysoserial.net gadgets apply."))


def analyze_ruby(blob, findings):
    findings.append(Finding("high", "ruby marshal data",
                            "Marshal.load on untrusted bytes is RCE with a universal gadget "
                            "(e.g. the Gem/DeprecatedInstanceVariableProxy chain)."))


SIGNATURES = [
    # (name, test(bytes) -> bool, handler)
    ("java", lambda b: b[:4] == b"\xac\xed\x00\x05", analyze_java),
    ("pickle", lambda b: b[:1] == b"\x80" and len(b) > 2 and b[1] in range(0, 7), analyze_pickle),
    ("ruby", lambda b: b[:2] == b"\x04\x08", analyze_ruby),
    ("dotnet", lambda b: b[:9] == b"\x00\x01\x00\x00\x00\xff\xff\xff\xff", analyze_dotnet),
    ("php", lambda b: re.match(rb'^[aOs]:\d+[:;]', b.strip()) is not None, analyze_php),
]

# text-ish payloads worth a word even without a binary signature
TEXT_MARKERS = [
    (rb"_\$\$ND_FUNC\$\$_", "high", "node-serialize function payload",
     "node-serialize's unserialize() evals an IIFE - straight RCE."),
    (rb"!!python/(object|module|name)", "high", "unsafe yaml (python tag)",
     "yaml.load without SafeLoader builds arbitrary objects."),
    (rb"!ruby/(object|struct|hash)", "high", "unsafe yaml (ruby tag)",
     "Psych.load on this instantiates arbitrary Ruby objects."),
    (rb"\$type\"\s*:", "medium", "json type hint ($type)",
     "Looks like Json.NET TypeNameHandling - type-confusion / gadget territory."),
    (rb"java\.lang\.|javax\.|org\.apache\.", "low", "java class names in text",
     "Class names in a text payload (XML/JSON) - check XMLDecoder / XStream."),
]


def analyze_blob(raw_bytes):
    findings = []
    best = None
    for how, cand in _unwrap(raw_bytes):
        for name, test, handler in SIGNATURES:
            if test(cand):
                if how != "raw":
                    findings.append(Finding("info", "encoding", "decoded as %s first" % how))
                handler(cand, findings)
                best = name
                break
        if best:
            break

    if not best:
        # no binary signature - scan the text for the softer markers
        for pat, sev, label, note in TEXT_MARKERS:
            if re.search(pat, raw_bytes, re.I):
                findings.append(Finding(sev, label, note))
        if not findings:
            findings.append(Finding("info", "unrecognized",
                                     "No known native-serialization signature. If this value "
                                     "is deserialized server-side, check the parser and enforce "
                                     "a type allowlist anyway."))
    findings.sort(key=lambda f: RANK.get(f.severity, 9))
    return findings


# --------------------------------------------------------------------------- #
# source scan
# --------------------------------------------------------------------------- #
SINKS = [
    # (compiled regex, languages/extensions, severity, why)
    (r"\bObjectInputStream\b|\.readObject\s*\(|\.readUnshared\s*\(",
     (".java",), "high", "Java native deserialization"),
    (r"\bXMLDecoder\b|XStream\s*\(|\.fromXML\s*\(",
     (".java",), "high", "Java XML deserialization (XMLDecoder/XStream)"),
    (r"new\s+Yaml\s*\(\s*\)\s*\.load\b|SnakeYAML",
     (".java",), "high", "SnakeYAML load() without a safe constructor"),
    (r"pickle\.loads?\s*\(|cPickle\.|_pickle\.|\bmarshal\.loads?\s*\(|shelve\.open\s*\(",
     (".py",), "high", "Python pickle/marshal on external data"),
    (r"yaml\.load\s*\((?![^)]*Safe)",
     (".py",), "high", "yaml.load without SafeLoader"),
    (r"jsonpickle\.decode\s*\(",
     (".py",), "medium", "jsonpickle.decode reconstructs arbitrary types"),
    (r"\bunserialize\s*\(",
     (".php",), "high", "PHP unserialize() (object injection)"),
    (r"BinaryFormatter|LosFormatter|ObjectStateFormatter|NetDataContractSerializer|SoapFormatter",
     (".cs",), "high", ".NET unsafe formatter"),
    (r"TypeNameHandling\s*\.\s*(All|Objects|Auto)|SimpleTypeResolver",
     (".cs",), "high", "Json.NET TypeNameHandling enables type injection"),
    (r"Marshal\.load\b|YAML\.load\b(?!_file)|Oj\.load\b",
     (".rb",), "high", "Ruby Marshal/YAML/Oj load"),
    (r"node-serialize|require\(['\"]serialize-javascript|funcster",
     (".js", ".ts"), "medium", "Node serialization library that can eval"),
]
COMPILED_SINKS = [(re.compile(p), exts, sev, why) for p, exts, sev, why in SINKS]

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__",
             "target", ".venv", "venv", "site-packages"}


def scan_tree(root):
    findings = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            rules = [r for r in COMPILED_SINKS if ext in r[1]]
            if not rules:
                continue
            path = os.path.join(dirpath, fname)
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, 1):
                        if len(line) > 4000:
                            continue
                        for rx, _exts, sev, why in rules:
                            if rx.search(line):
                                rel = os.path.relpath(path, root)
                                findings.append(Finding(
                                    sev, "%s:%d" % (rel, lineno),
                                    "%s  ->  %s" % (why, line.strip()[:160])))
            except OSError:
                continue
    findings.sort(key=lambda f: RANK.get(f.severity, 9))
    return findings


# --------------------------------------------------------------------------- #
# output + cli
# --------------------------------------------------------------------------- #
def tint(sev, s):
    if not sys.stdout.isatty():
        return s
    code = {"critical": "1;31", "high": "1;31", "medium": "1;33",
            "low": "1;34", "info": "0;90"}.get(sev, "0")
    return "\033[%sm%s\033[0m" % (code, s)


def report(findings, title):
    print(title)
    print("-" * len(title))
    if not findings:
        print("nothing flagged")
        return 0
    for f in findings:
        print("%s %s" % (tint(f.severity, "[%-8s]" % f.severity), f.label))
        if f.detail:
            print("    " + f.detail)
    worst = min(RANK.get(f.severity, 9) for f in findings)
    return 2 if worst <= RANK["high"] else 1


def read_payload(args):
    if args.input is not None:
        return args.input.encode()
    if args.file:
        with open(args.file, "rb") as fh:
            return fh.read()
    return sys.stdin.buffer.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Spot unsafe serialization in payloads and source.")
    sub = ap.add_subparsers(dest="mode", required=True)

    b = sub.add_parser("blob", help="analyze a serialized payload")
    g = b.add_mutually_exclusive_group()
    g.add_argument("-i", "--input", help="payload as a string (raw or base64)")
    g.add_argument("-f", "--file", help="read the payload from a file")

    s = sub.add_parser("scan", help="scan a source tree for unsafe-deserialization sinks")
    s.add_argument("path", help="directory (or file) to scan")

    args = ap.parse_args(argv)

    if args.mode == "blob":
        findings = analyze_blob(read_payload(args))
        return report(findings, "payload analysis")
    else:
        target = args.path
        if os.path.isfile(target):
            target_root = os.path.dirname(target) or "."
            findings = scan_tree(target_root)
        else:
            findings = scan_tree(target)
        return report(findings, "deserialization sinks under %s" % args.path)


if __name__ == "__main__":
    sys.exit(main())
