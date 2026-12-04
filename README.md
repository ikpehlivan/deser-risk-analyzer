<p align="center">
  <img src="assets/logo.png" width="220" alt="Deserialization Risk Analyzer">
</p>

<h1 align="center">Deserialization Risk Analyzer</h1>

<p align="center">
Deserialization bugs live in two places: the bytes on the wire, and the line of
code that trusts them. This looks at both.
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/dependencies-none-success">
<img alt="tests" src="https://img.shields.io/badge/tests-13%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

```
# what is this blob, and is it dangerous?
python3 deser_analyzer.py blob -i "<base64 or raw payload>"
python3 deser_analyzer.py blob -f captured.bin
cat cookie.txt | python3 deser_analyzer.py blob

# where in the code does untrusted data get deserialized?
python3 deser_analyzer.py scan ./src
```

Standard library only - nothing to install.

## blob

Give it a captured value - a cookie, a hidden field, a message body. It works
out the format, and when it recognises one it goes further:

- **Java** (`AC ED 00 05`) - pulls the class names straight out of the stream
  and matches them against the ones that show up in public gadget chains
  (Commons-Collections, TemplatesImpl, JdbcRowSetImpl and friends). If those are
  present you're not looking at a theoretical bug, you're looking at someone
  else's payload format. References to `ldap://` / `rmi://` / jndi get flagged too.
- **Python pickle** - disassembles the opcodes with `pickletools`, lists the
  globals it imports, and calls out `REDUCE` plus any `os` / `subprocess` /
  `builtins` import - the code-execution path.
- **PHP** (`O:..:"Class"`), **Ruby Marshal** (`04 08`), **.NET** BinaryFormatter
  / ViewState, **node-serialize** function payloads, and unsafe **YAML** tags
  (`!!python/object`, `!ruby/object`).

It base64- and gzip-decodes the input first, so you can paste a cookie without
unwrapping it by hand.

The Java class extraction is a heuristic - it scans for class descriptors rather
than fully parsing the stream - so take the class list as a strong lead, not
gospel. Proto-0 ASCII pickles may not trip it; most real pickles are protocol 2+.

## scan

Walks a tree and flags the sinks that turn serialized input into objects with no
type allowlist:

| Language | what it looks for |
|---|---|
| Java | `ObjectInputStream.readObject`, `XMLDecoder`, `XStream`, `new Yaml().load` |
| Python | `pickle.loads`, `marshal`, `yaml.load` (but not `safe_load`), `jsonpickle` |
| PHP | `unserialize(` |
| .NET | `BinaryFormatter`, `LosFormatter`, Json.NET `TypeNameHandling` |
| Ruby | `Marshal.load`, `YAML.load`, `Oj.load` |
| Node | `node-serialize`, `serialize-javascript`, `funcster` |

Vendored directories (`node_modules`, `vendor`, `venv`, ...) are skipped. Output
is `file:line` with the matching line, worst first; exit code is 2 when anything
high-severity turns up.

Point it only at code and payloads you're allowed to look at.
