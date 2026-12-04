import base64
import os
import pickle
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import deser_analyzer as D


def labels(findings):
    return [f.label for f in findings]


def sev_for(findings, label_substr):
    for f in findings:
        if label_substr.lower() in f.label.lower():
            return f.severity
    return None


# A pickle whose __reduce__ asks for os.system. It is never unpickled here -
# analyze_blob only disassembles the opcodes - so it is inert test data.
class _Reduce:
    def __reduce__(self):
        return (os.system, ("echo synthetic",))


class BlobDetection(unittest.TestCase):
    def test_pickle_reduce_is_critical(self):
        payload = pickle.dumps(_Reduce())
        f = D.analyze_blob(payload)
        self.assertEqual(sev_for(f, "python pickle"), "high")
        self.assertEqual(sev_for(f, "REDUCE"), "critical")
        self.assertEqual(sev_for(f, "code-exec"), "critical")

    def test_plain_pickle_without_reduce(self):
        f = D.analyze_blob(pickle.dumps({"a": [1, 2, 3], "b": "x"}))
        self.assertIsNotNone(sev_for(f, "python pickle"))
        self.assertIsNone(sev_for(f, "REDUCE"))

    def test_java_gadget_chain(self):
        cls = b"org.apache.commons.collections.functors.InvokerTransformer"
        blob = b"\xac\xed\x00\x05" + b"\x72" + bytes([0, len(cls)]) + cls
        f = D.analyze_blob(blob)
        self.assertEqual(sev_for(f, "java serialized"), "high")
        self.assertEqual(sev_for(f, "known gadget"), "critical")

    def test_java_base64_wrapped(self):
        blob = b"\xac\xed\x00\x05\x72\x00\x04test"
        f = D.analyze_blob(base64.b64encode(blob))
        self.assertIsNotNone(sev_for(f, "encoding"))
        self.assertIsNotNone(sev_for(f, "java serialized"))

    def test_php_object(self):
        f = D.analyze_blob(b'O:7:"Exploit":1:{s:3:"cmd";s:2:"id";}')
        self.assertEqual(sev_for(f, "php serialized"), "high")
        self.assertIsNotNone(sev_for(f, "instantiated classes"))

    def test_ruby_marshal(self):
        f = D.analyze_blob(b"\x04\x08" + b"o:8:Gadget")
        self.assertEqual(sev_for(f, "ruby marshal"), "high")

    def test_dotnet(self):
        f = D.analyze_blob(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00")
        self.assertIsNotNone(sev_for(f, ".net"))

    def test_node_serialize_text(self):
        f = D.analyze_blob(b'{"x":"_$$ND_FUNC$$_function(){return 1}()"}')
        self.assertEqual(sev_for(f, "node-serialize"), "high")

    def test_unsafe_yaml_text(self):
        f = D.analyze_blob(b"!!python/object/apply:os.system ['id']")
        self.assertEqual(sev_for(f, "unsafe yaml"), "high")

    def test_unknown_blob(self):
        f = D.analyze_blob(b"just a normal string value")
        self.assertEqual(sev_for(f, "unrecognized"), "info")


class SourceScan(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self._w("app.py", "import pickle\nx = pickle.loads(request.data)\n")
        self._w("safe.py", "import yaml\ncfg = yaml.safe_load(open('c.yml'))\n")
        self._w("Handler.java", "ObjectInputStream in = new ObjectInputStream(s);\n"
                                "Object o = in.readObject();\n")
        self._w("legacy.php", "<?php $o = unserialize($_COOKIE['u']); ?>\n")
        self._w("worker.rb", "data = Marshal.load(params[:blob])\n")
        os.makedirs(os.path.join(self.d, "node_modules"), exist_ok=True)
        self._w(os.path.join("node_modules", "ignored.py"), "pickle.loads(x)\n")

    def _w(self, rel, body):
        with open(os.path.join(self.d, rel), "w") as fh:
            fh.write(body)

    def test_flags_each_language(self):
        found = labels(D.scan_tree(self.d))
        joined = " ".join(found)
        self.assertIn("app.py:2", joined)
        self.assertIn("Handler.java", joined)
        self.assertIn("legacy.php", joined)
        self.assertIn("worker.rb", joined)

    def test_safe_yaml_not_flagged(self):
        self.assertFalse(any("safe.py" in l for l in labels(D.scan_tree(self.d))))

    def test_skips_vendored_dirs(self):
        self.assertFalse(any("node_modules" in l for l in labels(D.scan_tree(self.d))))


if __name__ == "__main__":
    unittest.main(verbosity=2)
