from patchsiblings.patterns import arg_shape, extract, is_noise_line


def diff(path, body):
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,9 +1,9 @@\n{body}"


def kinds(pats):
    return sorted((p.kind, p.call, p.new, p.old) for p in pats)


def test_api_swap():
    d = diff("app/loader.py", " def load(raw):\n-    return yaml.load(raw)\n+    return yaml.safe_load(raw)\n")
    assert ("api_swap", "yaml.load", "yaml.safe_load", "") in kinds(extract(d))


def test_api_swap_member():
    d = diff("web/view.js", "-  el.innerHTML = name;\n+  el.textContent = name;\n")
    assert ("api_swap", ".innerHTML=", ".textContent=", "") in kinds(extract(d))


def test_refactor_is_not_a_swap():
    d = diff("x.c", "-  cleanupUserData(&userData);\n+  XML_ParserFree(parser);\n")
    assert not [p for p in extract(d) if p.kind == "api_swap"]


def test_arg_added():
    d = diff("svc/run.py", "-    subprocess.run(cmd)\n+    subprocess.run(cmd, shell=False)\n")
    assert ("arg_added", "subprocess.run", "shell=False", "") in kinds(extract(d))


def test_changed_args_are_not_added():
    d = diff("x.c", "-  n = tcslen(base);\n+  n = tcslen(file);\n")
    assert not [p for p in extract(d) if p.kind == "arg_added"]


def test_missing_guard_with_shape():
    d = diff(
        "lib/parse.c",
        "   size_t n = count;\n+  if (count > SIZE_MAX / sizeof(Item)) return NULL;\n   items = malloc(count * sizeof(Item));\n",
    )
    (p,) = [p for p in extract(d) if p.kind == "missing_guard"]
    assert p.call == "malloc" and p.shape == "arith"


def test_rhs_swap_and_string_noise():
    d = diff(
        "lib/memstore.js",
        "-    this.idx[cookie.domain] = {};\n+    this.idx[cookie.domain] = Object.create(null);\n"
        '-    let result = "{\\n";\n+    let result = "[Object: null prototype] {\\n";\n',
    )
    pats = [p for p in extract(d) if p.kind == "rhs_swap"]
    assert [(p.old, p.new, p.lhs_shape) for p in pats] == [("{}", "Object.create(null)", "[")]


def test_tests_and_docs_ignored():
    d = diff("tests/test_x.py", "-    yaml.load(x)\n+    yaml.safe_load(x)\n")
    assert extract(d) == []


def test_test_files_next_to_code_ignored():
    body = "-    yaml.load(x)\n+    yaml.safe_load(x)\n"
    for path in ("internal/config/config_test.go", "src/parse_test.cc", "pkg/test_loader.py",
                 "web/app.test.ts", "web/app.spec.js", "lib/user_spec.rb", "src/main/FooTest.java"):
        assert extract(diff(path, body)) == [], path
    # ordinary source files that merely contain "test" still count
    for path in ("src/contest.py", "lib/Latest.java", "app/attestation.go"):
        assert extract(diff(path, body)) != [], path


def test_helpers():
    assert arg_shape("n * sizeof(int)") == "arith"
    assert arg_shape("buf[i]") == "index"
    assert is_noise_line("// we avoid malloc(x) here", "malloc")
    assert is_noise_line("#  define MALLOC(parser, s) (x)", "MALLOC")
    assert is_noise_line("destroyBindings(BINDING *b, XML_Parser p) {", "destroyBindings")
    assert is_noise_line("def load(raw):", "load")
    assert not is_noise_line("    p = malloc(n * 4);", "malloc")
