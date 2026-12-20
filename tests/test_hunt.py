import json
import os
import subprocess

from patchsiblings.cli import main as cli
from patchsiblings.miner import find_fix_commits, hunt, patterns_for

ENV = dict(
    os.environ,
    GIT_AUTHOR_NAME="t",
    GIT_AUTHOR_EMAIL="t@t",
    GIT_COMMITTER_NAME="t",
    GIT_COMMITTER_EMAIL="t@t",
    GIT_CONFIG_GLOBAL="/dev/null",
)

V1 = """import yaml
import subprocess


def load_config(raw):
    return yaml.load(raw)


def load_plugin(raw):
    return yaml.load(raw)


def run(cmd):
    subprocess.run(cmd)


def run2(cmd):
    subprocess.run(cmd)
"""


def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, env=ENV, check=True, capture_output=True, text=True).stdout.strip()


def make_repo(tmp_path):
    r = tmp_path / "proj"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "app.py").write_text(V1)
    (r / "tests").mkdir()
    (r / "tests" / "test_app.py").write_text("yaml.load(x)\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "init")
    fixed = V1.replace(
        "def load_config(raw):\n    return yaml.load(raw)", "def load_config(raw):\n    return yaml.safe_load(raw)"
    )
    fixed = fixed.replace(
        "def run(cmd):\n    subprocess.run(cmd)", "def run(cmd):\n    subprocess.run(cmd, shell=False)"
    )
    (r / "app.py").write_text(fixed)
    git(r, "commit", "-qam", "Fix unsafe YAML deserialization (CVE-2099-0001)")
    (r / "README.md").write_text("docs")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "docs: typo")
    return r


def test_end_to_end(tmp_path):
    repo = make_repo(tmp_path)
    fixes = find_fix_commits(repo)
    assert len(fixes) == 1 and fixes[0].ids == ["CVE-2099-0001"]
    pats = patterns_for(repo, fixes[0])
    findings = {f.pattern.kind: f for f in hunt(repo, pats)}
    swap = findings["api_swap"]
    assert [(s.file, s.line) for s in swap.siblings] == [("app.py", 10)]  # load_plugin, not the tests dir
    assert swap.siblings[0].confidence == 0.9  # CVE-tagged fix
    arg = findings["arg_added"]
    assert [(s.file, s.line) for s in arg.siblings] == [("app.py", 18)]  # run2 lacks shell=False


def test_cli_outputs(tmp_path, capsys):
    repo = make_repo(tmp_path)
    rules = tmp_path / "rules.yml"
    md = tmp_path / "r.md"
    assert cli(["hunt", str(repo), "-q", "--semgrep", str(rules), "--md", str(md)]) == 1
    out = capsys.readouterr().out
    assert "yaml.load() replaced by yaml.safe_load()" in out
    data = json.loads(rules.read_text())
    assert data["rules"] and data["rules"][0]["paths"] == {"include": ["*.py"]}
    assert "app.py:10" in md.read_text()
    assert cli(["fixes", str(repo)]) == 0
    sar = tmp_path / "s.sarif"
    assert cli(["hunt", str(repo), "-q", "--sarif", str(sar), "--no-fail"]) == 0
    doc = json.loads(sar.read_text())
    res = doc["runs"][0]["results"]
    assert doc["version"] == "2.1.0" and len(res) == 2
    assert res[0]["locations"][0]["physicalLocation"]["region"]["startLine"] in (10, 18)
