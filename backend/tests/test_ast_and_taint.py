"""Tests for Python AST analyzer and lightweight intraprocedural taint analyzer."""

from backend.app.services.ast_analyzer import analyze_files_ast, analyze_python_ast
from backend.app.services.taint_analyzer import analyze_files_taint, analyze_python_taint


# ---------------------------------------------------------------------------
# AST analyzer tests
# ---------------------------------------------------------------------------

def test_ast_detects_aliased_eval_and_os_system():
    code = (
        "from os import system as run_cmd\n"
        "from builtins import eval as dyn_eval\n"
        "run_cmd('ls')\n"
        "dyn_eval('1+1')\n"
    )
    res = analyze_python_ast("app.py", code)
    assert res["parse_status"] == "ok"
    ids = {f["rule_id"] for f in res["findings"]}
    assert "AST001" in ids
    assert "AST002" in ids


def test_ast_detects_multiline_tls_verify_false():
    code = (
        "import requests\n"
        "resp = requests.get(\n"
        "    'https://example.com',\n"
        "    timeout=10,\n"
        "    verify=False,\n"
        ")\n"
    )
    res = analyze_python_ast("client.py", code)
    assert any(f["rule_id"] == "AST007" for f in res["findings"])


def test_ast_ignores_yaml_safe_loader_and_flags_unsafe():
    safe_code = "import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n"
    unsafe_code = "import yaml\nyaml.load(data)\n"

    assert not any(f["rule_id"] == "AST003" for f in analyze_python_ast("cfg.py", safe_code)["findings"])
    assert any(f["rule_id"] == "AST003" for f in analyze_python_ast("cfg.py", unsafe_code)["findings"])


def test_ast_detects_dynamic_sql_forms():
    code = (
        "def q(cursor, uid):\n"
        "    cursor.execute('SELECT * FROM u WHERE id=' + uid)\n"
        "    cursor.executemany(f'DELETE FROM u WHERE id={uid}', [])\n"
        "    cursor.execute('SELECT * FROM u WHERE id=%s' % uid)\n"
        "    cursor.execute('SELECT * FROM u WHERE id={}'.format(uid))\n"
        "    cursor.execute('SELECT * FROM u WHERE id=?', (uid,))\n"
    )
    res = analyze_python_ast("db.py", code)
    ast004 = [f for f in res["findings"] if f["rule_id"] == "AST004"]
    assert len(ast004) == 4


def test_ast_detects_mutable_defaults_empty_except_and_prod_assert():
    code = (
        "def fn(items=[], mapping=dict()):\n"
        "    assert items is not None\n"
        "    try:\n"
        "        return items[0]\n"
        "    except Exception:\n"
        "        pass\n"
    )
    res = analyze_python_ast("service.py", code)
    ids = {f["rule_id"] for f in res["findings"]}
    assert {"AST005", "AST006", "AST008"}.issubset(ids)

    # Assert should not be flagged inside test files
    test_res = analyze_python_ast("tests/test_service.py", "def test_x():\n    assert True\n")
    assert not any(f["rule_id"] == "AST008" for f in test_res["findings"])


def test_ast_handles_syntax_error_and_non_python_gracefully():
    bad = analyze_python_ast("broken.py", "def broken(:\n")
    assert bad["parse_status"] == "syntax_error"
    assert bad["findings"] == []

    js = analyze_python_ast("index.js", "eval(userInput)")
    assert js["parse_status"] == "skipped_non_python"
    assert js["findings"] == []


def test_ast_never_executes_untrusted_code(tmp_path):
    marker = tmp_path / "pwned.txt"
    malicious = (
        f"open({str(marker)!r}, 'w').write('boom')\n"
        "raise RuntimeError('should never execute')\n"
    )
    analyze_python_ast("evil.py", malicious)
    analyze_python_taint("evil.py", malicious)
    assert not marker.exists()


def test_analyze_files_ast_with_source_code():
    summary = analyze_files_ast([
        {"filename": "app.py", "source_code": "eval(x)\n"},
        {"filename": "readme.md", "source_code": "# hi"},
    ])
    assert summary["total_findings"] == 1
    assert summary["findings"][0]["rule_id"] == "AST001"
    assert len(summary["files_analyzed"]) == 1


# ---------------------------------------------------------------------------
# Taint analyzer tests
# ---------------------------------------------------------------------------

def test_taint_detects_sql_injection_flow():
    code = (
        "def get_user(cursor, user_id):\n"
        "    query = f'SELECT * FROM users WHERE id = {user_id}'\n"
        "    final_query = query.strip()\n"
        "    cursor.execute(final_query)\n"
    )
    res = analyze_python_taint("repo.py", code)
    taint_hits = [f for f in res["findings"] if f["rule_id"] == "TAINT001"]
    assert len(taint_hits) == 1
    flow = taint_hits[0]["taint_flow"]
    assert flow["source"] == "param:user_id"
    assert flow["sink"] == "cursor.execute"
    assert "final_query" in flow["path"]
    assert taint_hits[0]["severity"] == "Critical"


def test_taint_detects_cmd_eval_path_and_ssrf_flows():
    code = (
        "import os, requests\n"
        "def handle(request):\n"
        "    cmd = request.args.get('cmd')\n"
        "    os.system('echo ' + cmd)\n"
        "    expr = request.form.get('expr')\n"
        "    eval(expr)\n"
        "    fp = request.query_params.get('file')\n"
        "    open('/data/' + fp)\n"
        "    target = request.headers.get('X-Target')\n"
        "    requests.get(target)\n"
    )
    res = analyze_python_taint("api.py", code)
    ids = {f["rule_id"] for f in res["findings"]}
    assert {"TAINT002", "TAINT003", "TAINT004", "TAINT005"}.issubset(ids)


def test_taint_cleared_by_sanitizer_and_reassignment():
    code = (
        "import os, shlex, subprocess\n"
        "def safe_ops(user_cmd, user_id, user_file):\n"
        "    quoted = shlex.quote(user_cmd)\n"
        "    os.system('echo ' + quoted)\n"
        "    safe_id = int(user_id)\n"
        "    cursor.execute(f'SELECT * FROM t WHERE id = {safe_id}')\n"
        "    clean_name = os.path.basename(user_file)\n"
        "    open(clean_name)\n"
        "    reassigned = user_cmd\n"
        "    reassigned = 'static_command'\n"
        "    os.system(reassigned)\n"
        "    subprocess.run(['echo', user_cmd], shell=False)\n"
    )
    res = analyze_python_taint("safe.py", code)
    assert res["findings"] == []


def test_taint_branch_propagation():
    code = (
        "import os\n"
        "def maybe_cmd(cond, user_cmd):\n"
        "    cmd = 'ls'\n"
        "    if cond:\n"
        "        cmd = user_cmd\n"
        "    os.system(cmd)\n"
    )
    res = analyze_python_taint("branch.py", code)
    assert any(f["rule_id"] == "TAINT002" for f in res["findings"])


def test_analyze_files_taint_summary():
    summary = analyze_files_taint([
        {
            "filename": "handler.py",
            "source_code": "import os\ndef run(user_cmd):\n    os.system(user_cmd)\n",
        }
    ])
    assert summary["total_findings"] == 1
    assert summary["severity_counts"]["Critical"] == 1
    assert summary["findings"][0]["source"] == "taint_analyzer"
