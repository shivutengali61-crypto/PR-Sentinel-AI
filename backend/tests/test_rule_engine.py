
import pytest

from backend.app.services.rule_engine import (
    analyze_added_lines,
    analyze_changed_files,
)


# SEC001: Hardcoded credentials tests.

def test_detect_hardcoded_secret():
    findings = analyze_added_lines(
        "config.py",
        ['api_key = "sk_live_123456789"'],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC001"
    assert findings[0]["severity"] == "Critical"


def test_ignore_secret_placeholder():
    findings = analyze_added_lines(
        "config.py",
        ['api_key = "your_api_key"'],
    )

    assert findings == []


# SEC002: Dangerous dynamic execution tests.

def test_detect_eval():
    findings = analyze_added_lines(
        "app.py",
        ["result = eval(user_input)"],
    )

    assert any(f["rule_id"] == "SEC002" for f in findings)


def test_detect_exec():
    findings = analyze_added_lines(
        "app.py",
        ["exec(user_code)"],
    )

    assert any(f["rule_id"] == "SEC002" for f in findings)


# SEC003: SQL injection tests.

def test_detect_sql_injection():
    findings = analyze_added_lines(
        "database.py",
        ['cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'],
    )

    assert any(f["rule_id"] == "SEC003" for f in findings)


# QUAL001: Debug output tests.

def test_detect_print_debug_statement():
    findings = analyze_added_lines(
        "app.py",
        ['print("debug information")'],
    )

    assert any(f["rule_id"] == "QUAL001" for f in findings)


def test_detect_console_log():
    findings = analyze_added_lines(
        "app.js",
        ['console.log("debug information")'],
    )

    assert any(f["rule_id"] == "QUAL001" for f in findings)


# QUAL002: Empty exception handler tests.

def test_detect_empty_exception_handler():
    findings = analyze_added_lines(
        "app.py",
        [
            "try:",
            "    risky_operation()",
            "except Exception:",
            "    pass",
        ],
    )

    assert any(f["rule_id"] == "QUAL002" for f in findings)


# General rule engine tests.

def test_ignore_comments_and_empty_lines():
    findings = analyze_added_lines(
        "app.py",
        [
            "",
            "# print('debug')",
            "# api_key = 'secret_value_123'",
        ],
    )

    assert findings == []


def test_finding_contains_file_and_line_information():
    findings = analyze_added_lines(
        "config.py",
        [
            "# Configuration",
            "",
            'api_key = "sk_live_123456789"',
        ],
    )

    assert len(findings) == 1
    assert findings[0]["filename"] == "config.py"
    assert findings[0]["line_number"] == 3
    assert findings[0]["code"] == 'api_key = "sk_live_123456789"'


def test_analyze_multiple_changed_files():
    result = analyze_changed_files(
        [
            {
                "filename": "config.py",
                "added_lines": ['api_key = "sk_live_123456789"'],
            },
            {
                "filename": "app.py",
                "added_lines": ['print("debug")'],
            },
        ]
    )

    assert result["total_findings"] == 2
    assert result["severity_counts"]["Critical"] == 1
    assert result["severity_counts"]["Low"] == 1
    assert len(result["findings"]) == 2


def test_empty_changed_files():
    result = analyze_changed_files([])

    assert result["total_findings"] == 0
    assert result["findings"] == []
    assert result["severity_counts"] == {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }


def test_reject_invalid_files_input():
    with pytest.raises(ValueError):
        analyze_changed_files("not a list")


def test_reject_invalid_file_entry():
    with pytest.raises(ValueError):
        analyze_changed_files(["not a dictionary"])


def test_reject_invalid_added_lines():
    with pytest.raises(ValueError):
        analyze_changed_files(
            [{"filename": "app.py", "added_lines": "not a list"}]
        )


# GitHub line-number tests.

def test_detect_eval_with_actual_github_line_number():
    findings = analyze_added_lines(
        "app.py",
        [{"line_number": 42, "content": "result = eval(user_input)"}],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC002"
    assert findings[0]["line_number"] == 42


def test_backward_compatibility_with_string_lines():
    findings = analyze_added_lines(
        "app.py",
        [
            "# Existing code",
            "",
            "result = eval(user_input)",
        ],
    )

    assert len(findings) == 1
    assert findings[0]["line_number"] == 3


def test_analyze_changed_files_prefers_line_details():
    result = analyze_changed_files(
        [
            {
                "filename": "app.py",
                "added_lines": ["print('old format')"],
                "added_line_details": [
                    {
                        "line_number": 25,
                        "content": "eval(user_input)",
                    }
                ],
            }
        ]
    )

    assert result["total_findings"] == 1
    assert result["findings"][0]["rule_id"] == "SEC002"
    assert result["findings"][0]["line_number"] == 25


# SEC004: Path traversal tests.

def test_detect_path_traversal_unix():
    findings = analyze_added_lines(
        "download.py",
        ['file_path = "../../etc/passwd"'],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC004"
    assert findings[0]["severity"] == "High"


def test_detect_path_traversal_windows():
    findings = analyze_added_lines(
        "download.py",
        [r'file_path = "..\..\windows\win.ini"'],
    )

    assert any(f["rule_id"] == "SEC004" for f in findings)


def test_detect_encoded_path_traversal():
    findings = analyze_added_lines(
        "download.py",
        ['file_path = "%2e%2e%2fsecret.txt"'],
    )

    assert any(f["rule_id"] == "SEC004" for f in findings)


def test_ignore_safe_file_path():
    findings = analyze_added_lines(
        "download.py",
        ['file_path = "documents/report.pdf"'],
    )

    assert not any(f["rule_id"] == "SEC004" for f in findings)


def test_path_traversal_preserves_github_line_number():
    findings = analyze_added_lines(
        "download.py",
        [
            {
                "line_number": 73,
                "content": 'file_path = "../../etc/passwd"',
            }
        ],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC004"
    assert findings[0]["line_number"] == 73


# SEC005: Insecure deserialization tests.

def test_detect_pickle_loads():
    findings = analyze_added_lines(
        "app.py",
        ["data = pickle.loads(user_input)"],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC005"
    assert findings[0]["severity"] == "High"


def test_detect_pickle_load():
    findings = analyze_added_lines(
        "app.py",
        ["data = pickle.load(file_object)"],
    )

    assert any(f["rule_id"] == "SEC005" for f in findings)


def test_detect_unsafe_yaml_load():
    findings = analyze_added_lines(
        "config.py",
        ["config = yaml.load(user_input)"],
    )

    assert any(f["rule_id"] == "SEC005" for f in findings)


def test_ignore_yaml_safe_load():
    findings = analyze_added_lines(
        "config.py",
        ["config = yaml.safe_load(user_input)"],
    )

    assert not any(f["rule_id"] == "SEC005" for f in findings)


def test_deserialization_preserves_github_line_number():
    findings = analyze_added_lines(
        "app.py",
        [
            {
                "line_number": 85,
                "content": "data = pickle.loads(user_input)",
            }
        ],
    )

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC005"
    assert findings[0]["line_number"] == 85


# SEC006: Potential SSRF detection tests.

def test_detect_potential_ssrf():
    """Detect HTTP requests using a potentially untrusted URL."""
    findings = analyze_added_lines(
        "app.py",
        ["requests.get(user_url)"],
    )

    assert any(f["rule_id"] == "SEC006" for f in findings)


def test_detect_httpx_potential_ssrf():
    """Detect potentially unsafe httpx requests."""
    findings = analyze_added_lines(
        "app.py",
        ["httpx.get(user_url)"],
    )

    assert any(f["rule_id"] == "SEC006" for f in findings)


def test_ignore_static_public_url():
    """Do not flag an obvious hardcoded public URL."""
    findings = analyze_added_lines(
        "app.py",
        ['requests.get("https://example.com/api")'],
    )

    assert not any(f["rule_id"] == "SEC006" for f in findings)


# SEC007: Command injection tests.

def test_detect_os_system_command_injection():
    """Detect potentially unsafe os.system calls."""
    findings = analyze_added_lines(
        "app.py",
        ["os.system(user_command)"],
    )

    assert any(f["rule_id"] == "SEC007" for f in findings)


def test_detect_subprocess_run_shell_true():
    """Detect subprocess.run with shell=True."""
    findings = analyze_added_lines(
        "app.py",
        ["subprocess.run(user_command, shell=True)"],
    )

    assert any(f["rule_id"] == "SEC007" for f in findings)


def test_detect_subprocess_popen_shell_true():
    """Detect subprocess.Popen with shell=True."""
    findings = analyze_added_lines(
        "app.py",
        ["subprocess.Popen(user_command, shell=True)"],
    )

    assert any(f["rule_id"] == "SEC007" for f in findings)


def test_ignore_subprocess_run_shell_false():
    """Ignore subprocess.run when shell=False."""
    findings = analyze_added_lines(
        "app.py",
        ["subprocess.run(['echo', 'hello'], shell=False)"],
    )

    assert not any(f["rule_id"] == "SEC007" for f in findings)


def test_ignore_subprocess_run_without_shell():
    """Ignore subprocess.run when shell is not specified."""
    findings = analyze_added_lines(
        "app.py",
        ["subprocess.run(['echo', 'hello'])"],
    )

    assert not any(f["rule_id"] == "SEC007" for f in findings)


# SEC008: Insecure temporary file tests.

def test_detect_insecure_tempfile_mktemp():
    findings = analyze_added_lines(
        "example.py",
        ["path = tempfile.mktemp()"],
    )

    assert any(
        finding["rule_id"] == "SEC008"
        for finding in findings
    )


def test_detect_insecure_tempfile_with_spaces():
    findings = analyze_added_lines(
        "example.py",
        ["path = tempfile . mktemp()"],
    )

    assert any(
        finding["rule_id"] == "SEC008"
        for finding in findings
    )


def test_ignore_safe_named_temporary_file():
    findings = analyze_added_lines(
        "example.py",
        ["tempfile.NamedTemporaryFile()"],
    )

    assert not any(
        finding["rule_id"] == "SEC008"
        for finding in findings
    )


def test_tempfile_detection_preserves_line_number():
    findings = analyze_added_lines(
        "example.py",
        [
            {
                "line_number": 25,
                "content": "path = tempfile.mktemp()",
            }
        ],
    )

    assert findings[0]["rule_id"] == "SEC008"
    assert findings[0]["line_number"] == 25


# SEC009: Disabled TLS verification tests.

def test_detect_requests_verify_false():
    findings = analyze_added_lines(
        "app.py",
        ['requests.get(url, verify=False)'],
    )

    assert any(
        finding["rule_id"] == "SEC009"
        for finding in findings
    )


def test_detect_httpx_verify_false():
    findings = analyze_added_lines(
        "app.py",
        ['httpx.get(url, verify=False)'],
    )

    assert any(
        finding["rule_id"] == "SEC009"
        for finding in findings
    )


def test_detect_verify_false_with_spaces():
    findings = analyze_added_lines(
        "app.py",
        ['requests.post(url, verify = False)'],
    )

    assert any(
        finding["rule_id"] == "SEC009"
        for finding in findings
    )


def test_ignore_requests_verify_true():
    findings = analyze_added_lines(
        "app.py",
        ['requests.get(url, verify=True)'],
    )

    assert not any(
        finding["rule_id"] == "SEC009"
        for finding in findings
    )


def test_ignore_requests_default_verification():
    findings = analyze_added_lines(
        "app.py",
        ['requests.get(url)'],
    )

    assert not any(
        finding["rule_id"] == "SEC009"
        for finding in findings
    )


def test_sec009_preserves_line_number():
    findings = analyze_added_lines(
        "app.py",
        [
            {
                "line_number": 42,
                "content": "requests.get(url, verify=False)",
            }
        ],
    )

    sec009 = [
        finding for finding in findings
        if finding["rule_id"] == "SEC009"
    ]

    assert len(sec009) == 1
    assert sec009[0]["line_number"] == 42


# SEC010: Weak cryptographic hash tests.

def test_detect_md5_hash():
    findings = analyze_added_lines(
        "app.py",
        ["hashlib.md5(data).hexdigest()"],
    )

    assert any(
        finding["rule_id"] == "SEC010"
        for finding in findings
    )


def test_detect_sha1_hash():
    findings = analyze_added_lines(
        "app.py",
        ["hashlib.sha1(data).hexdigest()"],
    )

    assert any(
        finding["rule_id"] == "SEC010"
        for finding in findings
    )


def test_ignore_sha256_hash():
    findings = analyze_added_lines(
        "app.py",
        ["hashlib.sha256(data).hexdigest()"],
    )

    assert not any(
        finding["rule_id"] == "SEC010"
        for finding in findings
    )


def test_sec010_preserves_line_number():
    findings = analyze_added_lines(
        "app.py",
        [
            {
                "line_number": 55,
                "content": "hashlib.md5(data).hexdigest()",
            }
        ],
    )

    sec010 = [
        finding for finding in findings
        if finding["rule_id"] == "SEC010"
    ]

    assert len(sec010) == 1
    assert sec010[0]["line_number"] == 55
