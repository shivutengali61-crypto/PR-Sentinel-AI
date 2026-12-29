"""Tests for RuleRegistry, SEC011-SEC020, QUAL003-QUAL004, suppression, and prioritization."""

import pytest

from backend.app.services.rule_engine import (
    analyze_added_lines,
    analyze_changed_files,
    rule_registry,
)
from backend.app.services.rule_registry import (
    RuleDefinition,
    RuleRegistry,
    build_finding,
    compute_risk_score,
    deduplicate_findings,
    is_rule_suppressed,
    is_test_file,
    prioritize_findings,
)


def test_registry_contains_legacy_and_expanded_rules():
    rule_ids = {r.rule_id for r in rule_registry.list_rules()}
    expected_legacy = {f"SEC{i:03d}" for i in range(1, 11)} | {"QUAL001", "QUAL002"}
    expected_new = {f"SEC{i:03d}" for i in range(11, 21)} | {"QUAL003", "QUAL004"}
    assert expected_legacy.issubset(rule_ids)
    assert expected_new.issubset(rule_ids)


def test_registry_register_enable_disable_and_unregister():
    custom = RuleRegistry()
    rule = RuleDefinition(
        rule_id="SEC999",
        category="security",
        default_severity="Low",
        title="Custom check",
        message="Custom message",
        recommendation="Fix it",
        cwe_id="CWE-100",
        line_checker=lambda ctx: (
            [
                build_finding(
                    rule_id="SEC999",
                    severity="Low",
                    title="Custom check",
                    message="Custom message",
                    recommendation="Fix it",
                    filename=ctx.filename,
                    line_number=ctx.line_number,
                    line=ctx.line,
                    cwe_id="CWE-100",
                )
            ]
            if "DANGER_CUSTOM" in ctx.line
            else []
        ),
    )
    custom.register(rule)
    assert len(custom) == 1
    with pytest.raises(ValueError):
        custom.register(rule)

    assert len(analyze_added_lines("a.py", ["DANGER_CUSTOM()"], registry=custom)) == 1
    custom.set_enabled("SEC999", False)
    assert analyze_added_lines("a.py", ["DANGER_CUSTOM()"], registry=custom) == []
    assert custom.unregister("SEC999") is True
    assert len(custom) == 0


def test_findings_include_cwe_owasp_and_risk_metadata():
    findings = analyze_added_lines("auth/login.py", ["eval(user_input)"])
    assert len(findings) == 1
    f = findings[0]
    assert f["rule_id"] == "SEC002"
    assert f["cwe_id"] == "CWE-94"
    assert f["owasp_category"] is not None
    assert f["confidence"] == "high"
    assert 0.0 < f["risk_score"] <= 10.0
    assert len(f["fingerprint"]) == 16
    assert f["source"] == "rule_engine"


@pytest.mark.parametrize(
    "filename,line,expected_rule",
    [
        ("ui.tsx", '<div dangerouslySetInnerHTML={{ __html: userHtml }} />', "SEC011"),
        ("dom.js", "el.innerHTML = userInput;", "SEC011"),
        ("xml_util.py", "tree = ET.fromstring(payload)", "SEC012"),
        ("auth.py", 'jwt.decode(token, options={"verify_signature": False})', "SEC013"),
        ("auth.py", 'jwt.decode(token, key, algorithms=["none"])', "SEC013"),
        ("tokens.py", "reset_token = random.randint(100000, 999999)", "SEC014"),
        ("main.py", 'allow_origins=["*"]', "SEC015"),
        ("deploy.py", "os.chmod(path, 0o777)", "SEC017"),
        ("server.py", "app.run(host='0.0.0.0', debug=True)", "SEC018"),
        ("views.py", "return render_template_string(user_tpl)", "SEC019"),
        ("auth.py", "logger.info(f'user password={password}')", "SEC020"),
        ("utils.py", "# TODO: tighten auth validation", "QUAL003"),
        ("helpers.py", "def add_item(item, bucket=[]):", "QUAL004"),
    ],
)
def test_new_rules_detect_expected_patterns(filename, line, expected_rule):
    findings = analyze_added_lines(filename, [line])
    assert any(f["rule_id"] == expected_rule for f in findings), (
        f"Expected {expected_rule} for {line!r}, got {[f['rule_id'] for f in findings]}"
    )


def test_sec016_detects_and_masks_provider_tokens():
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    findings = analyze_added_lines("settings.py", [f'aws_id = "{fake_aws}"'])
    sec016 = [f for f in findings if f["rule_id"] == "SEC016"]
    assert len(sec016) == 1
    assert sec016[0]["severity"] == "Critical"
    assert fake_aws not in sec016[0]["code"]


def test_false_positive_reduction_for_placeholders():
    lines = [
        'api_key = "example_not_real"',
        'password = "xxxxxxxx"',
        'secret_key = "<YOUR_SECRET>"',
        'msg = "truncated...\\n"',
    ]
    assert analyze_added_lines("config.py", lines) == []


def test_inline_suppression_comments():
    assert is_rule_suppressed("eval(x)  # nosec", "SEC002") is True
    assert is_rule_suppressed("eval(x)  # nosec SEC002", "SEC002") is True
    assert is_rule_suppressed("eval(x)  # nosec SEC007", "SEC002") is False

    result = analyze_changed_files([
        {
            "filename": "app.py",
            "added_lines": [
                "eval(safe_expr)  # nosec SEC002",
                "eval(untrusted_expr)",
            ],
        }
    ])
    assert result["total_findings"] == 1
    assert result["suppressed_count"] == 1
    assert result["findings"][0]["line_number"] == 2


def test_test_file_dampening_and_sensitive_file_boost():
    assert is_test_file("backend/tests/test_auth.py") is True
    assert is_test_file("src/utils.test.ts") is True
    assert is_test_file("backend/app/services/auth.py") is False

    prod_score = compute_risk_score("High", "high", "app/auth/service.py", "SEC002")
    test_score = compute_risk_score("High", "high", "tests/test_service.py", "SEC002")
    secret_test_score = compute_risk_score("Critical", "high", "tests/test_config.py", "SEC001")

    assert prod_score > test_score
    assert secret_test_score >= 9.0


def test_deduplication_and_prioritization():
    low = build_finding(
        rule_id="QUAL001",
        severity="Low",
        title="Debug",
        message="m",
        recommendation="r",
        filename="a.py",
        line_number=1,
        line="print(1)",
        confidence="low",
    )
    high_dup_low = build_finding(
        rule_id="SEC002",
        severity="High",
        title="Eval",
        message="m",
        recommendation="r",
        filename="a.py",
        line_number=2,
        line="eval(x)",
        confidence="medium",
    )
    high_dup_high = build_finding(
        rule_id="SEC002",
        severity="High",
        title="Eval",
        message="m",
        recommendation="r",
        filename="a.py",
        line_number=2,
        line="eval(x)",
        confidence="high",
    )
    deduped = deduplicate_findings([low, high_dup_low, high_dup_high])
    assert len(deduped) == 2
    prioritized = prioritize_findings(deduped)
    assert prioritized[0]["rule_id"] == "SEC002"
    assert prioritized[0]["confidence"] == "high"
