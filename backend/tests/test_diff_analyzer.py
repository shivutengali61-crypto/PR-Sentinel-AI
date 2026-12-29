
import pytest

from backend.app.services.diff_analyzer import (
    analyze_file,
    analyze_files,
)


def test_analyze_file_additions_and_deletions():
    file_data = {
        "filename": "main.py",
        "status": "modified",
        "additions": 1,
        "deletions": 1,
        "changes": 2,
        "patch": (
            "@@ -1,2 +1,2 @@\n"
            " def calculate_total(price, quantity):\n"
            "-    return price * quantity\n"
            "+    return price + quantity\n"
        ),
    }

    result = analyze_file(file_data)

    assert result["filename"] == "main.py"
    assert result["added_lines"] == [
        "    return price + quantity"
    ]
    assert result["removed_lines"] == [
        "    return price * quantity"
    ]
    assert result["patch_additions"] == 1
    assert result["patch_deletions"] == 1


def test_ignore_diff_headers():
    file_data = {
        "filename": "main.py",
        "status": "modified",
        "patch": (
            "--- a/main.py\n"
            "+++ b/main.py\n"
            "-old_code()\n"
            "+new_code()\n"
        ),
    }

    result = analyze_file(file_data)

    assert result["added_lines"] == ["new_code()"]
    assert result["removed_lines"] == ["old_code()"]


def test_file_without_patch():
    file_data = {
        "filename": "image.png",
        "status": "modified",
        "additions": 0,
        "deletions": 0,
        "changes": 0,
        "patch": None,
    }

    result = analyze_file(file_data)

    assert result["patch_available"] is False
    assert result["added_lines"] == []
    assert result["removed_lines"] == []


def test_empty_patch():
    file_data = {
        "filename": "main.py",
        "status": "modified",
        "patch": "",
    }

    result = analyze_file(file_data)

    assert result["patch_available"] is True
    assert result["patch_additions"] == 0
    assert result["patch_deletions"] == 0


def test_analyze_multiple_files():
    files = [
        {
            "filename": "main.py",
            "status": "modified",
            "additions": 3,
            "deletions": 2,
            "changes": 5,
            "patch": "+line1\n+line2\n-line3",
        },
        {
            "filename": "test.py",
            "status": "added",
            "additions": 2,
            "deletions": 0,
            "changes": 2,
            "patch": "+test1\n+test2",
        },
    ]

    result = analyze_files(files)

    assert result["files_changed"] == 2
    assert result["total_additions"] == 5
    assert result["total_deletions"] == 2
    assert len(result["files"]) == 2


def test_analyze_empty_file_list():
    result = analyze_files([])

    assert result["files_changed"] == 0
    assert result["total_additions"] == 0
    assert result["total_deletions"] == 0
    assert result["files"] == []


def test_reject_invalid_file():
    with pytest.raises(ValueError):
        analyze_file("main.py")


def test_reject_invalid_file_collection():
    with pytest.raises(ValueError):
        analyze_files("main.py")


def test_ignore_no_newline_metadata():
    file_data = {
        "filename": "main.py",
        "status": "modified",
        "patch": (
            "@@ -1 +1 @@\n"
            "-old_code()\n"
            "\\ No newline at end of file\n"
            "+new_code()\n"
            "\\ No newline at end of file\n"
        ),
    }

    result = analyze_file(file_data)

    assert result["added_lines"] == ["new_code()"]
    assert result["removed_lines"] == ["old_code()"]
    assert result["patch_additions"] == 1
    assert result["patch_deletions"] == 1
