
"""Analyze GitHub pull request patches."""

import re
from typing import Any


HUNK_PATTERN = re.compile(
    r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@"
)


def analyze_file(file_data: dict[str, Any]) -> dict[str, Any]:
    """Extract additions, deletions, and new-file line numbers."""

    if not isinstance(file_data, dict):
        raise ValueError("Each file must be a dictionary.")

    patch = file_data.get("patch")

    added_lines = []
    removed_lines = []
    added_line_details = []

    new_line_number = None

    if isinstance(patch, str):
        for line in patch.splitlines():

            # Step 1: Identify a new diff section.
            hunk_match = HUNK_PATTERN.match(line)

            if hunk_match:
                new_line_number = int(hunk_match.group(1))
                continue

            # Step 2: Ignore Git metadata.
            if line.startswith("\\"):
                continue

            if new_line_number is None:
                # Fallback for patches without hunk headers.
                if line.startswith("+++ ") or line.startswith("--- "):
                    continue

                if line.startswith("+"):
                    content = line[1:]
                    added_lines.append(content)

                    added_line_details.append({
                        "line_number": None,
                        "content": content,
                    })

                elif line.startswith("-"):
                    removed_lines.append(line[1:])

                continue

            # Step 3: Process added lines.
            if line.startswith("+"):
                content = line[1:]

                added_lines.append(content)

                added_line_details.append({
                    "line_number": new_line_number,
                    "content": content,
                })

                new_line_number += 1

            # Step 4: Process removed lines.
            elif line.startswith("-"):
                removed_lines.append(line[1:])

            # Step 5: Context lines exist in both versions.
            elif line.startswith(" "):
                new_line_number += 1

    return {
        "filename": file_data.get("filename"),
        "status": file_data.get("status"),
        "additions": file_data.get("additions", 0),
        "deletions": file_data.get("deletions", 0),
        "changes": file_data.get("changes", 0),
        "patch_available": isinstance(patch, str),
        "patch_additions": len(added_lines),
        "patch_deletions": len(removed_lines),
        "added_lines": added_lines,
        "removed_lines": removed_lines,
        "added_line_details": added_line_details,
    }


def analyze_files(files: list[dict[str, Any]]) -> dict[str, Any]:
    """Analyze all changed files in a pull request."""

    if not isinstance(files, list):
        raise ValueError("Files must be provided as a list.")

    analyzed_files = [
        analyze_file(file_data)
        for file_data in files
    ]

    return {
        "files_changed": len(analyzed_files),
        "total_additions": sum(
            file["additions"] or 0
            for file in analyzed_files
        ),
        "total_deletions": sum(
            file["deletions"] or 0
            for file in analyzed_files
        ),
        "files": analyzed_files,
    }
