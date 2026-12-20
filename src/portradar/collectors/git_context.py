"""Git working-tree repository & branch resolver for listener CWD attribution."""

from __future__ import annotations

from pathlib import Path


def _parse_head_content(head_raw: str) -> str | None:
    text = head_raw.strip()
    if not text:
        return None
    if text.startswith("ref:"):
        ref_target = text[4:].strip()
        for prefix in ("refs/heads/", "refs/remotes/", "refs/tags/"):
            if ref_target.startswith(prefix):
                return ref_target[len(prefix) :]
        return ref_target
    if len(text) >= 7 and all(ch in "0123456789abcdefABCDEF" for ch in text[:7]):
        return f"detached@{text[:7].lower()}"
    return None


def resolve_git_context(start_dir: Path, max_depth: int = 12) -> tuple[str | None, str | None]:
    """Walk `start_dir` and its parents to locate `.git/HEAD` and return `(repo_basename, branch)`."""
    try:
        current = start_dir.resolve()
    except OSError:
        current = start_dir

    for _ in range(max_depth):
        git_entry = current / ".git"
        try:
            if git_entry.is_dir():
                head_file = git_entry / "HEAD"
                if head_file.is_file():
                    branch = _parse_head_content(head_file.read_text(encoding="utf-8", errors="replace"))
                    return (current.name or None, branch)
            elif git_entry.is_file():
                # Git worktree or submodule pointer: `gitdir: /path/to/.git/worktrees/foo`
                pointer = git_entry.read_text(encoding="utf-8", errors="replace").strip()
                if pointer.lower().startswith("gitdir:"):
                    raw_gitdir = pointer.split(":", 1)[1].strip()
                    gitdir_path = Path(raw_gitdir)
                    if not gitdir_path.is_absolute():
                        gitdir_path = (current / gitdir_path).resolve()
                    head_file = gitdir_path / "HEAD"
                    if head_file.is_file():
                        branch = _parse_head_content(
                            head_file.read_text(encoding="utf-8", errors="replace")
                        )
                        return (current.name or None, branch)
        except OSError:
            pass

        parent = current.parent
        if parent == current:
            break
        current = parent

    return (None, None)
