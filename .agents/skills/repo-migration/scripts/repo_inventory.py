#!/usr/bin/env python3
"""repo_inventory.py — read-only inventory of a git repository.

Collects facts for a migration plan (state, worktrees, flags, warnings) and
produces a JSON baseline that the post-copy check re-verifies with --compare.
Standard library only. The scan never writes to the repository: every git
call runs with GIT_OPTIONAL_LOCKS=0 and the tree walk only reads.

Usage:
  repo_inventory.py <repo-dir> [--json] [--save FILE] [--exclude /dir/]...
  repo_inventory.py --compare BASELINE OTHER

--exclude names a directory that will not travel (the same --exclude goes to
copy_repo.sh): an anchored path from the root of the repository, no wildcards.
The TREE line and the expected counters of the comparison leave it out, so a
target taken with the same --exclude compares equal. A directory with tracked
files is refused: the copy would lose them.

Exit codes: 0 = ok (warnings do not change the code); 1 = not a git
repository or a git command failed; 2 = usage error; 3 = NOT PROVEN
(some entries could not be read).
"""

import fnmatch
import json
import os
import re
import subprocess
import sys
import unicodedata

# File names created by desktop client metadata (source-OS artifacts).
META_EXACT = (".DS_Store", "Icon\r")
META_PREFIX = ("._",)

# Ignored directories that are rebuilt from the lock files of the project: they
# hold binaries and symlinks of the source OS and do not work on the devbox.
REBUILDABLE_NAMES = (".venv", "venv", "node_modules")

# Directory names that usually hold credentials or keys. A hit is a warning for
# the plan (the operator decides whether the directory travels); a miss is
# possible: the plan names every ignored directory anyway.
SECRET_DIR_NAMES = ("secret", "secrets", ".secrets", "credential", "credentials",
                    ".credentials", "creds", ".creds", ".ssh", ".gnupg", ".aws",
                    ".kube", "keys", ".keys", "certs", ".certs", "vault", ".vault")
SECRET_PARTS = ("secret", "credential")

# Ignored directories shown in the report (the largest by bytes); bytecode and
# tool caches are kept in the JSON but not printed.
MAX_IGNORED_SHOWN = 15
CACHE_DIR_NAMES = ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".cache")

# Only these local config keys are read; other local keys may carry URLs
# with credentials and are never collected.
CONFIG_LOCAL_KEYS = (
    "core.ignorecase", "core.precomposeunicode", "core.filemode",
    "core.symlinks", "core.hookspath", "core.fsmonitor",
    "core.untrackedcache", "core.autocrlf", "core.eol",
    "core.sparsecheckout", "extensions.partialclone",
)

MAX_LOCKS = 20


class InventoryError(Exception):
    def __init__(self, msg, code):
        Exception.__init__(self, msg)
        self.msg = msg
        self.code = code


def die(msg, code):
    sys.stderr.write("ERROR: %s\n" % msg)
    sys.exit(code)


def run_git(args, cwd=None):
    """Run git with locks disabled; return (rc, stdout text)."""
    env = dict(os.environ)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        p = subprocess.run(["git"] + args, cwd=cwd, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        raise InventoryError("cannot run git: %s" % e, 1)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def git_out(args, cwd=None):
    """Run git, demand rc=0, return stdout."""
    rc, out = run_git(args, cwd)
    if rc != 0:
        raise InventoryError("git %s failed (rc=%d)" % (" ".join(args), rc), 1)
    return out


def run_git_bytes(args, cwd=None):
    """Run git with locks disabled; return (rc, stdout bytes)."""
    env = dict(os.environ)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        p = subprocess.run(["git"] + args, cwd=cwd, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        raise InventoryError("cannot run git: %s" % e, 1)
    return p.returncode, p.stdout


def is_meta_name(name):
    return name in META_EXACT or any(name.startswith(p) for p in META_PREFIX)


def normalize_excludes(patterns):
    """Canonical form of --exclude values: '/a/b/', a directory named from the
    root of the repository. Wildcards, '..' and spaces are refused here (the
    comparison must leave out exactly what rsync leaves out). The same rule
    as the --exclude check of copy_repo.sh: change both together."""
    out = []
    for pat in patterns:
        rel = pat[1:] if pat.startswith("/") else ""
        rel = rel.rstrip("/")
        parts = rel.split("/")
        bad = (not rel or rel.startswith("/") or any(c in rel for c in "*?[]\\ ")
               or any(p in ("", ".", "..", ".git") for p in parts))
        if bad:
            die("--exclude needs a directory of the repository named from its root, "
                "without wildcards: /node_modules/ (got %r)" % pat, 2)
        can = "/" + rel + "/"
        if can not in out:
            out.append(can)
    return out


def check_excludes(excludes, trees):
    """Refuse an excluded directory that holds tracked files."""
    for exc in excludes:
        rel = exc[1:-1]
        for label, path in trees:
            rc, out = run_git_bytes(["ls-files", "-z", "--", rel], path)
            n = len([p for p in out.split(b"\0") if p]) if rc == 0 else 0
            if n:
                die("--exclude %s: the directory holds %d tracked file(s) in the %s tree; "
                    "the copy would lose them" % (exc, n, label), 2)


def name_form(s):
    if unicodedata.is_normalized("NFC", s):
        return "NFC"
    if unicodedata.is_normalized("NFD", s):
        return "NFD"
    return "other"


def name_form_mismatches(root):
    """Tracked files whose name on disk differs from the index only by the
    Unicode form (decomposed on the disk of a Mac, composed in the index).

    macOS does not tell the forms apart: os.path.lexists() answers "exists" for
    both, and git with core.precomposeunicode=true compares the recomposed name,
    so the tree looks clean there. Linux is exact: the copy shows such a file as
    deleted and untracked. The names are therefore taken from the directory
    listing (bytes), never from a path test. A name that is simply absent on
    disk (a deletion) is left to the status counts.
    """
    rc, out = run_git_bytes(["ls-files", "-z"], root)
    if rc != 0:
        raise InventoryError("git ls-files failed in %s" % root, 1)
    root_b = os.fsencode(root)
    wanted = {}
    for raw in out.split(b"\0"):
        if not raw or raw.isascii():
            continue
        d, _, b = raw.rpartition(b"/")
        wanted.setdefault(d, []).append(b)
    found = []
    for d in sorted(wanted):
        try:
            names = os.listdir(os.path.join(root_b, d) if d else root_b)
        except OSError:
            continue
        present = set(names)
        for b in wanted[d]:
            if b in present:
                continue
            key = unicodedata.normalize("NFC", os.fsdecode(b))
            cands = [n for n in names
                     if unicodedata.normalize("NFC", os.fsdecode(n)) == key]
            path = os.fsdecode(d + b"/" + b if d else b)
            if len(cands) == 1:
                found.append({"path": path, "index": name_form(os.fsdecode(b)),
                              "disk": name_form(os.fsdecode(cands[0]))})
            elif len(cands) > 1:
                found.append({"path": path, "index": name_form(os.fsdecode(b)),
                              "disk": "ambiguous"})
    return found


def collect_ignored_dirs(root, excludes):
    """Ignored directories of the working tree as git collapses them, with file
    counts and bytes: the plan names them, and the two kinds that need a
    decision of the operator are recognised by name — a secrets store and a
    tree that is rebuilt on the spot (flags 'secrets' and 'rebuildable')."""
    rc, out = run_git_bytes(["ls-files", "--others", "--ignored", "--exclude-standard",
                             "--directory", "-z"], root)
    if rc != 0:
        return []
    res = []
    for raw in out.split(b"\0"):
        if not raw or not raw.endswith(b"/"):
            continue
        rel = os.fsdecode(raw)
        if "/" + rel in excludes:
            continue
        files = size = 0
        for dirpath, _dirs, filenames in os.walk(os.path.join(root, rel)):
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    if not os.path.islink(p):
                        size += os.lstat(p).st_size
                        files += 1
                except OSError:
                    pass
        base = rel.rstrip("/").rsplit("/", 1)[-1].lower()
        res.append({"path": rel, "files": files, "bytes": size,
                    "secrets": base in SECRET_DIR_NAMES or any(s in base for s in SECRET_PARTS),
                    "rebuildable": base in REBUILDABLE_NAMES})
    return sorted(res, key=lambda r: (-r["bytes"], r["path"]))


def to_int_or_none(v):
    if v is None:
        return None
    try:
        return int(v)
    except ValueError:
        return None


def form_set(forms):
    return frozenset(unicodedata.normalize("NFC", x["path"]) for x in forms)


def collect_status(cwd, nested=(), form_paths=frozenset()):
    """Count staged/unstaged/untracked files from porcelain output.

    The output is NUL-separated (-z): paths come raw, never C-quoted. Untracked
    files are listed one by one (--untracked-files=all), and three kinds are
    left out on both sides: the OS metadata files the copy skips (otherwise an
    untracked folder holding only a .DS_Store would differ by one); the linked
    worktrees of this repository lying inside its root (git shows each as one
    untracked entry; they are compared worktree by worktree); and the pair of
    entries git makes on Linux for a tracked file lying on disk under another
    Unicode form of its name (deleted and untracked) — on macOS git makes none,
    and after_copy.sh renames the file on the target. A renamed entry carries
    its original path in the field after it.
    """
    rc, out = run_git(["status", "--porcelain", "-z", "--untracked-files=all"], cwd)
    if rc != 0:
        raise InventoryError("git status failed in %s" % cwd, 1)
    staged = unstaged = untracked = 0
    fields = out.split("\0")
    i = 0
    while i < len(fields):
        line = fields[i]
        i += 1
        if not line:
            continue
        c1, c2 = line[0], line[1] if len(line) > 1 else " "
        path = line[3:]
        if "R" in (c1, c2) or "C" in (c1, c2):
            i += 1
        if form_paths and unicodedata.normalize("NFC", path.rstrip("/")) in form_paths:
            continue
        if c1 == "?" and c2 == "?":
            if is_meta_name(os.path.basename(path.rstrip("/"))):
                continue
            if path.endswith("/") and nested and \
                    os.path.realpath(os.path.join(cwd, path)) in nested:
                continue
            untracked += 1
            continue
        if c1 not in (" ", "?"):
            staged += 1
        if len(line) > 1 and c2 not in (" ", "?"):
            unstaged += 1
    return {"staged": staged, "unstaged": unstaged, "untracked": untracked}


def collect_stash(root):
    """Number of stash entries; git must run inside the repository."""
    if not os.path.exists(os.path.join(
            git_out(["rev-parse", "--absolute-git-dir"], root).strip(), "refs", "stash")):
        return 0
    rc, out = run_git(["stash", "list"], root)
    if rc != 0:
        raise InventoryError("git stash list failed in %s" % root, 1)
    return len([l for l in out.splitlines() if l.strip()])


def parse_remote(url):
    """Reduce a remote URL to (scheme, host); never expose userinfo or path."""
    if re.match(r"^https?://", url):
        scheme = url.split("://", 1)[0]
        rest = url.split("://", 1)[1]
        authority = rest.split("/", 1)[0]
        host = authority.rsplit("@", 1)[-1]
        host = host.split(":", 1)[0] or None
        return scheme, host
    if url.startswith("ssh://"):
        rest = url.split("://", 1)[1]
        authority = rest.split("/", 1)[0]
        host = authority.rsplit("@", 1)[-1]
        host = host.split(":", 1)[0] or None
        return "ssh", host
    m = re.match(r"^[^/]+@([^:/]+):", url)
    if m:
        return "ssh", m.group(1)
    # anything else: treat as a local path
    return "local", None


def collect_remotes(root):
    out = git_out(["remote", "-v"], root)
    seen = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[-1] != "(fetch)":
            continue
        name, url = parts[0], parts[1]
        scheme, host = parse_remote(url)
        seen[name] = {"name": name, "scheme": scheme, "host": host}
    return [seen[k] for k in sorted(seen)]


def collect_config(root):
    local = {}
    rc, out = run_git(["config", "--local", "--list"], root)
    if rc == 0:
        for line in out.splitlines():
            if "=" not in line:
                continue
            key, _val = line.split("=", 1)
            key = key.strip().lower()
            if key in CONFIG_LOCAL_KEYS and key not in local:
                local[key] = line.split("=", 1)[1]
    effective = {}
    for key in ("core.autocrlf", "core.eol"):
        rc, out = run_git(["config", "--get", key], root)
        effective[key] = out.strip() if rc == 0 and out.strip() else None
    return local, effective


def count_submodules(root):
    path = os.path.join(root, ".gitmodules")
    if not os.path.isfile(path):
        return 0
    n = 0
    with open(path, "r", errors="replace") as f:
        for line in f:
            if line.strip().startswith("[submodule"):
                n += 1
    return n


def has_lfs(root, git_dir):
    if os.path.isdir(os.path.join(git_dir, "lfs")):
        return True
    attrs = os.path.join(root, ".gitattributes")
    if os.path.isfile(attrs):
        try:
            with open(attrs, "r", errors="replace") as f:
                for line in f:
                    if "filter=lfs" in line:
                        return True
        except OSError:
            pass
    return False


def collect_locks(git_dir):
    """Relative paths of *.lock inside git_dir, except under logs/ (max 20)."""
    locks = []
    for dirpath, dirnames, filenames in os.walk(git_dir):
        rel = os.path.relpath(dirpath, git_dir)
        if rel.split(os.sep)[0] == "logs":
            dirnames[:] = []
            continue
        for fn in filenames:
            if fn.endswith(".lock"):
                locks.append(os.path.relpath(os.path.join(dirpath, fn), git_dir))
                if len(locks) >= MAX_LOCKS:
                    return locks
    return locks


def collect_hooks(git_dir, hooks_path):
    base = hooks_path if hooks_path else os.path.join(git_dir, "hooks")
    if not os.path.isdir(base):
        return [], base
    names = []
    for fn in sorted(os.listdir(base)):
        full = os.path.join(base, fn)
        if fn.endswith(".sample") or not os.path.isfile(full):
            continue
        names.append(fn)
    return names, base


def tracked_names(cwd):
    """Set of index paths (relative, posix separators) of the working tree."""
    rc, out = run_git(["ls-files", "-z"], cwd)
    if rc != 0:
        return set()
    return set(out.split("\0"))


def scan_tree(root, tracked, excludes=()):
    """Single os.scandir walk, no symlink following; never raises.

    A directory named in `excludes` ('/a/b/', relative to the root of this
    tree) is left out of the counters: rsync does not carry it to the target.
    Its own counters are kept in st["excluded"] for the plan and for the
    comparison (the same directory found on the target was built there).
    """
    st = {
        "files": 0, "dirs": 0, "symlinks": 0, "others": 0, "bytes": 0,
        "exec_files": 0, "symlinks_absolute": 0, "symlinks_dangling": 0,
        "os_metadata_untracked": 0, "os_metadata_untracked_bytes": 0,
        "os_metadata_untracked_worktree_bytes": 0,
        "os_metadata_tracked": 0, "git_bytes": 0, "worktree_bytes": 0,
        "excluded": [],
    }
    errors = [0]

    def walk(d, in_git, rel):
        try:
            entries = list(os.scandir(d))
        except OSError:
            errors[0] += 1
            return
        for e in entries:
            is_link = e.is_symlink()
            if is_link:
                st["symlinks"] += 1
                try:
                    target = os.readlink(e.path)
                except OSError:
                    errors[0] += 1
                    continue
                if os.path.isabs(target):
                    st["symlinks_absolute"] += 1
                if not os.path.exists(e.path):
                    st["symlinks_dangling"] += 1
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    r = rel + "/" + e.name if rel else e.name
                    if not in_git and ("/" + r + "/") in excludes:
                        sub = scan_tree(e.path, set())
                        errors[0] += sub.pop("scan_errors")
                        sub.pop("excluded")
                        sub["path"] = "/" + r + "/"
                        st["excluded"].append(sub)
                        continue
                    st["dirs"] += 1
                    # the .git directory of the root holds git's own files
                    walk(e.path, in_git or (e.name == ".git" and not in_git
                                            and os.path.abspath(d) == os.path.abspath(root)), r)
                    continue
                if e.is_file(follow_symlinks=False):
                    try:
                        size = e.stat(follow_symlinks=False).st_size
                    except OSError:
                        errors[0] += 1
                        continue
                    st["files"] += 1
                    st["bytes"] += size
                    if in_git or e.name == ".git":
                        # git internals and the .git files of linked worktrees
                        # change with the repair of the worktrees: not compared
                        st["git_bytes"] += size
                    else:
                        st["worktree_bytes"] += size
                    if os.access(e.path, os.X_OK):
                        st["exec_files"] += 1
                    if is_meta_name(e.name):
                        try:
                            rel = os.path.relpath(e.path, root).replace(os.sep, "/")
                        except ValueError:
                            rel = e.path
                        if rel in tracked:
                            st["os_metadata_tracked"] += 1
                        else:
                            st["os_metadata_untracked"] += 1
                            st["os_metadata_untracked_bytes"] += size
                            if not (in_git or e.name == ".git"):
                                # a leftover can also lie inside .git (Finder): then it is not
                                # part of the working tree bytes and must not be taken from them
                                st["os_metadata_untracked_worktree_bytes"] += size
                    continue
                st["others"] += 1
            except OSError:
                errors[0] += 1

    walk(root, False, "")
    st["scan_errors"] = errors[0]
    return st


def collect_worktrees(root, git_dir):
    out = git_out(["worktree", "list", "--porcelain"], root)
    wts = []
    cur = None
    for line in out.splitlines():
        if line.startswith("worktree "):
            if cur is not None:
                wts.append(cur)
            cur = {"path": line[len("worktree "):].strip()}
        elif cur is None:
            continue
        elif line.startswith("HEAD "):
            cur["head"] = line[len("HEAD "):].strip()
        elif line.startswith("branch "):
            cur["branch"] = line[len("branch "):].strip().replace("refs/heads/", "")
        elif line == "detached":
            cur["detached"] = True
        elif line.startswith("locked"):
            cur["locked"] = True
        elif line.startswith("prunable"):
            cur["prunable"] = True
    if cur is not None:
        wts.append(cur)

    result = []
    for i, w in enumerate(wts):
        path = w.get("path", "")
        entry = {
            "path": path,
            "head": w.get("head"),
            "branch": w.get("branch"),
            "detached": bool(w.get("detached")),
            "locked": bool(w.get("locked")),
            "prunable": bool(w.get("prunable")),
            "main": i == 0,
        }
        inside = False
        try:
            inside = os.path.commonpath([os.path.realpath(path),
                                         os.path.realpath(root)]) == os.path.realpath(root)
        except ValueError:
            inside = False
        entry["inside_root"] = inside
        exists = os.path.isdir(path)
        if exists:
            rc, _ = run_git(["rev-parse", "--git-common-dir"], path)
            exists = rc == 0
        entry["exists"] = exists
        if exists:
            try:
                forms = name_form_mismatches(path)
                entry["name_form_mismatch"] = forms
                entry.update(collect_status(path, (), form_set(forms)))
            except InventoryError:
                entry.update({"staged": None, "unstaged": None, "untracked": None})
        else:
            entry.update({"staged": None, "unstaged": None, "untracked": None})
        if i == 0:
            entry["suggested_rel"] = None
        else:
            entry["suggested_rel"] = ".claude/worktrees/%s" % os.path.basename(path.rstrip(os.sep)) \
                if not inside else None
        result.append(entry)
    return result


def build_inventory(root, excludes=()):
    rc, _ = run_git(["rev-parse", "--git-dir"], root)
    if rc != 0:
        raise InventoryError("not a git repository: %s" % root, 1)
    git_dir = git_out(["rev-parse", "--absolute-git-dir"], root).strip()
    bare = git_out(["rev-parse", "--is-bare-repository"], root).strip() == "true"
    excludes = normalize_excludes(excludes)

    head = branch = upstream = None
    detached = False
    rc, out = run_git(["rev-parse", "HEAD"], root)
    if rc == 0:
        head = out.strip()
    rc, out = run_git(["rev-parse", "--abbrev-ref", "HEAD"], root)
    if rc == 0:
        name = out.strip()
        if name == "HEAD":
            detached = True
        else:
            branch = name
    rc, out = run_git(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], root)
    if rc == 0:
        upstream = out.strip()
    ahead = behind = None
    if upstream:
        rc, out = run_git(["rev-list", "--left-right", "--count", "%s...HEAD" % upstream], root)
        if rc == 0 and len(out.split()) == 2:
            behind, ahead = (int(x) for x in out.split())

    worktrees = collect_worktrees(root, git_dir)
    nested = set()
    for w in worktrees:
        if not w["main"] and w["inside_root"]:
            nested.add(os.path.realpath(w["path"]))
    main_forms = (worktrees[0].get("name_form_mismatch") or []) if worktrees else []
    state = collect_status(root, nested, form_set(main_forms))
    state["stash"] = collect_stash(root)
    if worktrees:
        # the main entry of the list carries the same counts as the state
        worktrees[0].update({k: state[k] for k in ("staged", "unstaged", "untracked")})
    rc, out = run_git(["for-each-ref", "--format=%(refname:short) %(upstream:short)", "refs/heads"], root)
    if rc != 0:
        raise InventoryError("git for-each-ref failed", 1)
    branch_lines = [l.split() for l in out.splitlines() if l.strip()]
    state["local_branches"] = len(branch_lines)
    state["branches_without_upstream"] = len([f for f in branch_lines if len(f) == 1])
    rc, out = run_git(["for-each-ref", "--format=%(refname)", "refs/tags"], root)
    state["tags"] = len([l for l in out.splitlines() if l.strip()]) if rc == 0 else None
    rc, out = run_git(["rev-list", "--count", "HEAD"], root)
    state["commits"] = int(out.strip()) if rc == 0 else None
    rc, out = run_git(["rev-parse", "--is-shallow-repository"], root)
    shallow = out.strip() == "true" if rc == 0 else None
    state["shallow"] = shallow

    remotes = collect_remotes(root)
    config_local, config_effective = collect_config(root)

    partial = config_local.get("extensions.partialclone") is not None
    alternates = os.path.isfile(os.path.join(git_dir, "objects", "info", "alternates"))
    lfs = has_lfs(root, git_dir)
    submodules = count_submodules(root)
    locks = collect_locks(git_dir)
    hooks_path = config_local.get("core.hookspath")
    hooks, hooks_base = collect_hooks(git_dir, hooks_path)

    flags = {
        "partial_clone": partial,
        "alternates": alternates,
        "lfs": lfs,
        "submodules": submodules,
        "locks": locks,
        "hooks_path": hooks_path,
        "hooks": hooks,
    }

    # tree scans: main first, then each existing external worktree
    live = [("main", root)] + [("external", w["path"]) for w in worktrees
                               if not w["main"] and w["exists"] and not w["inside_root"]]
    check_excludes(excludes, live)
    main_tracked = tracked_names(root)
    main_tree = scan_tree(root, main_tracked, set(excludes))
    scan_errors = main_tree.pop("scan_errors")
    excluded = main_tree.pop("excluded")
    main_tree["name_form_mismatch"] = main_forms
    trees = {"main": main_tree, "external": [], "excluded": excluded}
    for w in worktrees:
        if w["main"] or not w["exists"] or w["inside_root"]:
            continue
        t = scan_tree(w["path"], tracked_names(w["path"]), set(excludes))
        scan_errors += t.pop("scan_errors")
        t["path"] = w["path"]
        for x in t.pop("excluded"):
            x["tree"] = "external"
            excluded.append(x)
        t["name_form_mismatch"] = w.get("name_form_mismatch") or []
        trees["external"].append(t)
    ignored_dirs = collect_ignored_dirs(root, excludes)
    flags["rebuildable"] = ["/" + r["path"] for r in ignored_dirs if r["rebuildable"]]
    flags["secrets_dirs"] = ["/" + r["path"] for r in ignored_dirs if r["secrets"]]

    tracked_meta = main_tree["os_metadata_tracked"] + sum(
        t["os_metadata_tracked"] for t in trees["external"])
    flags["os_metadata_tracked"] = tracked_meta

    def expected(tree):
        return {
            "files": tree["files"] - tree["os_metadata_untracked"],
            "dirs": tree["dirs"],
            "symlinks": tree["symlinks"],
            "worktree_bytes": tree["worktree_bytes"] - tree.get("os_metadata_untracked_worktree_bytes", 0),
            "exec_files": tree["exec_files"],
        }

    exp = expected(main_tree)
    for t in trees["external"]:
        e = expected(t)
        for k in exp:
            exp[k] += e[k]
    # on the target each external tree lives in its own directory inside the
    # repo root (.claude/worktrees/<name>), so the target has one extra dir
    # entry per external tree
    exp["dirs"] += len(trees["external"])
    trees["expected_target"] = exp

    return {
        "repo": {
            "root": os.path.abspath(root),
            "git_dir": git_dir,
            "bare": bare,
            "head": head,
            "branch": branch,
            "detached": detached,
            "upstream": upstream,
            "ahead": ahead,
            "behind": behind,
        },
        "state": state,
        "remotes": remotes,
        "config_local": config_local,
        "config_effective": config_effective,
        "flags": flags,
        "worktrees": worktrees,
        "trees": trees,
        "excludes": list(excludes),
        "ignored_dirs": ignored_dirs,
        "scan_errors": scan_errors,
    }


def build_warnings(inv):
    w = []
    flags = inv["flags"]
    state = inv["state"]
    t = inv["trees"]["main"]
    ext = inv["trees"]["external"]
    eff = inv["config_effective"]
    if flags["locks"]:
        w.append("%d lock file(s) in git_dir (a git process may be running); freeze the repo first"
                 % len(flags["locks"]))
    if flags["alternates"]:
        w.append("alternates present: borrowed objects will not survive a plain copy")
    if flags["partial_clone"]:
        w.append("partial clone: promisor objects may be missing after the copy")
    if flags["lfs"]:
        w.append("LFS detected: the target image has no git-lfs")
    if flags["submodules"]:
        w.append("%d submodule section(s): submodule content is not copied" % flags["submodules"])
    unt = t["os_metadata_untracked"] + sum(x["os_metadata_untracked"] for x in ext)
    unt_b = t["os_metadata_untracked_bytes"] + sum(x["os_metadata_untracked_bytes"] for x in ext)
    if unt:
        w.append("%d untracked metadata file(s) (%d bytes): the copy will skip them" % (unt, unt_b))
    if flags["os_metadata_tracked"]:
        w.append("%d tracked metadata file(s): they will be copied" % flags["os_metadata_tracked"])
    absym = t["symlinks_absolute"] + sum(x["symlinks_absolute"] for x in ext)
    if absym:
        w.append("%d symlink(s) with absolute targets: targets may not exist on the devbox" % absym)
    outside = [wt for wt in inv["worktrees"] if not wt["main"] and not wt["inside_root"]]
    names = [os.path.basename(wt["path"].rstrip(os.sep)) for wt in outside]
    for wt in outside:
        sugg = wt.get("suggested_rel") or ".claude/worktrees/%s" % os.path.basename(wt["path"].rstrip(os.sep))
        w.append("worktree outside root: %s (copy as %s)" % (wt["path"], sugg))
    if len(names) != len(set(names)):
        w.append("name collision among outside worktrees: %s" % ", ".join(sorted(names)))
    for wt in inv["worktrees"]:
        if not wt["main"] and not wt["exists"]:
            w.append("worktree missing or broken: %s" % wt["path"])
    if eff.get("core.autocrlf") not in (None, "false"):
        w.append("effective core.autocrlf=%s (expected false): line endings may change on copy"
                 % eff["core.autocrlf"])
    if eff.get("core.eol") not in (None, "native"):
        w.append("effective core.eol=%s (expected native)" % eff["core.eol"])
    if state.get("shallow"):
        w.append("shallow clone: history is incomplete")
    forms = list(t.get("name_form_mismatch") or [])
    forms += [x for e in ext for x in (e.get("name_form_mismatch") or [])]
    if forms:
        w.append("%d tracked file(s) lie on disk under another Unicode form of their name "
                 "(index %s, disk %s): %s — macOS does not tell the forms apart; the devbox does "
                 "and shows the file as deleted and untracked; after_copy.sh renames it to the "
                 "name of the index" % (len(forms), forms[0]["index"], forms[0]["disk"],
                                        "; ".join(x["path"] for x in forms[:5])))
    ignored = inv.get("ignored_dirs") or []
    hits = [x for x in ignored if x["rebuildable"]]
    if hits:
        w.append("rebuildable trees in the working tree: %s — binaries and symlinks of the source "
                 "OS, rebuilt on the devbox from the lock files; their absolute symlinks would "
                 "dangle there: exclude them (--exclude) and say in the plan how they are rebuilt"
                 % ", ".join("/%s (%d files)" % (x["path"], x["files"]) for x in hits[:5]))
    hits = [x for x in ignored if x["secrets"]]
    if hits:
        w.append("ignored directories that look like a secrets store: %s — the copy carries them "
                 "as they are, and every agent of the devbox installation can read them there; "
                 "carry or exclude is the operator's decision, and the rules of the source "
                 "machine about secrets apply"
                 % ", ".join("/%s (%d files)" % (x["path"], x["files"]) for x in hits[:5]))
    return w


def human_report(inv):
    r = inv["repo"]
    s = inv["state"]
    t = inv["trees"]["main"]
    ext = inv["trees"]["external"]
    lines = []
    lines.append("REPO root=%s git_dir=%s bare=%s head=%s branch=%s detached=%s upstream=%s ahead=%s behind=%s"
                 % (r["root"], r["git_dir"], r["bare"], r["head"], r["branch"], r["detached"],
                    r["upstream"], r["ahead"], r["behind"]))
    lines.append("STATE staged=%s unstaged=%s untracked=%s stash=%s local_branches=%s "
                 "no_upstream=%s tags=%s commits=%s shallow=%s"
                 % (s["staged"], s["unstaged"], s["untracked"], s["stash"], s["local_branches"],
                    s["branches_without_upstream"], s["tags"], s["commits"], s["shallow"]))
    for rem in inv["remotes"]:
        lines.append("REMOTE name=%s scheme=%s host=%s" % (rem["name"], rem["scheme"], rem["host"]))
    lines.append("TREE files=%d dirs=%d symlinks=%d others=%d bytes=%d exec_files=%d git_bytes=%d"
                 % (t["files"], t["dirs"], t["symlinks"], t["others"], t["bytes"],
                    t["exec_files"], t["git_bytes"]))
    unt = t["os_metadata_untracked"] + sum(x["os_metadata_untracked"] for x in ext)
    trk = t["os_metadata_tracked"] + sum(x["os_metadata_tracked"] for x in ext)
    lines.append("OSMETA tracked=%d untracked=%d" % (trk, unt))
    for x in inv["trees"].get("excluded") or []:
        lines.append("EXCLUDED %s%s files=%d dirs=%d symlinks=%d bytes=%d"
                     % (x.get("tree", "main") + " " if x.get("tree") else "", x["path"],
                        x["files"], x["dirs"], x["symlinks"], x["worktree_bytes"]))
    # the plan names the ignored directories; bytecode and tool caches are left out of the report
    shown_ign = [x for x in (inv.get("ignored_dirs") or [])
                 if x["path"].rstrip("/").rsplit("/", 1)[-1] not in CACHE_DIR_NAMES]
    for x in shown_ign[:MAX_IGNORED_SHOWN]:
        marks = [m for m, k in (("secrets", "secrets"), ("rebuildable", "rebuildable")) if x[k]]
        lines.append("IGNORED %s files=%d bytes=%d%s"
                     % (x["path"], x["files"], x["bytes"],
                        (" (" + ", ".join(marks) + ")") if marks else ""))
    if len(shown_ign) > MAX_IGNORED_SHOWN:
        lines.append("IGNORED … %d more directories, the smallest by bytes (%d in the JSON)"
                     % (len(shown_ign) - MAX_IGNORED_SHOWN, len(shown_ign)))
    for wt in inv["worktrees"]:
        lines.append("WORKTREE path=%s head=%s branch=%s detached=%s exists=%s staged=%s unstaged=%s "
                     "untracked=%s suggested_rel=%s"
                     % (wt["path"], wt["head"], wt["branch"], wt["detached"], wt["exists"],
                        wt["staged"], wt["unstaged"], wt["untracked"], wt.get("suggested_rel")))
    f = inv["flags"]
    lines.append("FLAGS partial_clone=%s alternates=%s lfs=%s submodules=%d locks=%d hooks=%s "
                 "hooks_path=%s os_metadata_tracked=%d"
                 % (f["partial_clone"], f["alternates"], f["lfs"], f["submodules"],
                    len(f["locks"]), ",".join(f["hooks"]) or "-", f["hooks_path"] or "-",
                    f["os_metadata_tracked"]))
    ce = inv["config_effective"]
    cfg = " ".join("%s=%s" % (k, v) for k, v in sorted(inv["config_local"].items())) or "-"
    lines.append("CONFIG local: %s | effective: autocrlf=%s eol=%s"
                 % (cfg, ce.get("core.autocrlf") or "-", ce.get("core.eol") or "-"))
    warns = build_warnings(inv)
    for wtext in warns:
        lines.append("WARN %s" % wtext)
    if inv["scan_errors"] > 0:
        lines.append("RESULT: inventory NOT PROVEN: %d scan error(s)" % inv["scan_errors"])
    else:
        lines.append("RESULT: inventory ok (%d warning(s))" % len(warns))
    return lines


def load_json(path):
    try:
        with open(path, "r", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        die("cannot read JSON %s: %s" % (path, e), 2)


def cmp_eq(lines, name, a, b):
    if a == b:
        lines.append("OK %s %s" % (name, _short(a)))
        return 0
    lines.append("DIFF %s %s -> %s" % (name, _short(a), _short(b)))
    return 1


def _short(v):
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= 80 else s[:77] + "..."


def cmp_set(lines, name, a, b):
    sa = set(a) if isinstance(a, (list, tuple)) else a
    sb = set(b) if isinstance(b, (list, tuple)) else b
    if sa == sb:
        lines.append("OK %s %d item(s)" % (name, len(sa)))
        return 0
    lines.append("DIFF %s %s -> %s" % (name, _short(sorted(map(str, sa))),
                                       _short(sorted(map(str, sb)))))
    return 1


def cmd_compare(baseline_path, other_path):
    base = load_json(baseline_path)
    other = load_json(other_path)
    lines = []
    ndiff = 0
    nwarn = 0

    def warn(text):
        lines.append("WARN %s" % text)

    for key in ("head", "branch", "detached"):
        ndiff += cmp_eq(lines, "repo.%s" % key, base["repo"][key], other["repo"][key])
    for key in ("staged", "unstaged", "untracked", "stash", "local_branches",
                "branches_without_upstream", "tags", "commits", "shallow"):
        ndiff += cmp_eq(lines, "state.%s" % key, base["state"].get(key), other["state"].get(key))

    def remote_set(inv):
        return set((r["name"], r["scheme"], r["host"]) for r in inv["remotes"])
    ndiff += cmp_set(lines, "remotes", remote_set(base), remote_set(other))
    # both inventories must leave out the same directories, otherwise the
    # expected counters and the target do not describe the same tree
    ndiff += cmp_set(lines, "excludes", base.get("excludes") or [], other.get("excludes") or [])
    for x in other.get("trees", {}).get("excluded") or []:
        if x.get("files"):
            warn("excluded directory found on the target with %d file(s): %s%s (built there after "
                 "the copy? it is left out of the comparison)"
                 % (x["files"], x.get("tree", "main") + " " if x.get("tree") else "", x["path"]))
    # the filesystem settings of the source OS (a repository created on a
    # case-insensitive system keeps core.ignorecase) may be dropped on the
    # devbox by the operator's decision: a warning, not a difference
    base_cfg = dict(base["config_local"])
    for key in ("core.ignorecase", "core.precomposeunicode"):
        if key in base_cfg and key not in other["config_local"]:
            base_cfg.pop(key)
            warn("%s: present on the source, absent on the target (dropped on the devbox by decision)" % key)
    ndiff += cmp_eq(lines, "config_local", base_cfg, other["config_local"])

    exp = base["trees"]["expected_target"]
    tgt = other["trees"]["main"]
    for key in ("files", "symlinks", "worktree_bytes", "exec_files"):
        ndiff += cmp_eq(lines, "tree.main.%s (vs expected)" % key, exp.get(key), tgt.get(key))
    if exp.get("dirs") == tgt.get("dirs"):
        lines.append("OK tree.main.dirs (vs expected) %s" % _short(tgt.get("dirs")))
    else:
        # an external worktree moved under a folder that did not exist in the
        # source adds its parent folders on the target only
        warn("tree.main.dirs %s -> %s: new parent folders of moved worktrees are legitimate"
             % (exp.get("dirs"), tgt.get("dirs")))
    ndiff += cmp_eq(lines, "os_metadata_untracked on target", 0, tgt.get("os_metadata_untracked"))
    ndiff += cmp_eq(lines, "os_metadata_tracked",
                    base["trees"]["main"].get("os_metadata_tracked", 0)
                    + sum(x["os_metadata_tracked"] for x in base["trees"]["external"]),
                    tgt.get("os_metadata_tracked", 0))
    ndiff += cmp_set(lines, "locks empty on target", (), tuple(other["flags"].get("locks") or ()))

    # worktrees: main matched by head, others by branch then basename
    b_main = [w for w in base["worktrees"] if w["main"]]
    o_main = [w for w in other["worktrees"] if w["main"]]
    b_ext = [w for w in base["worktrees"] if not w["main"]]
    o_ext = [w for w in other["worktrees"] if not w["main"]]
    matched_o = set()

    def cmp_wt(label, a, b):
        nonlocal ndiff
        if a is None or b is None:
            lines.append("DIFF worktree %s unmatched (%s)" % (label,
                         "source only" if b is None else "target only"))
            ndiff += 1
            return
        ndiff += cmp_eq(lines, "worktree %s head" % label, a["head"], b["head"])
        for k in ("staged", "unstaged", "untracked"):
            ndiff += cmp_eq(lines, "worktree %s %s" % (label, k), a.get(k), b.get(k))

    if b_main and o_main:
        cmp_wt("main", b_main[0], o_main[0])
    else:
        ndiff += 1
        lines.append("DIFF worktree main missing on one side")
    for bw in b_ext:
        cands = [ow for ow in o_ext if id(ow) not in matched_o
                 and bw.get("branch") and ow.get("branch") == bw["branch"]]
        if not cands:
            cands = [ow for ow in o_ext if id(ow) not in matched_o
                     and os.path.basename(ow["path"].rstrip(os.sep))
                     == os.path.basename(bw["path"].rstrip(os.sep))]
        if cands:
            ow = cands[0]
            matched_o.add(id(ow))
            cmp_wt(os.path.basename(bw["path"].rstrip(os.sep)), bw, ow)
        else:
            ndiff += 1
            lines.append("DIFF worktree %s missing on target" % bw["path"])
    for ow in o_ext:
        if id(ow) not in matched_o:
            ndiff += 1
            lines.append("DIFF worktree %s missing on source" % ow["path"])

    # warnings (not diffs)
    base_dangling = base["trees"]["main"].get("symlinks_dangling") + \
        sum(x.get("symlinks_dangling") for x in base["trees"]["external"])
    if base_dangling != other["trees"]["main"].get("symlinks_dangling"):
        warn("dangling symlinks differ: %s -> %s"
             % (base_dangling, other["trees"]["main"].get("symlinks_dangling")))
    for key in ("shallow", "alternates", "partial_clone", "lfs", "submodules"):
        a = base["flags"].get(key)
        b = other["flags"].get(key)
        if a != b:
            warn("flag %s differs: %s -> %s" % (key, a, b))

    nwarn = len([l for l in lines if l.startswith("WARN")])
    lines.append("SUMMARY compare ok=%d diff=%d warn=%d"
                 % (len([l for l in lines if l.startswith("OK")]), ndiff, nwarn))
    print("\n".join(lines))
    sys.exit(0 if ndiff == 0 else 1)


def usage(msg=None):
    if msg:
        sys.stderr.write("ERROR: %s\n" % msg)
    sys.stderr.write(
        "usage: repo_inventory.py <repo-dir> [--json] [--save FILE] [--exclude /dir/]...\n"
        "       repo_inventory.py --compare BASELINE OTHER\n")
    sys.exit(2)


def main(argv):
    # paths with characters outside the ASCII range must not break the report on a C locale
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    args = argv[1:]
    if args and args[0] == "--compare":
        if len(args) != 3:
            usage("--compare needs exactly two JSON files")
        cmd_compare(args[1], args[2])

    path = None
    want_json = False
    save = None
    excludes = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--json":
            want_json = True
        elif a == "--save":
            if i + 1 >= len(args):
                usage("--save needs a FILE argument")
            save = args[i + 1]
            i += 1
        elif a == "--exclude":
            if i + 1 >= len(args):
                usage("--exclude needs a DIRECTORY argument")
            excludes.append(args[i + 1])
            i += 1
        elif a.startswith("-"):
            usage("unknown option: %s" % a)
        else:
            if path is not None:
                usage("unexpected extra argument: %s" % a)
            path = a
        i += 1
    if path is None:
        usage("repo-dir is required")
    if " " in path:
        usage("paths with spaces are not supported")
    if not os.path.isdir(path):
        usage("not a directory: %s" % path)

    try:
        inv = build_inventory(path, excludes)
    except InventoryError as e:
        die(e.msg, e.code)

    if save:
        if " " in save:
            usage("paths with spaces are not supported")
        body = json.dumps(inv, indent=2, sort_keys=True)
        fd = os.open(save, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body.encode("utf-8"))
        finally:
            os.close(fd)

    if want_json:
        print(json.dumps(inv, indent=2, sort_keys=True))
    else:
        print("\n".join(human_report(inv)))

    if inv["scan_errors"] > 0:
        sys.exit(3)
    sys.exit(0)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except BrokenPipeError:
        sys.exit(1)
    except InventoryError as e:
        die(e.msg, e.code)
