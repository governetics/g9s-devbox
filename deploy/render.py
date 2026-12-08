#!/usr/bin/env python3
"""Materialize and verify deployment variants from compose.model.yml.

Python 3.9+; standard library only. Unmarked model lines are shared by all
variants. A column-0 ``#@ variant NAME`` ... ``#@ end`` block is emitted only
for NAME; a column-0 ``#@ model-only`` ... ``#@ end`` block is emitted for no
variant. Malformed directives and unknown or nested variants fail loudly, as
do a directive indented off column 0 outside a block scalar and a byte order
mark at the start of the model.
"""

import argparse
import hashlib
import os
import re
import sys
import tempfile

DEPLOY_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(DEPLOY_DIR, "compose.model.yml")

# The materialized paths are part of the deployment contract: existing local
# runbooks consume compose.yml (local install), the governetics Path A paste
# target is compose.panel.yml.
VARIANTS = {
    "standalone": os.path.join(DEPLOY_DIR, "compose.yml"),
    "panel": os.path.join(DEPLOY_DIR, "compose.panel.yml"),
}

DIRECTIVE_VARIANT = re.compile(r"#@ variant ([A-Za-z0-9][A-Za-z0-9_-]*)")
DIRECTIVE_MODEL_ONLY = re.compile(r"#@ model-only")
DIRECTIVE_END = re.compile(r"#@ end")

# Block scalar header as a YAML value: the style character followed only by
# an indentation indicator (a digit) and a chomping indicator (+/-), in
# either order.
BLOCK_SCALAR_HEADER = re.compile(r"[|>](?:[1-9][+-]?|[+-][1-9]?)?")
SEQUENCE_INDICATOR = re.compile(r"-(?:[ \t]+|$)")
MAPPING_VALUE = re.compile(r":[ \t]")
TRAILING_COMMENT = re.compile(r"[ \t]+#.*$")
BYTE_ORDER_MARK = "\ufeff"


class RenderError(Exception):
    """A model or CLI input error that must stop materialization."""


def opens_block_scalar(body):
    """True when a line (without its terminator) ends with a block scalar
    header such as ``key: |``, ``- |-2`` or ``key: >+ # note``."""
    stripped = body.lstrip(" \t")
    if not stripped or stripped.startswith("#"):
        return False
    sequence = SEQUENCE_INDICATOR.match(stripped)
    if sequence:
        stripped = stripped[sequence.end():].lstrip(" \t")
    else:
        key = MAPPING_VALUE.search(stripped)
        if key is None:
            return False
        stripped = stripped[key.end():].lstrip(" \t")
    value = TRAILING_COMMENT.sub("", stripped).rstrip(" \t")
    return BLOCK_SCALAR_HEADER.fullmatch(value) is not None


def render_text(model_text, variant):
    """Return one variant: the banner, the lines shared by all variants and
    the lines of ``variant`` blocks. Directive lines and model-only blocks
    are left out; block scalar content is passed through unparsed."""
    if model_text.startswith(BYTE_ORDER_MARK):
        raise RenderError(
            "%s:1: byte order mark at the start of the model is rejected; "
            "save the model as UTF-8 without BOM" % MODEL_PATH)

    output = []
    active_variant = None
    model_only = False
    opening_line = None
    scalar_indent = None

    for line_number, line in enumerate(model_text.splitlines(keepends=True), 1):
        body = line.rstrip("\r\n")
        indent = len(body) - len(body.lstrip(" \t"))

        # A block scalar, and any blank line inside it, ends at the first
        # non-blank line indented no deeper than its header line; until then
        # nothing in it is parsed.
        if scalar_indent is not None and (not body.strip() or indent > scalar_indent):
            in_block_scalar = True
        else:
            in_block_scalar = False
            scalar_indent = None

        if not in_block_scalar:
            if indent and body.lstrip(" \t").startswith("#@"):
                raise RenderError(
                    "%s:%d: directive must start at column 0: %r"
                    % (MODEL_PATH, line_number, body))
            match = DIRECTIVE_VARIANT.fullmatch(body)
            if match:
                name = match.group(1)
                if active_variant is not None:
                    raise RenderError(
                        "%s:%d: nested variant %r (opened at line %d)"
                        % (MODEL_PATH, line_number, name, opening_line))
                if model_only:
                    raise RenderError(
                        "%s:%d: nested variant %r (model-only block opened "
                        "at line %d)" % (MODEL_PATH, line_number, name, opening_line))
                if name not in VARIANTS:
                    raise RenderError(
                        "%s:%d: unknown variant %r" % (MODEL_PATH, line_number, name))
                active_variant = name
                opening_line = line_number
                continue
            if DIRECTIVE_MODEL_ONLY.fullmatch(body):
                if active_variant is not None:
                    raise RenderError(
                        "%s:%d: nested model-only block (variant %r opened "
                        "at line %d)"
                        % (MODEL_PATH, line_number, active_variant, opening_line))
                if model_only:
                    raise RenderError(
                        "%s:%d: nested model-only block (opened at line %d)"
                        % (MODEL_PATH, line_number, opening_line))
                model_only = True
                opening_line = line_number
                continue
            if DIRECTIVE_END.fullmatch(body):
                if active_variant is None and not model_only:
                    raise RenderError(
                        "%s:%d: #@ end without an open variant" % (MODEL_PATH, line_number))
                active_variant = None
                model_only = False
                opening_line = None
                continue
            if body.startswith("#@"):
                raise RenderError(
                    "%s:%d: malformed directive %r" % (MODEL_PATH, line_number, body))
            if opens_block_scalar(body):
                scalar_indent = indent

        if model_only or (active_variant is not None and active_variant != variant):
            continue
        output.append(line)

    if active_variant is not None:
        raise RenderError(
            "%s:%d: unclosed variant %r"
            % (MODEL_PATH, opening_line, active_variant))
    if model_only:
        raise RenderError(
            "%s:%d: unclosed model-only block" % (MODEL_PATH, opening_line))

    banner = (
        "# GENERATED FILE — DO NOT EDIT.\n"
        "# Source: deploy/compose.model.yml\n"
        "# Variant: %s\n"
        "# Render: python3 deploy/render.py %s --write\n"
        "# Check: python3 deploy/render.py --check\n"
        "#\n" % (variant, variant)
    )
    return banner + "".join(output)


def render_variant(variant):
    if variant not in VARIANTS:
        raise RenderError("unknown variant %r" % variant)
    try:
        with open(MODEL_PATH, "r", encoding="utf-8", newline="") as handle:
            model_text = handle.read()
    except OSError as exc:
        raise RenderError("cannot read %s: %s" % (MODEL_PATH, exc)) from exc
    return render_text(model_text, variant).encode("utf-8")


def write_variant(variant):
    """Atomically replace the materialized file only when bytes changed."""
    rendered = render_variant(variant)
    destination = VARIANTS[variant]
    try:
        with open(destination, "rb") as handle:
            current = handle.read()
    except FileNotFoundError:
        current = None
    except OSError as exc:
        raise RenderError("cannot read %s: %s" % (destination, exc)) from exc

    if current == rendered:
        changed = False
    else:
        changed = True
        temp_path = None
        try:
            fd, temp_path = tempfile.mkstemp(prefix=".compose.", dir=DEPLOY_DIR)
            os.chmod(temp_path, 0o644)
            with os.fdopen(fd, "wb") as handle:
                handle.write(rendered)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, destination)
            temp_path = None
        except OSError as exc:
            raise RenderError("cannot write %s: %s" % (destination, exc)) from exc
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except FileNotFoundError:
                    pass

    digest = hashlib.sha256(rendered).hexdigest()
    print("%s  sha256=%s  %s" % (destination, digest,
                                 "written" if changed else "unchanged"))


def check_variants():
    """Byte-compare every materialized variant; return nonzero on drift."""
    failed = False
    for variant, destination in VARIANTS.items():
        rendered = render_variant(variant)
        try:
            with open(destination, "rb") as handle:
                current = handle.read()
        except FileNotFoundError:
            print("MISSING %s (variant %s)" % (destination, variant), file=sys.stderr)
            failed = True
            continue
        except OSError as exc:
            print("ERROR %s: %s" % (destination, exc), file=sys.stderr)
            failed = True
            continue
        if current != rendered:
            print("DIFFERS %s (variant %s)" % (destination, variant), file=sys.stderr)
            failed = True
        else:
            print("OK %s  sha256=%s" %
                  (destination, hashlib.sha256(rendered).hexdigest()))
    return 1 if failed else 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", nargs="?", choices=sorted(VARIANTS))
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", action="store_true",
                        help="atomically materialize VARIANT")
    action.add_argument("--check", action="store_true",
                        help="byte-compare all materialized variants")
    action.add_argument("--list", action="store_true",
                        help="list known variants")
    args = parser.parse_args(argv)
    if args.check or args.list:
        if args.variant is not None:
            parser.error("--check/--list do not accept a variant")
    elif args.variant is None:
        parser.error("a variant is required unless --check or --list is used")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.list:
            for variant in VARIANTS:
                print(variant)
        elif args.check:
            return check_variants()
        elif args.write:
            write_variant(args.variant)
        else:
            sys.stdout.buffer.write(render_variant(args.variant))
    except RenderError as exc:
        print("render.py: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
