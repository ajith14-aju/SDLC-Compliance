"""Strict allowlist validation for authorised staging DAST targets. @req REQ-004"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

import yaml


class DastTargetError(ValueError):
    """Raised when a DAST target is not explicitly allow-listed."""


def _origin(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise DastTargetError(
            "DAST targets and allowlist entries must be credential-free HTTPS URLs"
        )
    if parsed.path not in ("", "/"):
        raise DastTargetError("DAST allowlist entries must be origins without a path")
    try:
        port = parsed.port
    except ValueError as error:
        raise DastTargetError("DAST target contains an invalid port") from error
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    return f"https://{host}" + (f":{port}" if port is not None and port != 443 else "")


def validate_dast_target(target: str, allowlist: str) -> str:
    """Return a target only if its HTTPS origin exactly matches an allowlisted origin."""
    if not target or target != target.strip():
        raise DastTargetError("DAST target must be a non-empty URL without surrounding whitespace")
    parsed = urlsplit(target)
    origin = _origin(f"{parsed.scheme}://{parsed.netloc}")
    if not parsed.path.startswith("/") or parsed.query or parsed.fragment:
        raise DastTargetError("DAST target must not contain a query string or fragment")
    allowed_origins = {_origin(entry.strip()) for entry in allowlist.split(",") if entry.strip()}
    if not allowed_origins:
        raise DastTargetError("DAST allowlist must contain at least one HTTPS origin")
    if origin not in allowed_origins:
        raise DastTargetError(f"DAST target origin is not allow-listed: {origin}")
    return target


def _scope_origin(pattern: str) -> str:
    candidate = pattern.lstrip("^")
    match = re.match(
        r"^https://((?:\\.|[A-Za-z0-9-])+(?:\\.|[A-Za-z0-9-])*)(?::([0-9]+))?(?:/|$)",
        candidate,
    )
    if match is None:
        raise DastTargetError("ZAP context URLs must use HTTPS and a literal allow-listed host")
    host = match.group(1).replace(r"\.", ".").lower()
    port = match.group(2)
    if re.search(r"[^a-z0-9.-]", host):
        raise DastTargetError("ZAP context URL host must not contain wildcard or regex operators")
    return f"https://{host}" + (f":{port}" if port is not None and port != "443" else "")


def _url_strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _url_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _url_strings(item)
    elif isinstance(value, str) and "://" in value:
        yield value


def prepare_zap_plan(plan_text: str, target: str, allowlist: str) -> str:
    """Validate an authenticated ZAP plan's complete URL scope and add SARIF output."""
    validate_dast_target(target, allowlist)
    try:
        plan = yaml.safe_load(plan_text)
    except yaml.YAMLError as error:
        raise DastTargetError("ZAP automation plan is not valid YAML") from error
    if not isinstance(plan, dict):
        raise DastTargetError("ZAP automation plan must be a YAML object")

    env = plan.get("env")
    contexts = env.get("contexts") if isinstance(env, dict) else None
    jobs = plan.get("jobs")
    if not isinstance(contexts, list) or not isinstance(jobs, list):
        raise DastTargetError("ZAP plan must define environment contexts and jobs")
    allowed_origins = {_origin(entry.strip()) for entry in allowlist.split(",") if entry.strip()}
    target_origin = _origin(f"{urlsplit(target).scheme}://{urlsplit(target).netloc}")
    names: set[str] = set()
    authenticated_contexts: set[tuple[str, str]] = set()
    target_contexts: set[str] = set()

    for context in contexts:
        if not isinstance(context, dict) or not isinstance(context.get("name"), str):
            raise DastTargetError("each ZAP context must have a name")
        name = context["name"]
        names.add(name)
        urls = context.get("urls")
        authentication = context.get("authentication")
        users = context.get("users")
        if not isinstance(urls, list) or not urls:
            raise DastTargetError("each ZAP context must have explicit URL scope")
        if not isinstance(authentication, dict) or not authentication.get("method"):
            raise DastTargetError("ZAP staging contexts must configure authentication")
        if not isinstance(users, list) or not users:
            raise DastTargetError(
                "ZAP staging contexts must define at least one authenticated user"
            )
        for user in users:
            if not isinstance(user, dict) or not isinstance(user.get("name"), str):
                raise DastTargetError("each ZAP authenticated user must have a name")
            authenticated_contexts.add((name, user["name"]))
        for url_pattern in urls:
            if not isinstance(url_pattern, str):
                raise DastTargetError("ZAP context URL scope entries must be strings")
            scope_origin = _scope_origin(url_pattern)
            if scope_origin not in allowed_origins:
                raise DastTargetError(f"ZAP context URL origin is not allow-listed: {scope_origin}")
            try:
                if scope_origin == target_origin and re.search(url_pattern, target) is not None:
                    target_contexts.add(name)
            except re.error as error:
                raise DastTargetError(
                    "ZAP context URL scope contains an invalid regular expression"
                ) from error

    if not target_contexts:
        raise DastTargetError("ZAP authenticated context scope does not include the staging target")

    for value in _url_strings(plan):
        if value in {target}:
            continue
        candidate = value.lstrip("^")
        if not candidate.startswith("https://"):
            raise DastTargetError("ZAP plan URLs must use HTTPS")
        origin = _scope_origin(candidate)
        if origin not in allowed_origins:
            raise DastTargetError(f"ZAP plan contains a URL outside the allowlist: {origin}")

    has_authenticated_active_scan = False
    for job in jobs:
        if not isinstance(job, dict) or job.get("type") != "activeScan":
            continue
        parameters = job.get("parameters")
        if not isinstance(parameters, dict):
            continue
        context_name = parameters.get("context")
        user_name = parameters.get("user")
        if (
            (context_name, user_name) in authenticated_contexts
            and context_name in names
            and context_name in target_contexts
        ):
            has_authenticated_active_scan = True
    if not has_authenticated_active_scan:
        raise DastTargetError("ZAP plan must run an activeScan as a configured context user")

    jobs[:] = [job for job in jobs if not isinstance(job, dict) or job.get("type") != "report"]
    jobs.append(
        {
            "type": "report",
            "parameters": {
                "template": "sarif-json",
                "reportDir": "/zap/wrk",
                "reportFile": "zap.sarif",
            },
            "sites": [target_origin],
        }
    )
    return yaml.safe_dump(plan, sort_keys=False)


def main() -> int:
    """Validate a Nuclei target or prepare a bounded ZAP automation plan."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    target_parser = commands.add_parser("target")
    target_parser.add_argument("--target", required=True)
    target_parser.add_argument("--allowlist", required=True)
    zap_parser = commands.add_parser("zap-plan")
    zap_parser.add_argument("--target", required=True)
    zap_parser.add_argument("--allowlist", required=True)
    zap_parser.add_argument("--input", required=True)
    zap_parser.add_argument("--output", required=True)
    args = parser.parse_args()

    try:
        if args.command == "target":
            print(validate_dast_target(args.target, args.allowlist))
        else:
            with open(args.input, encoding="utf-8") as source:
                plan = prepare_zap_plan(source.read(), args.target, args.allowlist)
            with open(args.output, "w", encoding="utf-8") as destination:
                destination.write(plan)
    except (DastTargetError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
