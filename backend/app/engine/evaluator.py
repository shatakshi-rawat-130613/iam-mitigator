"""Deterministic AWS-style IAM policy evaluation engine.

Implements standard IAM identity-policy evaluation precedence:
    1. Explicit Deny overrides any Allow (EXPLICIT_DENY)
    2. Explicit Allow permits the request if no Deny matched (ALLOW)
    3. Default fallback denies the request (IMPLICIT_DENY)

Wildcards:
    - Converts IAM '*' and '?' wildcards into anchored regular expressions via re.escape,
      preventing Python fnmatch bracket character-class interpretation ('[seq]').
    - Action matching is case-insensitive; Resource ARN matching is case-sensitive.
"""

from __future__ import annotations

import hashlib
import json
import re

from app.config import SYNTHETIC_ACCOUNT_ID
from app.models.iam import AccessEvaluation, PolicyDocument


#Global AWS services whose ARNs legitimately omit a region segment
GLOBAL_ARN_SERVICES = frozenset({"iam", "sts", "organizations", "cloudfront"})


def _compile_iam_glob(pattern: str, *, case_insensitive: bool) -> re.Pattern[str]:
    """Compile an IAM '*' / '?' wildcard pattern into an exact anchored regex."""

    pieces: list[str] = ["^"]
    for ch in pattern:
        if ch == "*":
            pieces.append(".*")
        elif ch == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(ch))
    pieces.append("$")
    flags = re.DOTALL | (re.IGNORECASE if case_insensitive else 0)
    return re.compile("".join(pieces), flags)


def validate_arn_account_boundary(
    resource_pattern: str, expected_account_id: str = SYNTHETIC_ACCOUNT_ID
) -> None:
    """Validate synthetic ARN structure and enforce the synthetic account boundary.

    Rejects:
        - Non-'*' strings that do not begin with 'arn:aws:'
        - Wildcards in partition or service segments
        - Wildcards or foreign account IDs in the account segment (must equal expected_account_id)
        - Non-empty region/account on S3 bucket/object ARNs
        - Non-empty region on IAM ARNs
        - Empty resource-id segment (e.g., 'arn:aws:s3:::' or 'arn:aws:iam::000000000000:')
    """

    cleaned = resource_pattern.strip()
    if cleaned == "*":
        return

    if any(ch.isspace() for ch in cleaned):
        raise ValueError(
            f"Invalid resource '{resource_pattern}': whitespace is not permitted in ARNs"
        )

    if not cleaned.startswith("arn:"):
        raise ValueError(
            f"Invalid resource '{resource_pattern}': expected '*' or 'arn:aws:...'"
        )

    parts = cleaned.split(":", 5)
    if len(parts) < 6:
        raise ValueError(
            f"Malformed ARN '{resource_pattern}': expected 6 colon-delimited segments"
        )

    _, partition, service, region, account_field, resource_id = parts

    if partition != "aws":
        raise ValueError(
            f"Invalid ARN partition '{partition}' in '{resource_pattern}': expected 'aws'"
        )

    if not service or is_wildcard_pattern(service) or not service.replace("-", "").isalnum():
        raise ValueError(
            f"Invalid ARN service segment '{service}' in '{resource_pattern}'"
        )

    if not resource_id:
        raise ValueError(
            f"Malformed ARN '{resource_pattern}': resource identifier segment cannot be empty"
        )

    if service == "s3":
        if region != "" or account_field != "":
            raise ValueError(
                f"S3 ARN '{resource_pattern}' must have empty region and account segments "
                "(arn:aws:s3:::<bucket>[/<key>])"
            )
        return

    if service in GLOBAL_ARN_SERVICES and region != "":
        raise ValueError(
            f"Global service '{service}' ARN '{resource_pattern}' must have an empty region segment"
        )

    # Disallow cross-account wildcards ('*') or foreign accounts in the account segment.
    if account_field != expected_account_id:
        raise ValueError(
            f"Resource '{resource_pattern}' references account '{account_field}', "
            f"expected synthetic account '{expected_account_id}'"
        )


def validate_policy_boundary(
    policy: PolicyDocument, expected_account_id: str = SYNTHETIC_ACCOUNT_ID
) -> None:
    """Ensure every statement resource in a policy respects the synthetic account boundary."""

    for statement in policy.Statement:
        for resource in statement.Resource:
            validate_arn_account_boundary(resource, expected_account_id)


def canonical_policy_sha256(policy: PolicyDocument) -> str:
    """Compute a deterministic SHA-256 hash over the normalized policy document."""

    canonical_json = json.dumps(
        policy.model_dump(mode="json", exclude_none=True),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def matches_action(pattern: str, requested_action: str) -> bool:
    """IAM action matching is case-insensitive and supports '*' and '?' wildcards only."""

    regex = _compile_iam_glob(pattern.strip(), case_insensitive=True)
    return bool(regex.match(requested_action.strip()))


def matches_resource(pattern: str, requested_resource: str) -> bool:
    """IAM resource ARN matching is case-sensitive and supports '*' and '?' wildcards only."""

    regex = _compile_iam_glob(pattern.strip(), case_insensitive=False)
    return bool(regex.match(requested_resource.strip()))


def is_wildcard_pattern(pattern: str) -> bool:
    """Return True if an action or resource entry uses '*' or '?' wildcard expansion."""

    return "*" in pattern or "?" in pattern


def evaluate_access(
    policy: PolicyDocument, action: str, resource: str
) -> AccessEvaluation:
    """Deterministically evaluate a single (action, resource) pair against an IAM policy."""

    matching_allow_sids: list[str] = []
    matching_deny_sids: list[str] = []

    for index, stmt in enumerate(policy.Statement):
        action_hit = any(matches_action(pat, action) for pat in stmt.Action)
        if not action_hit:
            continue

        resource_hit = any(matches_resource(pat, resource) for pat in stmt.Resource)
        if not resource_hit:
            continue

        sid_label = stmt.Sid or f"Statement[{index}]"
        if stmt.Effect == "Deny":
            matching_deny_sids.append(sid_label)
        else:
            matching_allow_sids.append(sid_label)

    if matching_deny_sids:
        return AccessEvaluation(
            action=action,
            resource=resource,
            allowed=False,
            decision="EXPLICIT_DENY",
            matching_allow_sids=matching_allow_sids,
            matching_deny_sids=matching_deny_sids,
        )

    if matching_allow_sids:
        return AccessEvaluation(
            action=action,
            resource=resource,
            allowed=True,
            decision="ALLOW",
            matching_allow_sids=matching_allow_sids,
            matching_deny_sids=[],
        )

    return AccessEvaluation(
        action=action,
        resource=resource,
        allowed=False,
        decision="IMPLICIT_DENY",
        matching_allow_sids=[],
        matching_deny_sids=[],
    )
