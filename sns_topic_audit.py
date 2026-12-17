"""Offline review of SNS topic configuration and access policy.

Reads a JSON export of SNS topics (attributes, tags and policy) and reports
the settings that matter for who can publish to or subscribe to a topic:
topics with no KMS key, topic policies that allow everyone, cross-account
principals, and topics with no owner tags.

It never calls AWS; it reads a file you give it. This is an educational
review aid, not a compliance check.
"""
import argparse
import json
import re
import sys

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

ACCOUNT_PATTERN = re.compile(r"arn:aws[a-z-]*:(?:iam|sns)::(\d{12}):")


def load_topics(path):
    """Load topics from a bare list or a wrapped document."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, dict):
        for key in ("topics", "Topics"):
            if isinstance(document.get(key), list):
                return document[key]
        raise ValueError("%s: no topics list" % path)
    if not isinstance(document, list):
        raise ValueError("%s: expected a list" % path)
    return document


def policy_statements(topic):
    """Return the policy statements for a topic, or an empty list."""
    policy = topic.get("policy") or topic.get("Policy")
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return []
    if not isinstance(policy, dict):
        return []
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return []
    return statements


def as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def principal_values(statement):
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        values = []
        for entry in principal.values():
            values.extend(as_list(entry))
        return values
    return []


def has_condition(statement):
    condition = statement.get("Condition")
    return isinstance(condition, dict) and bool(condition)


def account_of(principal):
    match = ACCOUNT_PATTERN.match(str(principal))
    if match:
        return match.group(1)
    return None


def audit(topics, account=None):
    """Return findings for a list of topic descriptions."""
    findings = []
    for topic in topics:
        name = topic.get("topicArn") or topic.get("TopicArn") or "unnamed"
        attributes = topic.get("attributes") or topic.get("Attributes") or {}
        tags = topic.get("tags") or topic.get("Tags") or {}
        if not attributes.get("KmsMasterKeyId"):
            findings.append({
                "type": "no-encryption",
                "severity": MEDIUM,
                "topic": name,
                "detail": "no KMS key set on the topic",
            })
        if not tags:
            findings.append({
                "type": "untagged",
                "severity": LOW,
                "topic": name,
                "detail": "no tags, so ownership is unattributed",
            })
        for statement in policy_statements(topic):
            if str(statement.get("Effect", "")).lower() != "allow":
                continue
            principals = principal_values(statement)
            if "*" in principals:
                findings.append({
                    "type": "public-policy",
                    "severity": HIGH if not has_condition(statement) else MEDIUM,
                    "topic": name,
                    "detail": "Allow statement with Principal *"
                              + (" (scoped by a Condition)"
                                 if has_condition(statement) else " and no Condition"),
                })
            for principal in principals:
                if principal == "*":
                    continue
                principal_account = account_of(principal)
                if account and principal_account and principal_account != account:
                    findings.append({
                        "type": "cross-account-principal",
                        "severity": MEDIUM,
                        "topic": name,
                        "detail": "allows account %s" % principal_account,
                    })
    return {"topics_reviewed": len(topics), "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="SNS topics JSON export")
    parser.add_argument("--account", default=None,
                        help="your 12-digit account id, to flag cross-account grants")
    args = parser.parse_args(argv)
    try:
        topics = load_topics(args.path)
    except (OSError, ValueError) as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    report = audit(topics, account=args.account)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if any(f["severity"] == HIGH for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
