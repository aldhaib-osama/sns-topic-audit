import json
import os
import tempfile
import unittest

from sns_topic_audit import (
    account_of,
    audit,
    has_condition,
    load_topics,
    policy_statements,
    principal_values,
)

ARN = "arn:aws:sns:eu-west-1:123456789012:alerts"


def topic(name=ARN, kms="alias/aws/sns", tags=None, statements=None):
    item = {"topicArn": name,
            "attributes": {},
            "tags": tags if tags is not None else {"owner": "platform"}}
    if kms is not None:
        item["attributes"]["KmsMasterKeyId"] = kms
    if statements is not None:
        item["policy"] = {"Statement": statements}
    return item


def allow(principal, effect="Allow", condition=None):
    statement = {"Effect": effect, "Principal": principal,
                 "Action": "sns:Publish", "Resource": ARN}
    if condition:
        statement["Condition"] = condition
    return statement


def types(report):
    return [f["type"] for f in report["findings"]]


class ParsingTests(unittest.TestCase):
    def test_topics_key(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"topics": [topic()]}, handle)
            self.assertEqual(len(load_topics(path)), 1)

    def test_bare_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump([topic()], handle)
            self.assertEqual(len(load_topics(path)), 1)

    def test_missing_topics_raises(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "t.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"other": 1}, handle)
            with self.assertRaises(ValueError):
                load_topics(path)

    def test_policy_as_json_string(self):
        item = topic()
        item["Policy"] = json.dumps({"Statement": [allow("*")]})
        self.assertEqual(len(policy_statements(item)), 1)

    def test_policy_missing(self):
        self.assertEqual(policy_statements(topic()), [])

    def test_principal_values(self):
        self.assertEqual(principal_values({"Principal": "*"}), ["*"])
        self.assertEqual(principal_values({"Principal": {"AWS": ["a", "b"]}}),
                         ["a", "b"])

    def test_has_condition(self):
        self.assertFalse(has_condition({}))
        self.assertTrue(has_condition({"Condition": {"Bool": {"a": "b"}}}))

    def test_account_from_arn(self):
        self.assertEqual(account_of("arn:aws:iam::123456789012:root"),
                         "123456789012")
        self.assertIsNone(account_of("s3.amazonaws.com"))


class AuditTests(unittest.TestCase):
    def test_missing_kms_is_medium(self):
        report = audit([topic(kms=None)])
        found = [f for f in report["findings"] if f["type"] == "no-encryption"]
        self.assertEqual(found[0]["severity"], "medium")

    def test_clean_topic_has_no_findings(self):
        report = audit([topic(statements=[allow({"AWS": "arn:aws:iam::123456789012:root"})])],
                       account="123456789012")
        self.assertEqual(report["findings"], [])

    def test_untagged_is_low(self):
        report = audit([topic(tags={})])
        found = [f for f in report["findings"] if f["type"] == "untagged"]
        self.assertEqual(found[0]["severity"], "low")

    def test_public_policy_is_high(self):
        report = audit([topic(statements=[allow("*")])])
        found = [f for f in report["findings"] if f["type"] == "public-policy"]
        self.assertEqual(found[0]["severity"], "high")

    def test_public_policy_with_condition_is_medium(self):
        statement = allow("*", condition={"StringEquals": {"AWS:SourceOwner": "1"}})
        report = audit([topic(statements=[statement])])
        found = [f for f in report["findings"] if f["type"] == "public-policy"]
        self.assertEqual(found[0]["severity"], "medium")

    def test_cross_account_flagged(self):
        statement = allow({"AWS": "arn:aws:iam::999999999999:root"})
        report = audit([topic(statements=[statement])], account="123456789012")
        self.assertIn("cross-account-principal", types(report))

    def test_same_account_not_flagged(self):
        statement = allow({"AWS": "arn:aws:iam::123456789012:root"})
        report = audit([topic(statements=[statement])], account="123456789012")
        self.assertNotIn("cross-account-principal", types(report))

    def test_deny_statements_ignored(self):
        report = audit([topic(statements=[allow("*", effect="Deny")])])
        self.assertNotIn("public-policy", types(report))

    def test_counts_topics(self):
        self.assertEqual(audit([topic(), topic("arn:aws:sns:eu-west-1:1:b")])
                         ["topics_reviewed"], 2)


if __name__ == "__main__":
    unittest.main()
