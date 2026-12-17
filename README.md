# sns-topic-audit

Offline review of SNS topic configuration and access policy.

You give it a JSON export of SNS topics (attributes, tags and policy). It reports the settings that decide who can publish to a topic and who can read it: no KMS key, a policy that allows everyone, cross-account principals, and topics with no owner tags.

## What it is

- An offline educational reviewer. It reads one JSON file and prints findings.
- A reminder that an SNS topic is an entry point: anything that can publish to it reaches every subscriber, including email addresses and other accounts.

## What it is NOT

- Not a full policy engine. It does not evaluate conditions, `NotPrincipal`, or how a topic policy combines with IAM.
- Not a check of subscriptions. Whether a subscriber endpoint is still valid is a separate question, and a stale one is its own risk.
- It never calls AWS; it reads a file you give it.

## Usage

```
python sns_topic_audit.py topics-sample.json --account 123456789012
```

`topics-sample.json` is fictional and deliberately mixed: one healthy topic, one public topic with no encryption, one shared with another account. Exit code is 1 when any high-severity finding exists.

## Why it matters

Publish access is the whole game with a topic. If `Principal: *` can publish, anyone who knows the ARN can inject events into every subscriber, and subscribers usually trust what arrives. The fix is usually one statement away: name the principals, add a condition where the publisher is a service, and keep the topic encrypted with a key you control.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
