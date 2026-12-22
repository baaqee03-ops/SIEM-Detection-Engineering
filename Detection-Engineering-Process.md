
# Security Detection Engineering Process

## Phase 1: Requirements

- Identify threats and security monitoring gaps.
- Review relevant MITRE ATT&CK techniques.
- Define detection hypotheses.
- Identify required security telemetry.

## Phase 2: Detection Development

- Develop KQL and SPL queries.
- Create portable Sigma detection rules.
- Define detection thresholds.
- Assign preliminary severity levels.

## Phase 3: Validation

- Prepare synthetic security events.
- Create positive and negative test scenarios.
- Validate detection logic.
- Identify potential false positives.
- Test queries in authorized SIEM environments.

## Phase 4: Deployment

- Obtain change management approval.
- Deploy rules according to approved procedures.
- Monitor alert volume.
- Document detection ownership.

## Phase 5: Optimization

- Review true positive and false positive alerts.
- Tune thresholds when appropriate.
- Review telemetry availability.
- Update detection logic.
- Perform periodic detection reviews.

## Detection Metrics

- True positive rate
- False positive rate
- Detection coverage
- Mean time to detect
- Mean time to investigate
- Detection validation success rate
