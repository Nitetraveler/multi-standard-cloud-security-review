# Original Validator Compatibility

Author: Tariq Hussain

The original validator remains unchanged.

Checkov 3.2.533 stores suppression justification under
check_result.suppress_comment, whereas the supplied
validator expects a top-level suppress_comment field.

The compatibility-aware validator accepts either schema.
Missing justification is treated as an empty string and
does not satisfy the RISK reference requirement.

All 34 validation checks are retained.

No scanner findings, assessment statuses, or risk
justifications were modified to obtain a passing result.

The two suppressions refer to RISK-004 and RISK-005.
CISO acceptance is simulated within the lab scenario.
