# Suggested risk

This local method extends the [existing risk workflow](risk-v1.1.md). ISO/IEC 27005:2018 is superseded by ISO/IEC 27005:2022. The formula is a project choice.

1. Record the scope, information asset, threat, weakness, controls and business consequences. Link an observation or evidence file. Confirm that it supports the scenario.
2. Rate the factors from 1 (low) to 5 (high). Leave unknown facts blank. Record how exposure was confirmed in the context. A service in an XML report alone cannot establish exposure.
3. Review **Suggested risk**. Use the values, change them or reject them. Explain the decision. Enter the current ratings and rationale. Select **Validate risk** only after review.

## Calculation

- Likelihood is the rounded weighted average of exposure E, weakness W, control weakness (6 − control strength C) and threat pressure T. The threat weight w ranges from 1 to 5 and defaults to 1. Half points round up.
- Impact is the largest of asset importance A, sensitivity S and business consequences B. Low, medium, high and critical importance map to 1, 3, 4 and 5. Scenario importance takes precedence over inventory.
- Score equals likelihood × impact. Severity follows the audit’s 5×5 thresholds.

With E, W and T at 4, C at 2 and w at 1, likelihood is 4. With A at 4, S at 3 and B at 5, impact is 5. The suggested score is 20.

Missing context, ratings or evidence leave the suggestion incomplete with limited confidence. Complete inputs give qualified confidence. These labels describe input completeness. The auditor verifies accuracy. Damaged originals block reuse.

Suggestions stay separate from provisional and validated ratings. A manual assessment remains possible. Treatment, residual estimates, acceptance and monitoring require separate decisions. No action runs automatically.

[English example](images/gui-assisted-en.png) · [Exemple en français](images/gui-assisted-fr.png)
