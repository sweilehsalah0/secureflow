# Security Model and Limitations

## Intended use

SecureFlow performs local, line-oriented pattern matching against selected source-code extensions. It does not execute scanned files, install dependencies, make network requests, or modify the target project.

## What a finding means

A finding means a configured regular expression matched a source line. It is a review lead, not a vulnerability verdict. Context, data flow, framework behavior, and deployment configuration can change the risk.

## Known limitations

- Pattern matching can produce false positives and false negatives.
- Multi-line expressions and complex syntax may not be recognized.
- The scanner does not perform control-flow, data-flow, or taint analysis.
- It does not inspect dependencies, binaries, infrastructure, or runtime behavior.
- It is not a substitute for code review, testing, threat modeling, or a professional security assessment.

## Safe handling

The scanner reads text files up to 1 MB and does not execute them. It skips common dependency and generated directories. Treat reports as confidential and avoid uploading them publicly without review.
