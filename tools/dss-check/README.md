# Validation with the European Commission's DSS library

[DSS](https://github.com/esig/dss) is the open-source signature validation
library of the European Commission (the engine behind the EU "DSS
demonstration" validator). This small program validates a TrustedLink JAdES
file with it, completely independently of TrustedLink.

```bash
cd tools/dss-check
mvn -q compile
CP=$(mvn -q dependency:build-classpath -Dmdep.outputFile=/dev/stdout)
java -cp target/classes:$CP Check trustedlink-AbC12345.jades.json [trusted-root.der]
```

Without a trusted root DSS reports the format (JAdES-BASELINE-B/T/LT) and the
cryptographic result; to get TOTAL_PASSED pass the root certificate you trust
(for production signatures: validate against the EU List of Trusted Lists).

Results obtained during development (signatures made with the simulated QTSP
from the test suite, its root passed as trust anchor):

| File | DSS format | Indication |
|---|---|---|
| B-B | JAdES-BASELINE-B | INDETERMINATE (no revocation data offline, expected) |
| B-T | JAdES-BASELINE-T | INDETERMINATE (same) |
| B-LT | JAdES-BASELINE-LT | **TOTAL_PASSED** |
| B-LT with the destination URL changed | JAdES-BASELINE-LT | TOTAL_FAILED / HASH_FAILURE |
