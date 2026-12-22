# Labeling guide (v1)

Question for every finding: does this code create a security weakness in its real use?
Open the source file and read the surrounding code and callers. Do not judge from one line.

- TP: the flagged value or algorithm protects something security-relevant
  (password, key, token, signature, authentication) and the weakness is exploitable.
- FP: no security purpose (cache key, jitter, sampling, test text), or the value is not a secret,
  or the weak property does not matter in this construction (e.g. SHA-1 inside HMAC).
- DEBATABLE: security-related, but exploitability depends on configuration, protocol
  requirements or caller behaviour. State what it depends on.

Rules
1. Fill in verdict (TP / FP / DEBATABLE) and a one-sentence reason.
2. Work alone. Do not discuss findings or look at earlier verdicts before both sheets are finished.
3. Do not use an AI assistant to decide verdicts.
