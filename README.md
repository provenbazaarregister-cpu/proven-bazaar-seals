# Proven Bazaar: daily seals

[Proven Bazaar](https://provenbazaar.com) checks every day whether listed services for AI agents answer, and keeps the results. Each day's results are sealed with one hash, and each seal holds the seal of the day before.

This is a copy of those seals, outside the site. If the site changed an old result, or disappeared, the seals here would still show what was sealed on which day.

- `seals/<day>.txt`: the six lines the seal is the SHA-256 of
- `seals/<day>.json`: the seal, the root, the 64 bucket roots, the signature
- `seals/<day>.ots`: an [OpenTimestamps](https://opentimestamps.org) file for the `.txt`; `ots verify` checks it against Bitcoin
- `public-key.txt`: the Ed25519 key that signs the seals, from the seal of 27 December 2026 on

Check them all, with Node.js and nothing else:

```
node check.mjs
```

To check a single result against a seal, use the script at https://provenbazaar.com/verify.mjs.

**What a seal shows:** that a result was not changed after its day was sealed. **What it does not show:** that the measurement was right when it was taken.

The results themselves are not here. The sealed record began on 25 December 2026. No licence is granted for the data of Proven Bazaar beyond checking it; questions: provenbazaar@proton.me.
